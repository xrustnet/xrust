//! XHTTP server: stream-one, stream-up and packet-up over HTTP/1.1, HTTP/2 and
//! HTTP/3, following Xray's `splithttp`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst},
};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::Result;
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream, server::SendResponse};
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
    CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderName, ORIGIN, REFERER,
};
use http::request::Parts;
use http::uri::Authority;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::{PollSender, ReusableBoxFuture};

use crate::bdp;
use crate::xhttp_config::{Config, Place};

const CHUNK: usize = 64 * 1024;
/// Ping-pong slab reservation for `Stream::outgoing` (`>= 2 * CHUNK`), letting
/// `BytesMut::reserve` reclaim the slab in-place once the prior chunk is flushed.
const OUTGOING_SLAB: usize = 2 * CHUNK;
/// Minimum chunk size kept zero-copy in `PacketData::Chunks`; smaller chunks are
/// coalesced into a scratch slab to bound `VecDeque` metadata under tiny-frame floods.
const COALESCE_THRESHOLD: usize = 4096;
/// Per-session credit quantum borrowed from / returned to the global budget.
const LOCAL_CREDIT_QUANTUM: usize = 32 * 1024;
const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");
const IDLE: Duration = Duration::from_secs(120);
/// A session without a download request is forgotten after this.
const SESSION_TTL: Duration = Duration::from_secs(30);
const MAX_SESSIONS: usize = 8192;
/// Hard cap on total unconsumed `packet-up` bytes buffered across all sessions.
const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap on unconsumed `packet-up` bytes buffered for a single session.
const MAX_SESSION_BUFFERED_BYTES: usize = 8 * 1024 * 1024;
/// Maximum time allowed to read a single `packet-up` POST body.
const PACKET_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time a newly opened XHTTP tunnel may sit idle before sending initial
/// (pre-auth) payload bytes, preventing unauthenticated clients from holding
/// tunnel slots until the 300s/120s idle timeout.
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_WINDOW: u32 = bdp::H2_BASE_WINDOW;

const SESSION_SHARDS: usize = 16;

fn session_shard_index(id: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in id.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (((h >> 32) ^ h) as usize) & (SESSION_SHARDS - 1)
}

#[repr(align(128))]
struct SessionShard(RwLock<HashMap<String, Arc<Session>>>);

struct SessionStore {
    /// Shared by every connection (and by split upload/download settings):
    /// packet uploads and downloads may arrive on different connections or listeners.
    sessions: [SessionShard; SESSION_SHARDS],
    session_count: AtomicUsize,
    reaper_running: AtomicBool,
    slots: Arc<Semaphore>,
    budget: Arc<ProcessBudget>,
}

impl SessionStore {
    fn with_budget(budget: Arc<ProcessBudget>) -> Self {
        Self {
            sessions: std::array::from_fn(|_| SessionShard(RwLock::new(HashMap::new()))),
            session_count: AtomicUsize::new(0),
            reaper_running: AtomicBool::new(false),
            slots: Arc::new(Semaphore::new(4096)),
            budget,
        }
    }
}

/// Shared process-wide packet-up buffer budget across all `Settings` instances.
fn global_process_budget() -> Arc<ProcessBudget> {
    static GLOBAL: std::sync::OnceLock<Arc<ProcessBudget>> = std::sync::OnceLock::new();
    GLOBAL
        .get_or_init(|| Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES)))
        .clone()
}

pub struct Settings {
    config: Config,
    store: Arc<SessionStore>,
}

impl Settings {
    pub fn new(config: Config) -> Self {
        Self::with_budget(config, global_process_budget())
    }

    fn with_budget(config: Config, budget: Arc<ProcessBudget>) -> Self {
        Self {
            config,
            store: Arc::new(SessionStore::with_budget(budget)),
        }
    }

    /// Build a companion `Settings` for the server-side `downloadSettings` endpoint,
    /// sharing the same `SessionStore` so split upload/download sessions correlate by ID.
    pub fn download_settings(&self) -> Option<Arc<Self>> {
        let dl = self.config.download_server.as_ref()?;
        Some(Arc::new(Self {
            config: (*dl.xhttp).clone(),
            store: self.store.clone(),
        }))
    }

    fn response_config(&self, use_download: bool) -> &Config {
        if use_download && let Some(dl) = &self.config.download_server {
            &dl.xhttp
        } else {
            &self.config
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::new(Config::parse(serde_json::json!({})).expect("default XHTTP settings"))
    }
}

impl<'de> serde::Deserialize<'de> for Settings {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(input)?;
        Config::parse(value)
            .map(Self::new)
            .map_err(|error| serde::de::Error::custom(format!("{error:#}")))
    }
}

/// Process-wide (or test-isolated) packet-up buffer budget shared across all
/// `Settings` instances.
type ProcessBudget = ByteBudget;

/// Tracks buffered `packet-up` bytes for either a single session or the shared
/// process-wide budget, guarding `Notify::notify_waiters()` behind an atomic
/// waiter count so uncontended releases never touch `Notify`'s internal state
/// and per-session stalls never wake unrelated sessions.
///
/// Cache-line padded (`align(128)`) with `bytes` isolated on its own cache line
/// so read-only checks of `limit` / `waiters` never false-share with atomic
/// updates to `bytes` on either 64-byte (x86_64) or 128-byte (ARM64) CPUs.
#[repr(C, align(128))]
struct ByteBudget {
    bytes: AtomicUsize,
    _pad_bytes: [u8; 128 - std::mem::size_of::<AtomicUsize>()],
    limit: usize,
    waiters: AtomicUsize,
    freed: tokio::sync::Notify,
}

impl ByteBudget {
    fn new() -> Self {
        Self::with_limit(MAX_BUFFERED_BYTES)
    }

    fn with_limit(limit: usize) -> Self {
        Self {
            bytes: AtomicUsize::new(0),
            _pad_bytes: [0; 128 - std::mem::size_of::<AtomicUsize>()],
            limit,
            waiters: AtomicUsize::new(0),
            freed: tokio::sync::Notify::new(),
        }
    }

    fn used(&self) -> usize {
        self.bytes.load(Acquire)
    }

    fn try_reserve(&self, amount: usize, limit: usize) -> bool {
        if amount == 0 {
            return true;
        }
        self.bytes
            .try_update(SeqCst, SeqCst, |current| {
                current.checked_add(amount).filter(|&next| next <= limit)
            })
            .is_ok()
    }

    /// Releases `amount` bytes and returns `true` when the counter drained to 0.
    fn release(&self, amount: usize) -> bool {
        if amount == 0 {
            return false;
        }
        // `SeqCst` pairs with the waiter's `SeqCst` increment of `waiters` and
        // `SeqCst` re-check of `bytes`, preventing Store-Load reordering on ARM64
        // so a waiter cannot sleep past a release.
        let prev = self.bytes.fetch_sub(amount, SeqCst);
        if self.waiters.load(SeqCst) > 0 {
            self.freed.notify_waiters();
        }
        prev == amount
    }
}

/// Per-session local credit cache backed by the shared [`ProcessBudget`].
/// Borrows and returns [`LOCAL_CREDIT_QUANTUM`] (32 KiB) quanta from `global`
/// only for claimed sessions while global usage stays below half of
/// `global.limit`, falling back to exact amounts for unclaimed sessions or when
/// global usage is at/above half capacity so idle or flooded sessions cannot
/// hoard the process-wide budget. Unused local credit is returned on session
/// drain, global contention, half-budget pressure, or session drop.
struct SessionCredit {
    global: Arc<ProcessBudget>,
    local: AtomicUsize,
    claimed: AtomicBool,
}

impl SessionCredit {
    fn new(global: Arc<ProcessBudget>) -> Self {
        Self {
            global,
            local: AtomicUsize::new(0),
            claimed: AtomicBool::new(false),
        }
    }

    fn mark_claimed(&self) {
        self.claimed.store(true, Release);
    }

    fn is_claimed(&self) -> bool {
        self.claimed.load(Acquire)
    }

    #[cfg(test)]
    fn local_available(&self) -> usize {
        self.local.load(Acquire)
    }

    fn try_reserve(&self, amount: usize) -> bool {
        if amount == 0 {
            return true;
        }
        // Fast path: satisfy completely from session-local credit without any
        // global atomic RMW.
        if self
            .local
            .try_update(AcqRel, Relaxed, |avail| avail.checked_sub(amount))
            .is_ok()
        {
            return true;
        }
        // Slow path: combine any partial local credit with a global borrow.
        let taken = self.local.swap(0, AcqRel);
        if taken >= amount {
            let excess = taken - amount;
            if excess > 0 {
                self.local.fetch_add(excess, AcqRel);
            }
            return true;
        }
        let need = amount - taken;
        // Borrow a bounded quantum only for claimed sessions when global usage
        // stays below half of `global.limit` and uncontended; otherwise reserve
        // exact `need` so unclaimed/idle sessions cannot exhaust `global`.
        let half_limit = self.global.limit / 2;
        if self.is_claimed()
            && half_limit >= LOCAL_CREDIT_QUANTUM
            && need < LOCAL_CREDIT_QUANTUM
            && self.global.waiters.load(Relaxed) == 0
            && self.global.try_reserve(LOCAL_CREDIT_QUANTUM, half_limit)
        {
            self.local.fetch_add(LOCAL_CREDIT_QUANTUM - need, AcqRel);
            return true;
        }
        if self.global.try_reserve(need, self.global.limit) {
            return true;
        }
        // Failed to reserve `need`; return any `taken` local credit back to
        // `global` so stalled sessions never hoard credit.
        if taken > 0 {
            self.global.release(taken);
        }
        false
    }

    fn release(&self, amount: usize, session_drained: bool) {
        if amount == 0 {
            return;
        }
        let half_limit = self.global.limit / 2;
        if !self.is_claimed()
            || half_limit < LOCAL_CREDIT_QUANTUM
            || session_drained
            || self.global.waiters.load(SeqCst) > 0
            || self.global.used() >= half_limit
        {
            let cached = self.local.swap(0, AcqRel);
            self.global.release(amount + cached);
            return;
        }
        let prev = self.local.fetch_add(amount, SeqCst);
        let now = prev + amount;
        // Re-check global waiters and half-limit after `SeqCst` update so a
        // waiter that registered concurrently is never starved behind locally
        // cached credit.
        if self.global.waiters.load(SeqCst) > 0 || self.global.used() >= half_limit {
            self.drain_local();
            return;
        }
        if now > LOCAL_CREDIT_QUANTUM
            && let Ok(before) = self.local.try_update(AcqRel, Relaxed, |avail| {
                (avail > LOCAL_CREDIT_QUANTUM).then_some(LOCAL_CREDIT_QUANTUM)
            })
        {
            self.global.release(before - LOCAL_CREDIT_QUANTUM);
        }
    }

    fn drain_local(&self) {
        let cached = self.local.swap(0, AcqRel);
        if cached > 0 {
            self.global.release(cached);
        }
    }
}

impl Drop for SessionCredit {
    fn drop(&mut self) {
        let cached = *self.local.get_mut();
        if cached > 0 {
            self.global.release(cached);
        }
    }
}

/// RAII guard that keeps `ByteBudget::waiters` balanced even on timeout or task
/// cancellation.
struct WaiterGuard<'a>(&'a ByteBudget);

impl<'a> WaiterGuard<'a> {
    fn new(budget: &'a ByteBudget) -> Self {
        budget.waiters.fetch_add(1, SeqCst);
        Self(budget)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.waiters.fetch_sub(1, AcqRel);
    }
}

/// Combined per-session byte budget and local credit cache behind a single
/// `Arc`, so each packet clones/drops one refcount instead of two.
struct SessionBudget {
    session: ByteBudget,
    credit: SessionCredit,
}

impl SessionBudget {
    fn new(global: Arc<ProcessBudget>) -> Self {
        Self {
            session: ByteBudget::new(),
            credit: SessionCredit::new(global),
        }
    }
}

enum ReserveOutcome {
    Reserved,
    SessionFull,
    GlobalFull,
}

fn try_reserve_pair(budget: &SessionBudget, amount: usize, session_limit: usize) -> ReserveOutcome {
    if !budget.session.try_reserve(amount, session_limit) {
        return ReserveOutcome::SessionFull;
    }
    if budget.credit.try_reserve(amount) {
        return ReserveOutcome::Reserved;
    }
    budget.session.release(amount);
    ReserveOutcome::GlobalFull
}

enum PacketData {
    Empty,
    Single(Bytes),
    Chunks(VecDeque<Bytes>),
}

/// Assembles a `packet-up` payload while keeping chunks `>= COALESCE_THRESHOLD`
/// zero-copy and coalescing tiny chunks into a bounded scratch slab.
struct PacketBuilder {
    single: Option<Bytes>,
    chunks: VecDeque<Bytes>,
    small: BytesMut,
}

impl PacketBuilder {
    fn new(header_data: Vec<u8>) -> Self {
        let single = (!header_data.is_empty()).then(|| Bytes::from(header_data));
        Self {
            single,
            chunks: VecDeque::new(),
            small: BytesMut::new(),
        }
    }

    fn push_ready(&mut self, chunk: Bytes) {
        if chunk.is_empty() {
            return;
        }
        if self.chunks.is_empty() {
            if let Some(first) = self.single.take() {
                self.chunks.push_back(first);
                self.chunks.push_back(chunk);
            } else {
                self.single = Some(chunk);
            }
        } else {
            self.chunks.push_back(chunk);
        }
    }

    fn flush_small(&mut self) {
        if !self.small.is_empty() {
            let chunk = self.small.split().freeze();
            self.push_ready(chunk);
        }
    }

    fn push(&mut self, chunk: Bytes) {
        if chunk.is_empty() {
            return;
        }
        if chunk.len() >= COALESCE_THRESHOLD {
            self.flush_small();
            self.push_ready(chunk);
            return;
        }
        // Keep the very first chunk zero-copy until a second chunk arrives.
        if self.single.is_none() && self.chunks.is_empty() && self.small.is_empty() {
            self.single = Some(chunk);
            return;
        }
        // Coalesce consecutive tiny chunks to bound VecDeque metadata.
        if self.chunks.is_empty()
            && self.small.is_empty()
            && self
                .single
                .as_ref()
                .is_some_and(|first| first.len() < COALESCE_THRESHOLD)
        {
            let first = self.single.take().unwrap();
            self.small
                .reserve(COALESCE_THRESHOLD.max(first.len() + chunk.len()));
            self.small.extend_from_slice(&first);
        } else if self.small.is_empty() {
            self.small.reserve(COALESCE_THRESHOLD);
        }
        self.small.extend_from_slice(&chunk);
        if self.small.len() >= CHUNK {
            self.flush_small();
        }
    }

    fn finish(mut self) -> PacketData {
        self.flush_small();
        if !self.chunks.is_empty() {
            debug_assert!(self.single.is_none());
            PacketData::Chunks(self.chunks)
        } else if let Some(bytes) = self.single {
            PacketData::Single(bytes)
        } else {
            PacketData::Empty
        }
    }
}

/// A packet-up buffer's reservation against the session and global budgets.
/// While a POST is still being read, `len` is the reserved amount (at least
/// the bytes collected so far) and `data` is empty; once complete, `data`
/// holds the packet and `len` is its exact length. Dropping it, including on
/// timeout or cancellation, releases whatever is still reserved.
struct BudgetedBytes {
    data: PacketData,
    len: usize,
    budget: Arc<SessionBudget>,
}

impl BudgetedBytes {
    fn reservation(session: &Session) -> Self {
        Self {
            data: PacketData::Empty,
            len: 0,
            budget: session.budget.clone(),
        }
    }

    fn release_excess(&mut self, actual: usize) {
        debug_assert!(self.len >= actual);
        let excess = self.len.saturating_sub(actual);
        self.len = actual;
        if excess > 0 {
            let drained = self.budget.session.release(excess);
            self.budget.credit.release(excess, drained);
        }
    }
}

/// Reserves `amount` additional bytes for an in-progress packet before that
/// memory is retained. Waits for queued bytes to drain until `deadline`.
/// Returns false on timeout without changing the reservation; callers drop or
/// shrink it on every other error path.
async fn reserve_budget(
    reservation: &mut BudgetedBytes,
    amount: usize,
    session_limit: usize,
    deadline: tokio::time::Instant,
) -> bool {
    if amount == 0 {
        return true;
    }
    loop {
        let wait_session = match try_reserve_pair(&reservation.budget, amount, session_limit) {
            ReserveOutcome::Reserved => {
                reservation.len += amount;
                return true;
            }
            ReserveOutcome::SessionFull => true,
            ReserveOutcome::GlobalFull => false,
        };
        let wait_on = if wait_session {
            &reservation.budget.session
        } else {
            &reservation.budget.credit.global
        };
        // Register the `Notify` waiter BEFORE incrementing `waiters` (SeqCst)
        // and re-checking `bytes` (SeqCst), so any concurrent `release()` either
        // is observed by our re-check or sees `waiters > 0` after `enable()`.
        let outcome = {
            let freed = wait_on.freed.notified();
            let mut freed = std::pin::pin!(freed);
            freed.as_mut().enable();
            let _guard = WaiterGuard::new(wait_on);
            match try_reserve_pair(&reservation.budget, amount, session_limit) {
                ReserveOutcome::Reserved => Some(true),
                // The bottleneck switched between session and global while we registered.
                ReserveOutcome::SessionFull if !wait_session => None,
                ReserveOutcome::GlobalFull if wait_session => None,
                ReserveOutcome::SessionFull | ReserveOutcome::GlobalFull => {
                    if tokio::time::timeout_at(deadline, freed).await.is_err() {
                        Some(false)
                    } else {
                        None
                    }
                }
            }
        };
        match outcome {
            Some(true) => {
                reservation.len += amount;
                return true;
            }
            Some(false) => return false,
            None => {}
        }
    }
}

impl Drop for BudgetedBytes {
    fn drop(&mut self) {
        if self.len > 0 {
            let drained = self.budget.session.release(self.len);
            self.budget.credit.release(self.len, drained);
        }
    }
}

/// Per-session cap: what a full reorder window of maximal packets needs, never below
/// the old fixed cap; the process-wide cap still bounds the sum.
fn session_buffer_limit(config: &Config) -> usize {
    config
        .max_buffered
        .saturating_mul(config.max_post)
        .clamp(MAX_SESSION_BUFFERED_BYTES, MAX_BUFFERED_BYTES)
}

enum Packet {
    Data(u64, BudgetedBytes),
    /// The body of a stream-up request.
    Stream(Upload),
}

struct Session {
    packets: mpsc::Sender<Packet>,
    /// Taken by the download request.
    queue: Mutex<Option<mpsc::Receiver<Packet>>>,
    /// True once `queue` has been taken, letting the reaper skip active sessions
    /// without acquiring `queue.lock()`.
    queue_taken: AtomicBool,
    has_stream: AtomicBool,
    created_at: tokio::time::Instant,
    budget: Arc<SessionBudget>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.budget.credit.drain_local();
    }
}

impl Settings {
    fn session(self: &Arc<Self>, id: &str) -> Option<Arc<Session>> {
        let shard = &self.store.sessions[session_shard_index(id)].0;
        // Fast path: existing packet-up session under shared read lock.
        if let Some(session) = shard.read().unwrap().get(id) {
            return Some(session.clone());
        }
        if id.len() > 128 {
            return None;
        }
        let mut sessions = shard.write().unwrap();
        if let Some(session) = sessions.get(id) {
            return Some(session.clone());
        }
        if self
            .store
            .session_count
            .try_update(AcqRel, Relaxed, |count| {
                (count < MAX_SESSIONS).then_some(count + 1)
            })
            .is_err()
        {
            return None;
        }
        let (packets, queue) = mpsc::channel(self.config.max_buffered);
        let session = Arc::new(Session {
            packets,
            queue: Mutex::new(Some(queue)),
            queue_taken: AtomicBool::new(false),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            budget: Arc::new(SessionBudget::new(self.store.budget.clone())),
        });
        sessions.insert(id.to_owned(), session.clone());
        drop(sessions);
        self.ensure_reaper();
        Some(session)
    }

    fn ensure_reaper(self: &Arc<Self>) {
        if self
            .store
            .reaper_running
            .compare_exchange(false, true, AcqRel, Relaxed)
            .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(&self.store);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            let mut expired = Vec::new();
            loop {
                ticker.tick().await;
                let Some(store) = weak.upgrade() else {
                    break;
                };
                let now = tokio::time::Instant::now();
                for shard in &store.sessions {
                    expired.clear();
                    {
                        let sessions = shard.0.read().unwrap();
                        for (id, session) in sessions.iter() {
                            if !session.queue_taken.load(Acquire)
                                && now.duration_since(session.created_at) >= SESSION_TTL
                            {
                                expired.push(id.clone());
                            }
                        }
                    }
                    if expired.is_empty() {
                        continue;
                    }
                    let mut sessions = shard.0.write().unwrap();
                    let mut removed = 0usize;
                    for id in expired.drain(..) {
                        let expired_now = sessions.get(&id).is_some_and(|session| {
                            if !session.queue_taken.load(Acquire)
                                && now.duration_since(session.created_at) >= SESSION_TTL
                                && session.queue.lock().unwrap().take().is_some()
                            {
                                session.queue_taken.store(true, Release);
                                true
                            } else {
                                false
                            }
                        });
                        if expired_now {
                            sessions.remove(&id);
                            removed += 1;
                        }
                    }
                    if removed > 0 {
                        store.session_count.fetch_sub(removed, AcqRel);
                    }
                }
                if store.session_count.load(Acquire) == 0 {
                    store.reaper_running.store(false, Release);
                    // Re-check in case a session arrived right before we cleared `reaper_running`.
                    if store.session_count.load(Acquire) != 0
                        && store
                            .reaper_running
                            .compare_exchange(false, true, AcqRel, Relaxed)
                            .is_ok()
                    {
                        continue;
                    }
                    break;
                }
            }
        });
    }

    fn forget(&self, id: &str, session: &Arc<Session>) {
        let shard = &self.store.sessions[session_shard_index(id)].0;
        let mut sessions = shard.write().unwrap();
        if sessions
            .get(id)
            .is_some_and(|old| Arc::ptr_eq(old, session))
        {
            sessions.remove(id);
            self.store.session_count.fetch_sub(1, AcqRel);
        }
    }
}

/// Removes a session when its download ends.
struct Forget {
    settings: Arc<Settings>,
    id: String,
    session: Arc<Session>,
}

impl Drop for Forget {
    fn drop(&mut self) {
        self.settings.forget(&self.id, &self.session);
    }
}

/// What a request asks for.
enum Action {
    Refuse(StatusCode),
    Preflight,
    Packet(Arc<Session>, u64),
    StreamUp(Arc<Session>, bool),
    /// stream-one without a session, otherwise the download half of one.
    Download(Option<(String, Arc<Session>)>),
}

fn host_matches(config: &Config, request: &Parts) -> bool {
    if config.host.is_empty() {
        return true;
    }
    if let Some(authority) = request.uri.authority() {
        authority.host().eq_ignore_ascii_case(&config.host)
    } else {
        request
            .headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<Authority>().ok())
            .is_some_and(|authority| authority.host().eq_ignore_ascii_case(&config.host))
    }
}

fn endpoint_matches(config: &Config, request: &Parts) -> bool {
    host_matches(config, request) && request.uri.path().starts_with(&config.path)
}

fn select_config<'a>(config: &'a Config, request: &Parts) -> (&'a Config, bool) {
    let Some(dl) = &config.download_server else {
        return (config, false);
    };
    if !matches!(request.method, Method::GET | Method::OPTIONS) {
        return (config, false);
    }
    let dl_ok = endpoint_matches(&dl.xhttp, request);
    if !dl_ok {
        return (config, false);
    }
    let primary_ok = endpoint_matches(config, request);
    if !primary_ok {
        return (&dl.xhttp, true);
    }
    // Both endpoints match. For CORS preflight of an explicit non-GET method
    // (e.g. POST upload), prefer the primary config.
    if request.method == Method::OPTIONS
        && request
            .headers
            .get(ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|method| !method.eq_ignore_ascii_case("GET"))
    {
        return (config, false);
    }
    // Prefer `dl.xhttp` when it is strictly more specific on path or host,
    // or at least as specific on both.
    let dl_explicit_host = !dl.xhttp.host.is_empty();
    let primary_explicit_host = !config.host.is_empty();
    let prefer_dl = dl.xhttp.path.len() > config.path.len()
        || (dl_explicit_host && !primary_explicit_host)
        || (dl.xhttp.path.len() == config.path.len()
            && (dl_explicit_host || !primary_explicit_host));
    if prefer_dl {
        (&dl.xhttp, true)
    } else {
        (config, false)
    }
}

fn classify_session_action(
    settings: &Arc<Settings>,
    config: &Config,
    request: &Parts,
    id: std::borrow::Cow<'_, str>,
    seq: std::borrow::Cow<'_, str>,
    use_download_config: bool,
) -> (Action, bool) {
    use Action::*;
    let uplink = request.method != Method::GET || !seq.is_empty();
    if !uplink {
        if !(config.stream_up || config.packet_up) {
            return (Refuse(StatusCode::BAD_REQUEST), use_download_config);
        }
        let Some(session) = settings.session(&id) else {
            return (Refuse(StatusCode::SERVICE_UNAVAILABLE), use_download_config);
        };
        return (
            Download(Some((id.into_owned(), session))),
            use_download_config,
        );
    }
    if seq.is_empty() {
        if !config.stream_up {
            return (Refuse(StatusCode::BAD_REQUEST), false);
        }
        let Some(session) = settings.session(&id) else {
            return (Refuse(StatusCode::SERVICE_UNAVAILABLE), false);
        };
        // Clients that send padding in Referer, or obfuscated, expect keepalive bytes.
        let keepalive = request.headers.contains_key(REFERER) || config.padding_obfs;
        return (StreamUp(session, keepalive), false);
    }
    if !config.packet_up {
        return (Refuse(StatusCode::BAD_REQUEST), false);
    }
    let Ok(seq) = seq.parse::<u64>() else {
        return (Refuse(StatusCode::INTERNAL_SERVER_ERROR), false);
    };
    let Some(session) = settings.session(&id) else {
        return (Refuse(StatusCode::SERVICE_UNAVAILABLE), false);
    };
    (Packet(session, seq), false)
}

fn action(settings: &Arc<Settings>, request: &Parts) -> (Action, bool) {
    use Action::*;
    let config = &settings.config;
    let (active_config, use_download_config) = select_config(config, request);
    if !endpoint_matches(active_config, request) {
        return (Refuse(StatusCode::NOT_FOUND), false);
    }
    if request.method == Method::OPTIONS
        && request.headers.contains_key(ACCESS_CONTROL_REQUEST_METHOD)
    {
        return (Preflight, use_download_config);
    }
    if !active_config.padding_valid(&request.uri, &request.headers) {
        return (Refuse(StatusCode::BAD_REQUEST), use_download_config);
    }
    let (id, seq) = active_config.metadata(&request.uri, &request.headers);
    if id.is_empty() {
        if use_download_config || !config.stream_one {
            return (Refuse(StatusCode::BAD_REQUEST), use_download_config);
        }
        return (Download(None), false);
    }
    if use_download_config && (request.method != Method::GET || !seq.is_empty()) {
        if !endpoint_matches(config, request) {
            return (Refuse(StatusCode::BAD_REQUEST), true);
        }
        // Request also matches primary and carries uplink metadata (e.g.
        // `uplinkHTTPMethod: "GET"` sharing path/host with `downloadSettings`).
        if !config.padding_valid(&request.uri, &request.headers) {
            return (Refuse(StatusCode::BAD_REQUEST), false);
        }
        let (id, seq) = config.metadata(&request.uri, &request.headers);
        if id.is_empty() {
            if !config.stream_one {
                return (Refuse(StatusCode::BAD_REQUEST), false);
            }
            return (Download(None), false);
        }
        return classify_session_action(settings, config, request, id, seq, false);
    }
    classify_session_action(settings, config, request, id, seq, use_download_config)
}

/// Headers every response carries.
fn base_headers(config: &Config, request: &Parts, status: StatusCode) -> http::response::Builder {
    let origin = request.headers.get(ORIGIN).cloned();
    let mut response = Response::builder().status(status).header(
        ACCESS_CONTROL_ALLOW_ORIGIN,
        origin.unwrap_or_else(|| HeaderValue::from_static("*")),
    );
    if [
        config.session_place,
        config.seq_place,
        config.padding_place,
        config.data_place,
    ]
    .contains(&Place::Cookie)
    {
        response = response.header(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    if request.method == Method::OPTIONS {
        let asked = |name: &HeaderName| {
            request
                .headers
                .get(name)
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("*"))
        };
        response = response
            .header(
                ACCESS_CONTROL_ALLOW_METHODS,
                asked(&ACCESS_CONTROL_REQUEST_METHOD),
            )
            .header(
                ACCESS_CONTROL_ALLOW_HEADERS,
                asked(&ACCESS_CONTROL_REQUEST_HEADERS),
            );
    }
    if let Some((name, value)) = config.response_padding_header() {
        response = response.header(name, value);
    }
    response
}

/// Keeps proxies from buffering or caching a streamed response.
fn unbuffered(response: http::response::Builder) -> http::response::Builder {
    response
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .header(X_ACCEL_BUFFERING, HeaderValue::from_static("no"))
}

fn download_headers(config: &Config, response: http::response::Builder) -> http::response::Builder {
    let response = unbuffered(response);
    if config.no_sse_header {
        response
    } else {
        response.header(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"))
    }
}

/// A request body.
enum Reader {
    H2(
        RecvStream,
        Arc<bdp::Received>,
        #[expect(dead_code, reason = "counts this stream in the window budget")]
        Arc<bdp::StreamGuard>,
        bdp::StreamWindow,
    ),
    H1(Incoming),
    H3(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>),
}

impl Reader {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match self {
            Self::H2(body, received, _, _) => match ready!(body.poll_data(cx)) {
                Some(Ok(data)) => {
                    received.add(data.len());
                    Poll::Ready(Some(Ok(data)))
                }
                Some(Err(error)) => Poll::Ready(Some(Err(io::Error::other(error)))),
                None => Poll::Ready(None),
            },
            Self::H1(body) => loop {
                match ready!(Pin::new(&mut *body).poll_frame(cx)) {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => return Poll::Ready(Some(Ok(data))),
                        Err(_) => continue,
                    },
                    Some(Err(error)) => return Poll::Ready(Some(Err(io::Error::other(error)))),
                    None => return Poll::Ready(None),
                }
            },
            Self::H3(body) => Poll::Ready(match ready!(body.poll_recv_data(cx)) {
                Ok(Some(mut data)) => Some(Ok(data.copy_to_bytes(data.remaining()))),
                Ok(None) => None,
                Err(error) => Some(Err(io::Error::other(error))),
            }),
        }
    }

    fn consumed(&mut self, bytes: usize) {
        if bytes != 0
            && let Self::H2(body, received, _, window) = self
        {
            let _ = window.release(body.flow_control(), bytes, received.window());
        }
    }
}

/// A stream-up body; its request is answered until this is dropped.
struct Upload {
    body: Reader,
    _done: oneshot::Sender<()>,
}

/// Out-of-order `packet-up` reorder buffer.
/// Stores packets with `seq - next < limit` in a `VecDeque` sliding window
/// (`index = seq - next`) and spills sparse far-ahead sequences into a lazy
/// `BTreeMap` overflow so common bursts avoid tree-node allocations.
struct EarlyPackets {
    window: VecDeque<Option<BudgetedBytes>>,
    overflow: Option<Box<BTreeMap<u64, BudgetedBytes>>>,
    count: usize,
}

impl EarlyPackets {
    fn new() -> Self {
        Self {
            window: VecDeque::new(),
            overflow: None,
            count: 0,
        }
    }

    fn len(&self) -> usize {
        self.count
    }

    fn insert(&mut self, next: u64, limit: usize, seq: u64, data: BudgetedBytes) {
        debug_assert!(seq > next);
        if let Some(offset) = usize::try_from(seq - next)
            .ok()
            .filter(|&offset| offset < limit)
        {
            if self.window.len() <= offset {
                self.window.resize_with(offset + 1, || None);
            }
            if self.window[offset].replace(data).is_none() {
                self.count += 1;
            }
        } else {
            let map = self
                .overflow
                .get_or_insert_with(|| Box::new(BTreeMap::new()));
            if map.insert(seq, data).is_none() {
                self.count += 1;
            }
        }
    }

    fn promote_into_window(&mut self, new_next: u64, limit: usize) {
        if limit == 0 {
            return;
        }
        if let Some(map) = self.overflow.as_mut()
            && let Some(entered) = new_next.checked_add((limit - 1) as u64)
            && let Some(pkt) = map.remove(&entered)
        {
            let offset = limit - 1;
            if self.window.len() <= offset {
                self.window.resize_with(offset + 1, || None);
            }
            debug_assert!(self.window[offset].is_none());
            self.window[offset] = Some(pkt);
            if map.is_empty() {
                self.overflow = None;
            }
        }
    }

    fn pop_next(&mut self, next: u64, limit: usize) -> Option<BudgetedBytes> {
        if self.count == 0 {
            return None;
        }
        if limit > 0 {
            if self.window.front().is_some_and(Option::is_some) {
                let pkt = self.window.pop_front().flatten();
                self.count -= 1;
                if self.count == 0 {
                    self.window.clear();
                    self.overflow = None;
                } else {
                    self.promote_into_window(next.wrapping_add(1), limit);
                }
                return pkt;
            }
            return None;
        }
        if let Some(map) = self.overflow.as_mut()
            && let Some(pkt) = map.remove(&next)
        {
            self.count -= 1;
            if map.is_empty() {
                self.overflow = None;
            }
            return Some(pkt);
        }
        None
    }

    fn advance_on_direct(&mut self, next: u64, limit: usize) {
        if self.count == 0 {
            return;
        }
        debug_assert!(self.window.front().is_none_or(Option::is_none));
        self.window.pop_front();
        self.promote_into_window(next.wrapping_add(1), limit);
    }
}

/// Reassembles packet uploads in sequence order, or follows a stream-up body.
struct Queue {
    packets: mpsc::Receiver<Packet>,
    early: EarlyPackets,
    next: u64,
    limit: usize,
    /// Multi-chunk packet currently draining chunk-by-chunk into `Stream`.
    current: Option<BudgetedBytes>,
    stream: Option<Upload>,
}

impl Queue {
    fn new(packets: mpsc::Receiver<Packet>, limit: usize) -> Self {
        Self {
            packets,
            early: EarlyPackets::new(),
            next: 0,
            limit,
            current: None,
            stream: None,
        }
    }

    fn consumed(&mut self, bytes: usize) {
        if let Some(stream) = &mut self.stream {
            stream.body.consumed(bytes);
        }
    }

    fn take_chunk_from_packet(&mut self, mut budgeted: BudgetedBytes) -> Option<Bytes> {
        match std::mem::replace(&mut budgeted.data, PacketData::Empty) {
            PacketData::Empty => None,
            PacketData::Single(bytes) => {
                drop(budgeted);
                (!bytes.is_empty()).then_some(bytes)
            }
            PacketData::Chunks(mut chunks) => {
                while let Some(chunk) = chunks.pop_front() {
                    if chunk.is_empty() {
                        continue;
                    }
                    if chunks.is_empty() {
                        drop(budgeted);
                    } else {
                        let remaining = budgeted.len.saturating_sub(chunk.len());
                        budgeted.release_excess(remaining);
                        budgeted.data = PacketData::Chunks(chunks);
                        self.current = Some(budgeted);
                    }
                    return Some(chunk);
                }
                None
            }
        }
    }

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        loop {
            if let Some(budgeted) = self.current.take()
                && let Some(chunk) = self.take_chunk_from_packet(budgeted)
            {
                return Poll::Ready(Some(Ok(chunk)));
            }
            if let Some(stream) = &mut self.stream {
                return stream.body.poll_data(cx);
            }
            if let Some(budgeted) = self.early.pop_next(self.next, self.limit) {
                self.next += 1;
                if let Some(chunk) = self.take_chunk_from_packet(budgeted) {
                    return Poll::Ready(Some(Ok(chunk)));
                }
                continue;
            }
            if self.early.len() > self.limit {
                return Poll::Ready(Some(Err(io::Error::other("packet queue is too large"))));
            }
            match ready!(self.packets.poll_recv(cx)) {
                Some(Packet::Data(seq, data)) => {
                    if seq == self.next {
                        self.early.advance_on_direct(self.next, self.limit);
                        self.next += 1;
                        if let Some(chunk) = self.take_chunk_from_packet(data) {
                            return Poll::Ready(Some(Ok(chunk)));
                        }
                        continue;
                    }
                    if seq > self.next {
                        self.early.insert(self.next, self.limit, seq, data);
                    }
                }
                Some(Packet::Stream(upload)) => self.stream = Some(upload),
                None => return Poll::Ready(None),
            }
        }
    }
}

enum Source {
    Body(Reader),
    Queue(Box<Queue>),
}

impl Source {
    fn tracks_flow_control(&self) -> bool {
        match self {
            Self::Body(Reader::H2(..)) => true,
            Self::Queue(queue) => {
                matches!(&queue.stream, Some(upload) if matches!(upload.body, Reader::H2(..)))
            }
            _ => false,
        }
    }

    fn consumed(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        match self {
            Self::Body(body) => body.consumed(bytes),
            Self::Queue(queue) => queue.consumed(bytes),
        }
    }
}

/// How often a silent HTTP/3 response is probed.
const PROBE: Duration = Duration::from_secs(15);

type H3Send = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

enum H3SendState {
    Idle(H3Send),
    /// A real `poll_write` chunk of `usize` bytes is in flight; the writer
    /// owns `fut`'s waker and `poll_write` has not yet returned `Ready(Ok(n))`.
    Sending(usize),
    /// An idle abandonment probe (`send_data(Bytes::new())`) is in flight.
    Probing,
    Finishing,
    Closed,
}

enum H3WriteReady {
    /// Ready to start a new send.
    Idle,
    /// A previously-pending chunk of `usize` bytes finished transmitting.
    Completed(usize),
}

async fn drive_h3_send(
    send: H3Send,
    data: Option<Bytes>,
) -> Result<H3Send, h3::error::StreamError> {
    struct ResetOnDrop(Option<H3Send>);
    impl Drop for ResetOnDrop {
        fn drop(&mut self) {
            // Reset the QUIC stream before `quinn::SendStream::drop` can emit
            // a clean `FIN` mid-HTTP/3-DATA-frame (which would abort the entire
            // HTTP/3 connection with `H3_FRAME_ERROR`).
            if let Some(mut send) = self.0.take() {
                send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }
        }
    }
    let mut guard = ResetOnDrop(Some(send));
    let res = match data {
        Some(buf) => guard.0.as_mut().unwrap().send_data(buf).await,
        None => guard.0.as_mut().unwrap().finish().await,
    };
    res?;
    Ok(guard.0.take().unwrap())
}

struct H3Sink {
    state: H3SendState,
    fut: ReusableBoxFuture<'static, Result<H3Send, h3::error::StreamError>>,
    /// Lazily-created 15s abandonment probe timer for `Source::Queue` tunnels.
    probe: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Set on every write so `poll_gone` postpones probing without calling
    /// `Instant::now()` on each chunk.
    wrote_since_probe: bool,
}

impl H3Sink {
    fn new(send: H3Send) -> Self {
        Self {
            state: H3SendState::Idle(send),
            fut: ReusableBoxFuture::new(std::future::pending()),
            probe: None,
            wrote_since_probe: false,
        }
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<H3WriteReady>> {
        match self.state {
            H3SendState::Idle(_) => Poll::Ready(Ok(H3WriteReady::Idle)),
            H3SendState::Sending(pending_len) => match self.fut.poll(cx) {
                Poll::Ready(Ok(send)) => {
                    self.state = H3SendState::Idle(send);
                    Poll::Ready(Ok(H3WriteReady::Completed(pending_len)))
                }
                Poll::Ready(Err(err)) => {
                    self.state = H3SendState::Closed;
                    Poll::Ready(Err(io::Error::other(err)))
                }
                Poll::Pending => Poll::Pending,
            },
            H3SendState::Probing => match self.fut.poll(cx) {
                Poll::Ready(Ok(send)) => {
                    self.state = H3SendState::Idle(send);
                    Poll::Ready(Ok(H3WriteReady::Idle))
                }
                Poll::Ready(Err(err)) => {
                    self.state = H3SendState::Closed;
                    Poll::Ready(Err(io::Error::other(err)))
                }
                Poll::Pending => Poll::Pending,
            },
            H3SendState::Finishing | H3SendState::Closed => {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
        }
    }

    fn start_send(
        &mut self,
        cx: &mut Context<'_>,
        data: Bytes,
        length: usize,
    ) -> Poll<io::Result<usize>> {
        let send = match std::mem::replace(&mut self.state, H3SendState::Closed) {
            H3SendState::Idle(send) => send,
            _ => unreachable!(),
        };
        self.wrote_since_probe = true;
        self.fut.set(drive_h3_send(send, Some(data)));
        match self.fut.poll(cx) {
            Poll::Ready(Ok(send)) => {
                self.state = H3SendState::Idle(send);
                Poll::Ready(Ok(length))
            }
            Poll::Ready(Err(err)) => {
                self.state = H3SendState::Closed;
                Poll::Ready(Err(io::Error::other(err)))
            }
            Poll::Pending => {
                self.state = H3SendState::Sending(length);
                Poll::Pending
            }
        }
    }

    fn poll_gone(&mut self, cx: &mut Context<'_>) -> bool {
        match &self.state {
            H3SendState::Closed => true,
            H3SendState::Sending(_) | H3SendState::Finishing => false,
            H3SendState::Probing => match self.fut.poll(cx) {
                Poll::Ready(Ok(send)) => {
                    self.state = H3SendState::Idle(send);
                    self.wrote_since_probe = false;
                    let next = tokio::time::Instant::now() + PROBE;
                    let probe = self
                        .probe
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(next)));
                    probe.as_mut().reset(next);
                    let _ = probe.as_mut().poll(cx);
                    false
                }
                Poll::Ready(Err(_)) => {
                    self.state = H3SendState::Closed;
                    true
                }
                Poll::Pending => false,
            },
            H3SendState::Idle(_) => {
                let Some(probe) = &mut self.probe else {
                    let mut sleep = Box::pin(tokio::time::sleep(PROBE));
                    self.wrote_since_probe = false;
                    let _ = sleep.as_mut().poll(cx);
                    self.probe = Some(sleep);
                    return false;
                };
                if probe.as_mut().poll(cx).is_pending() {
                    return false;
                }
                if self.wrote_since_probe {
                    self.wrote_since_probe = false;
                    probe.as_mut().reset(tokio::time::Instant::now() + PROBE);
                    let _ = probe.as_mut().poll(cx);
                    return false;
                }
                // h3 does not report a cancelled request until something is written, and
                // a tunnel whose client left must not wait for its origin to speak.
                let send = match std::mem::replace(&mut self.state, H3SendState::Closed) {
                    H3SendState::Idle(send) => send,
                    _ => unreachable!(),
                };
                self.fut.set(drive_h3_send(send, Some(Bytes::new())));
                match self.fut.poll(cx) {
                    Poll::Ready(Ok(send)) => {
                        self.state = H3SendState::Idle(send);
                        probe.as_mut().reset(tokio::time::Instant::now() + PROBE);
                        let _ = probe.as_mut().poll(cx);
                        false
                    }
                    Poll::Ready(Err(_)) => {
                        self.state = H3SendState::Closed;
                        true
                    }
                    Poll::Pending => {
                        self.state = H3SendState::Probing;
                        false
                    }
                }
            }
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.state {
            H3SendState::Sending(_) | H3SendState::Probing => match ready!(self.fut.poll(cx)) {
                Ok(send) => {
                    self.state = H3SendState::Idle(send);
                    Poll::Ready(Ok(()))
                }
                Err(err) => {
                    self.state = H3SendState::Closed;
                    Poll::Ready(Err(io::Error::other(err)))
                }
            },
            H3SendState::Finishing => {
                let res = ready!(self.fut.poll(cx));
                self.state = H3SendState::Closed;
                match res {
                    Ok(_) => Poll::Ready(Ok(())),
                    Err(err) => Poll::Ready(Err(io::Error::other(err))),
                }
            }
            H3SendState::Idle(_) | H3SendState::Closed => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &self.state {
                H3SendState::Sending(_) | H3SendState::Probing => match ready!(self.fut.poll(cx)) {
                    Ok(send) => self.state = H3SendState::Idle(send),
                    Err(err) => {
                        self.state = H3SendState::Closed;
                        return Poll::Ready(Err(io::Error::other(err)));
                    }
                },
                H3SendState::Idle(_) => {
                    let send = match std::mem::replace(&mut self.state, H3SendState::Closed) {
                        H3SendState::Idle(send) => send,
                        _ => unreachable!(),
                    };
                    self.fut.set(drive_h3_send(send, None));
                    self.state = H3SendState::Finishing;
                }
                H3SendState::Finishing => {
                    let res = ready!(self.fut.poll(cx));
                    self.state = H3SendState::Closed;
                    return match res {
                        Ok(_) => Poll::Ready(Ok(())),
                        Err(err) => Poll::Ready(Err(io::Error::other(err))),
                    };
                }
                H3SendState::Closed => return Poll::Ready(Ok(())),
            }
        }
    }
}

enum Sink {
    H2(SendStream<Bytes>),
    /// Direct HTTP/3 response stream without an intermediate channel or relay task.
    H3(Box<H3Sink>),
    /// An HTTP/1.1 response body channel, and word that it was dropped.
    Channel(Option<PollSender<Bytes>>, oneshot::Receiver<()>),
}

/// One tunnel, whatever requests carry its two directions.
pub struct Stream {
    source: Source,
    sink: Sink,
    pending: Bytes,
    /// Reused for outgoing payloads once the previous chunk has been written.
    outgoing: BytesMut,
    /// A write waits for capacity, and owns h2's one wakeup slot of the stream.
    writing: bool,
    closed: bool,
    /// How the upload ended, met while filling a read that already had data; the
    /// next read reports it.
    ended: Option<io::Result<()>>,
    /// Deadline for receiving the first non-empty bytes on a newly opened tunnel.
    /// Cleared as soon as initial data arrives.
    first_read_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Stream {
    fn new(source: Source, sink: Sink) -> Self {
        Self::with_first_read_timeout(source, sink, PRE_AUTH_TIMEOUT)
    }

    fn with_first_read_timeout(source: Source, sink: Sink, timeout: Duration) -> Self {
        Self {
            source,
            sink,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            writing: false,
            closed: false,
            ended: None,
            first_read_deadline: Some(Box::pin(tokio::time::sleep(timeout))),
        }
    }

    fn poll_source(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match &mut self.source {
            Source::Body(body) => body.poll_data(cx),
            Source::Queue(queue) => queue.poll_data(cx),
        }
    }

    /// Whether the client has abandoned the response.
    fn poll_gone(&mut self, cx: &mut Context<'_>) -> bool {
        match &mut self.sink {
            Sink::H2(send) => !self.writing && !self.closed && send.poll_reset(cx).is_ready(),
            Sink::H3(h3) => !self.closed && h3.poll_gone(cx),
            Sink::Channel(_, gone) => Pin::new(gone).poll(cx).is_ready(),
        }
    }

    fn finish(&mut self) {
        if !self.closed {
            self.closed = true;
            self.outgoing = BytesMut::new();
            match &mut self.sink {
                Sink::H2(send) => {
                    let _ = send.send_data(Bytes::new(), true);
                }
                Sink::H3(h3) => {
                    h3.state = H3SendState::Closed;
                    h3.fut.set(std::future::pending());
                }
                Sink::Channel(sender, _) => {
                    *sender = None;
                }
            }
        }
    }

    fn poll_acquire_write(
        &mut self,
        cx: &mut Context<'_>,
        requested: usize,
    ) -> Poll<io::Result<WriteAcquire>> {
        match &mut self.sink {
            Sink::Channel(sender, _) => {
                let Some(sender) = sender else {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                };
                match sender.poll_reserve(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(WriteAcquire::Ready(requested))),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                    Poll::Pending => Poll::Pending,
                }
            }
            Sink::H2(send) => {
                send.reserve_capacity(requested);
                let mut cap = send.capacity();
                while cap == 0 {
                    self.writing = true;
                    match send.poll_capacity(cx) {
                        Poll::Ready(Some(Ok(n))) => cap = n,
                        Poll::Ready(Some(Err(error))) => {
                            return Poll::Ready(Err(io::Error::other(error)));
                        }
                        Poll::Ready(None) => {
                            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                self.writing = false;
                Poll::Ready(Ok(WriteAcquire::Ready(cap.min(requested))))
            }
            Sink::H3(h3) => match ready!(h3.poll_ready(cx))? {
                H3WriteReady::Idle => Poll::Ready(Ok(WriteAcquire::Ready(requested))),
                H3WriteReady::Completed(len) => Poll::Ready(Ok(WriteAcquire::Completed(len))),
            },
        }
    }

    fn send_data(
        &mut self,
        cx: &mut Context<'_>,
        data: Bytes,
        length: usize,
    ) -> Poll<io::Result<usize>> {
        match &mut self.sink {
            Sink::Channel(Some(sender), _) => Poll::Ready(
                sender
                    .send_item(data)
                    .map(|()| length)
                    .map_err(|_| io::ErrorKind::BrokenPipe.into()),
            ),
            Sink::Channel(None, _) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Sink::H2(send) => Poll::Ready(
                send.send_data(data, false)
                    .map(|()| length)
                    .map_err(io::Error::other),
            ),
            Sink::H3(h3) => h3.start_send(cx, data, length),
        }
    }
}

enum WriteAcquire {
    Ready(usize),
    Completed(usize),
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Once the response is over the session is over, as in Xray: a packet-up
        // upload has no end of its own, so waiting for one only holds the tunnel,
        // its target connection and the queued packets until the idle reaper.
        if self.closed && self.pending.is_empty() && matches!(self.source, Source::Queue(_)) {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            if let Some(ended) = &mut self.ended {
                // EOF stays; an error is reported once, then reads see EOF.
                return Poll::Ready(std::mem::replace(ended, Ok(())));
            }
        }
        while self.pending.is_empty() {
            match self.poll_source(cx) {
                Poll::Ready(Some(data)) => {
                    let data = data?;
                    if !data.is_empty() {
                        self.first_read_deadline = None;
                    }
                    self.pending = data;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                // Nothing else ends an upload queue whose client has left.
                Poll::Pending if matches!(self.source, Source::Queue(_)) && self.poll_gone(cx) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if let Some(deadline) = &mut self.first_read_deadline
                        && deadline.as_mut().poll(cx).is_ready()
                    {
                        self.first_read_deadline = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "xhttp pre-auth tunnel timed out waiting for initial data",
                        )));
                    }
                    return Poll::Pending;
                }
            }
        }
        let mut consumed = 0usize;
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            if self.source.tracks_flow_control() {
                consumed += length;
            }
            // Fill the rest from chunks that have already arrived, so the target
            // gets one large write instead of one per DATA frame.
            if buffer.remaining() == 0 {
                break;
            }
            match self.poll_source(cx) {
                Poll::Ready(Some(Ok(data))) => self.pending = data,
                Poll::Ready(Some(Err(error))) => {
                    self.ended = Some(Err(error));
                    break;
                }
                Poll::Ready(None) => {
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Pending => break,
            }
        }
        self.source.consumed(consumed);
        Poll::Ready(Ok(()))
    }
}

#[inline]
fn ensure_outgoing_slab(outgoing: &mut BytesMut, needed: usize) {
    if outgoing.capacity() < needed {
        outgoing.reserve(OUTGOING_SLAB.max(needed));
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let stream = &mut *self;
        let length = match ready!(stream.poll_acquire_write(cx, buffer.len().min(CHUNK)))? {
            WriteAcquire::Ready(length) => length,
            WriteAcquire::Completed(len) => {
                return if len <= buffer.len() {
                    Poll::Ready(Ok(len))
                } else {
                    Poll::Ready(Err(io::Error::other(
                        "HTTP/3 write buffer shrank while send was pending",
                    )))
                };
            }
        };
        ensure_outgoing_slab(&mut stream.outgoing, length);
        stream.outgoing.extend_from_slice(&buffer[..length]);
        let data = stream.outgoing.split().freeze();
        stream.send_data(cx, data, length)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut requested = 0usize;
        for slice in bufs {
            requested = requested.saturating_add(slice.len()).min(CHUNK);
            if requested == CHUNK {
                break;
            }
        }
        if requested == 0 {
            return Poll::Ready(Ok(0));
        }
        let stream = &mut *self;
        let length = match ready!(stream.poll_acquire_write(cx, requested))? {
            WriteAcquire::Ready(length) => length,
            WriteAcquire::Completed(len) => {
                return if len <= requested {
                    Poll::Ready(Ok(len))
                } else {
                    Poll::Ready(Err(io::Error::other(
                        "HTTP/3 write buffer shrank while send was pending",
                    )))
                };
            }
        };
        ensure_outgoing_slab(&mut stream.outgoing, length);
        let mut remaining = length;
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            if slice.is_empty() {
                continue;
            }
            let take = slice.len().min(remaining);
            stream.outgoing.extend_from_slice(&slice[..take]);
            remaining -= take;
        }
        debug_assert_eq!(remaining, 0);
        let data = stream.outgoing.split().freeze();
        stream.send_data(cx, data, length)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.sink {
            Sink::H3(h3) => h3.poll_flush(cx),
            // Queued frames are driven independently by the HTTP/2 connection or response body task.
            Sink::H2(_) | Sink::Channel(_, _) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = &mut *self;
        stream.outgoing = BytesMut::new();
        match &mut stream.sink {
            Sink::H3(h3) => {
                let res = ready!(h3.poll_shutdown(cx));
                stream.closed = true;
                Poll::Ready(res)
            }
            Sink::H2(_) | Sink::Channel(_, _) => {
                stream.finish();
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

fn download_source(
    settings: &Arc<Settings>,
    body: Option<Reader>,
    session: Option<(String, Arc<Session>)>,
) -> Option<(Source, Option<Forget>)> {
    let Some((id, session)) = session else {
        return Some((Source::Body(body?), None));
    };
    let packets = session.queue.lock().unwrap().take()?;
    session.queue_taken.store(true, Release);
    session.budget.credit.mark_claimed();
    let queue = Queue::new(packets, settings.config.max_buffered);
    let forget = Forget {
        settings: settings.clone(),
        id,
        session,
    };
    Some((Source::Queue(Box::new(queue)), Some(forget)))
}

/// Takes one packet upload; the status to answer with.
async fn receive_packet(
    config: &Config,
    headers: &HeaderMap,
    declared: Option<u64>,
    body: Reader,
    session: &Session,
    seq: u64,
) -> Result<(StatusCode, bool)> {
    // Xray answers 400 to a bad header payload or an unreadable body.
    let Ok(header_data) = config.header_payload(headers) else {
        return Ok((StatusCode::BAD_REQUEST, false));
    };
    let wants_body = matches!(config.data_place, Place::Auto | Place::Body);
    let before = header_data.len();
    if before > config.max_post {
        return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
    }
    if wants_body {
        if declared.is_some_and(|length| length > config.max_post as u64) {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
        }
        if let Some(length) = declared
            && before
                .checked_add(length as usize)
                .is_none_or(|total| total > config.max_post)
        {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
        }
    }

    // Account for header-borne bytes and (when known) the declared body
    // before keeping the body in memory. Unknown-length bodies reserve one
    // bounded read chunk ahead and are reconciled to their actual length at
    // EOF. Any early return drops this reservation.
    let session_limit = session_buffer_limit(config);
    let deadline = tokio::time::Instant::now() + PACKET_READ_TIMEOUT;
    let mut reserved = BudgetedBytes::reservation(session);
    if !reserve_budget(&mut reserved, before, session_limit, deadline).await {
        return Ok((StatusCode::TOO_MANY_REQUESTS, false));
    }
    let mut builder = PacketBuilder::new(header_data);
    let mut total_len = before;
    if wants_body {
        // Never reserve the full untrusted Content-Length upfront before bytes
        // arrive; cap incremental budget reservations to CHUNK.
        let max_total = declared
            .map(|length| before.saturating_add(length as usize).min(config.max_post))
            .unwrap_or(config.max_post);
        let mut body = body;
        let deadline_sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline_sleep);
        let mut unreleased = 0usize;
        loop {
            // Make room for at most one bounded read chunk ahead before asking
            // the transport for it, so stalled uploads with large Content-Length
            // cannot exhaust the shared buffer budget before sending bytes.
            let target = total_len.saturating_add(CHUNK).min(max_total);
            if target > reserved.len {
                let extra = target - reserved.len;
                if !reserve_budget(&mut reserved, extra, session_limit, deadline).await {
                    return Ok((StatusCode::TOO_MANY_REQUESTS, false));
                }
            }
            let next = std::future::poll_fn(|cx| match body.poll_data(cx) {
                Poll::Ready(item) => Poll::Ready(Ok(item)),
                Poll::Pending => {
                    if unreleased != 0 {
                        body.consumed(unreleased);
                        unreleased = 0;
                    }
                    if deadline_sleep.as_mut().poll(cx).is_ready() {
                        Poll::Ready(Err(()))
                    } else {
                        Poll::Pending
                    }
                }
            })
            .await;
            let chunk = match next {
                Err(()) => return Ok((StatusCode::REQUEST_TIMEOUT, false)),
                Ok(None) => {
                    if unreleased != 0 {
                        body.consumed(unreleased);
                    }
                    break;
                }
                Ok(Some(Err(_))) => return Ok((StatusCode::BAD_REQUEST, false)),
                Ok(Some(Ok(chunk))) => chunk,
            };
            if chunk.is_empty() {
                continue;
            }
            let Some(new_len) = total_len
                .checked_add(chunk.len())
                .filter(|length| *length <= config.max_post)
            else {
                return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
            };
            if new_len > reserved.len {
                // A transport delivered a chunk larger than the reserved
                // read-ahead window. Account for the difference before
                // retaining it in the packet buffer.
                let extra = new_len - reserved.len;
                if !reserve_budget(&mut reserved, extra, session_limit, deadline).await {
                    return Ok((StatusCode::TOO_MANY_REQUESTS, false));
                }
            }
            let chunk_len = chunk.len();
            builder.push(chunk);
            total_len = new_len;
            unreleased += chunk_len;
            if unreleased >= CHUNK {
                body.consumed(unreleased);
                unreleased = 0;
            }
        }
    }
    if total_len > config.max_post {
        return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
    }
    let empty_body = total_len == before;
    reserved.release_excess(total_len);
    debug_assert_eq!(reserved.len, total_len);
    reserved.data = builder.finish();
    // Xray holds up to scMaxBufferedPosts packets per session and blocks the POST
    // when the queue is full; wait for the tunnel to drain instead of failing it.
    if session.has_stream.load(Relaxed)
        || session
            .packets
            .send(Packet::Data(seq, reserved))
            .await
            .is_err()
    {
        return Ok((StatusCode::INTERNAL_SERVER_ERROR, false));
    }
    Ok((StatusCode::OK, empty_body))
}

/// Gives a stream-up body to the session; resolves when the tunnel drops it.
async fn offer_stream(body: Reader, session: &Session) -> Option<oneshot::Receiver<()>> {
    if session.has_stream.swap(true, Relaxed) {
        return None;
    }
    let (done, finished) = oneshot::channel();
    let upload = Upload { body, _done: done };
    session.packets.send(Packet::Stream(upload)).await.ok()?;
    Some(finished)
}

/// Waits for the tunnel to let go of a stream-up body, sending padding as asked.
async fn keep_answering<F, R>(
    config: &Config,
    mut finished: oneshot::Receiver<()>,
    keepalive: bool,
    mut send: F,
) where
    F: FnMut(Bytes) -> R,
    R: Future<Output = bool>,
{
    loop {
        let pause = Duration::from_secs(config.stream_up_secs.random() as u64);
        tokio::select! {
            _ = &mut finished => return,
            () = tokio::time::sleep(pause), if keepalive && !pause.is_zero() => {
                if !send(vec![b'X'; config.padding.random()].into()).await {
                    return;
                }
            }
        }
    }
}

pub fn server_builder() -> h2::server::Builder {
    // Starts at the small base window (64 KiB) so many unread uploads stay bounded;
    // `serve_h2` grows it adaptively via BDP within the process-wide window budget.
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(H2_WINDOW)
        .initial_connection_window_size(crate::transport::H2_CONNECTION_WINDOW)
        // Go's default; a client holding one connection puts every flow on it.
        .max_concurrent_streams(250)
        .max_header_list_size(16 * 1024)
        .max_frame_size(64 * 1024)
        // Double-buffered (2 * CHUNK) so a second 64 KiB write pipelines
        // without hitting Poll::Pending while the first flushes.
        .max_send_buffer_size(128 * 1024);
    builder
}

/// A connection whose first bytes were read to tell the protocol.
pub struct Prefixed {
    prefix: Bytes,
    inner: Box<dyn crate::backend::Tunnel>,
}

impl Prefixed {
    pub fn new<S>(prefix: impl Into<Bytes>, inner: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_boxed(prefix, Box::new(inner))
    }

    pub(crate) fn from_boxed(
        prefix: impl Into<Bytes>,
        inner: Box<dyn crate::backend::Tunnel>,
    ) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let length = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..length]);
            self.prefix.advance(length);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, slices)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serves one connection. `trusted` names the headers that make
/// X-Forwarded-For believable, and each tunnel is told the client it names.
pub async fn serve<F, R>(
    mut stream: Box<dyn crate::backend::Tunnel>,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    // Cleartext inbounds speak both protocols, as Go's server does.
    let mut prefix = Vec::with_capacity(256);
    timeout(crate::CONNECT_TIMEOUT, async {
        while prefix.len() < PREFACE.len() && PREFACE.starts_with(&prefix) {
            if stream.read_buf(&mut prefix).await? == 0 {
                break;
            }
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    if prefix.is_empty() {
        return Ok(());
    }
    let h2 = prefix.starts_with(PREFACE);
    let stream = Prefixed::from_boxed(prefix, stream);
    if h2 {
        serve_h2(Box::new(stream), settings, trusted, handle).await
    } else {
        serve_h1(stream, settings, trusted, handle).await
    }
}

async fn serve_h2<F, R>(
    stream: Box<dyn crate::backend::Tunnel>,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut builder = server_builder();
    builder.max_header_list_size(header_limit(&settings.config) as u32);
    let mut connection = timeout(crate::CONNECT_TIMEOUT, builder.handshake(stream)).await??;
    let mut requests = JoinSet::new();
    let received = Arc::new(bdp::Received::default());
    // Streams take up a new window as they read (`bdp::StreamWindow`).
    let (grown, _window) = watch::channel(H2_WINDOW);
    let mut estimator = JoinSet::new();
    if let Some(ping_pong) = connection.ping_pong() {
        estimator.spawn(bdp::run(
            ping_pong,
            received.clone(),
            H2_WINDOW,
            bdp::STREAM_WINDOW_LIMIT,
            grown,
            None,
            true,
        ));
    }
    loop {
        let request = tokio::select! {
            request = connection.accept() => request,
            _ = requests.join_next(), if !requests.is_empty() => continue,
            _ = tokio::time::sleep(IDLE), if requests.is_empty() => return Ok(()),
        };
        let Some(request) = request else { break };
        let (request, mut reply) = request?;
        let (parts, mut body) = request.into_parts();
        let (act, use_download_config) = action(settings, &parts);
        let active_config = settings.response_config(use_download_config);
        match act {
            Action::Refuse(code) => {
                if let Err(error) = send_h2_refuse(active_config, &parts, &mut reply, code) {
                    crate::log::emit(
                        crate::log::session_level(&error),
                        "transport/internet/splithttp",
                        &format!("request failed: {error:#}"),
                    );
                }
            }
            Action::Preflight => {
                if let Err(error) =
                    send_h2_refuse(active_config, &parts, &mut reply, StatusCode::OK)
                {
                    crate::log::emit(
                        crate::log::session_level(&error),
                        "transport/internet/splithttp",
                        &format!("request failed: {error:#}"),
                    );
                }
            }
            Action::Packet(session, seq) => {
                let settings = settings.clone();
                let received = received.clone();
                let guard = received.track_stream();
                let window = bdp::StreamWindow::open(body.flow_control(), &received);
                let reader = Reader::H2(body, received, guard, window);
                requests.spawn(async move {
                    // A peer can cancel a single stream while the HTTP/2 connection stays open.
                    if let Err(error) =
                        h2_packet_request(settings, parts, reader, reply, session, seq).await
                    {
                        crate::log::emit(
                            crate::log::session_level(&error),
                            "transport/internet/splithttp",
                            &format!("request failed: {error:#}"),
                        );
                    }
                });
            }
            Action::StreamUp(session, keepalive) => {
                let settings = settings.clone();
                let received = received.clone();
                let guard = received.track_stream();
                let window = bdp::StreamWindow::open(body.flow_control(), &received);
                let reader = Reader::H2(body, received, guard, window);
                requests.spawn(async move {
                    if let Err(error) =
                        h2_stream_up_request(settings, parts, reader, reply, session, keepalive)
                            .await
                    {
                        crate::log::emit(
                            crate::log::session_level(&error),
                            "transport/internet/splithttp",
                            &format!("request failed: {error:#}"),
                        );
                    }
                });
            }
            Action::Download(session) => {
                let forwarded = crate::ws::forwarded_client_ip(&parts.headers, trusted);
                let reader = if session.is_none() {
                    let received = received.clone();
                    let guard = received.track_stream();
                    let window = bdp::StreamWindow::open(body.flow_control(), &received);
                    Some(Reader::H2(body, received, guard, window))
                } else {
                    None
                };
                let (settings, handle) = (settings.clone(), handle.clone());
                requests.spawn(async move {
                    let tunnel = |stream| handle(stream, forwarded);
                    if let Err(error) = h2_download_request(
                        settings,
                        use_download_config,
                        parts,
                        reader,
                        reply,
                        session,
                        tunnel,
                    )
                    .await
                    {
                        crate::log::emit(
                            crate::log::session_level(&error),
                            "transport/internet/splithttp",
                            &format!("request failed: {error:#}"),
                        );
                    }
                });
            }
        }
    }
    Ok(())
}

fn send_h2_refuse(
    config: &Config,
    parts: &Parts,
    reply: &mut SendResponse<Bytes>,
    code: StatusCode,
) -> Result<()> {
    // Xray answers a foreign host or path with a bare 404, before any header.
    let builder = if code == StatusCode::NOT_FOUND {
        Response::builder().status(code)
    } else {
        base_headers(config, parts, code)
    };
    reply
        .send_response(builder.body(())?, true)
        .map(drop)
        .map_err(anyhow::Error::from)
}

async fn h2_packet_request(
    settings: Arc<Settings>,
    parts: Parts,
    body: Reader,
    mut reply: SendResponse<Bytes>,
    session: Arc<Session>,
    seq: u64,
) -> Result<()> {
    let config = &settings.config;
    let declared = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse().ok());
    let (code, uncached) =
        receive_packet(config, &parts.headers, declared, body, &session, seq).await?;
    let mut response = base_headers(config, &parts, code);
    if uncached {
        response = response.header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    reply.send_response(response.body(())?, true)?;
    Ok(())
}

async fn h2_stream_up_request(
    settings: Arc<Settings>,
    parts: Parts,
    body: Reader,
    mut reply: SendResponse<Bytes>,
    session: Arc<Session>,
    keepalive: bool,
) -> Result<()> {
    let config = &settings.config;
    let Some(finished) = offer_stream(body, &session).await else {
        return send_h2_refuse(config, &parts, &mut reply, StatusCode::CONFLICT);
    };
    let response = unbuffered(base_headers(config, &parts, StatusCode::OK)).body(())?;
    let mut send = reply.send_response(response, false)?;
    keep_answering(config, finished, keepalive, |padding| {
        std::future::ready(send.send_data(padding, false).is_ok())
    })
    .await;
    let _ = send.send_data(Bytes::new(), true);
    Ok(())
}

async fn h2_download_request<R: Future<Output = Result<()>>>(
    settings: Arc<Settings>,
    use_download_config: bool,
    parts: Parts,
    body: Option<Reader>,
    mut reply: SendResponse<Bytes>,
    session: Option<(String, Arc<Session>)>,
    tunnel: impl FnOnce(Stream) -> R,
) -> Result<()> {
    let config = settings.response_config(use_download_config);
    let Ok(_slot) = settings.store.slots.clone().try_acquire_owned() else {
        return send_h2_refuse(config, &parts, &mut reply, StatusCode::SERVICE_UNAVAILABLE);
    };
    let Some((source, _forget)) = download_source(&settings, body, session) else {
        return send_h2_refuse(config, &parts, &mut reply, StatusCode::CONFLICT);
    };
    let response =
        download_headers(config, base_headers(config, &parts, StatusCode::OK)).body(())?;
    let send = reply.send_response(response, false)?;
    if let Err(error) = tunnel(Stream::new(source, Sink::H2(send))).await {
        crate::log::emit(
            crate::log::session_level(&error),
            "transport/internet/splithttp",
            &format!("session rejected or closed: {error:#}"),
        );
    }
    Ok(())
}

fn header_limit(config: &Config) -> usize {
    // Go allows a little over the configured bytes.
    config.max_header.saturating_add(4096).max(16 * 1024)
}

/// A response body fed through a bounded zero-copy `Bytes` channel.
struct Reply {
    rx: Option<mpsc::Receiver<Bytes>>,
    _dropped: Option<oneshot::Sender<()>>,
}

impl Reply {
    fn empty() -> Self {
        Self {
            rx: None,
            _dropped: None,
        }
    }
}

impl Body for Reply {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = &mut *self;
        loop {
            let Some(rx) = &mut this.rx else {
                return Poll::Ready(None);
            };
            match ready!(rx.poll_recv(cx)) {
                Some(bytes) if bytes.is_empty() => continue,
                Some(bytes) => return Poll::Ready(Some(Ok(Frame::data(bytes)))),
                None => {
                    this.rx = None;
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.rx.is_none()
    }
}

async fn serve_h1<F, R>(
    stream: Prefixed,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let service = hyper::service::service_fn(|request: http::Request<Incoming>| {
        let (parts, body) = request.into_parts();
        let forwarded = crate::ws::forwarded_client_ip(&parts.headers, trusted);
        let (action, use_download_config) = action(settings, &parts);
        let (settings, handle) = (settings.clone(), handle.clone());
        async move {
            let tunnel = move |stream| handle(stream, forwarded);
            let declared = body.size_hint().exact();
            let body = Reader::H1(body);
            piped_request(
                settings,
                use_download_config,
                parts,
                declared,
                body,
                action,
                tunnel,
            )
            .await
        }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(IDLE)
        .max_buf_size(header_limit(&settings.config))
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await?;
    Ok(())
}

/// Answers an HTTP/1.1 request whose response body hyper drives via [`Reply`].
async fn piped_request<F, R>(
    settings: Arc<Settings>,
    use_download_config: bool,
    parts: Parts,
    declared: Option<u64>,
    body: Reader,
    action: Action,
    tunnel: F,
) -> Result<Response<Reply>>
where
    F: FnOnce(Stream) -> R,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let config = settings.response_config(use_download_config);
    let status = |status| base_headers(config, &parts, status);
    let refuse = |code| {
        let builder = if code == StatusCode::NOT_FOUND {
            Response::builder().status(code)
        } else {
            status(code)
        };
        Ok(builder.body(Reply::empty())?)
    };
    // A response body and the bounded channel that feeds it.
    let streamed = || {
        let (tx, rx) = mpsc::channel::<Bytes>(16);
        let (dropped, gone) = oneshot::channel();
        let reply = Reply {
            rx: Some(rx),
            _dropped: Some(dropped),
        };
        (tx, gone, reply)
    };
    match action {
        Action::Refuse(code) => refuse(code),
        Action::Preflight => refuse(StatusCode::OK),
        Action::Packet(session, seq) => {
            let (code, uncached) =
                receive_packet(config, &parts.headers, declared, body, &session, seq).await?;
            let mut response = status(code);
            if uncached {
                response = response.header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            Ok(response.body(Reply::empty())?)
        }
        Action::StreamUp(session, keepalive) => {
            let Some(finished) = offer_stream(body, &session).await else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = unbuffered(status(StatusCode::OK));
            let (send, mut gone, reply) = streamed();
            let settings = settings.clone();
            tokio::spawn(async move {
                let wait = keep_answering(&settings.config, finished, keepalive, |bytes| {
                    let send = send.clone();
                    async move { send.send(bytes).await.is_ok() }
                });
                tokio::select! {
                    () = wait => {}
                    _ = &mut gone => {}
                }
            });
            Ok(response.body(reply)?)
        }
        Action::Download(session) => {
            let Ok(slot) = settings.store.slots.clone().try_acquire_owned() else {
                return refuse(StatusCode::SERVICE_UNAVAILABLE);
            };
            let Some((source, forget)) = download_source(&settings, Some(body), session) else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = download_headers(config, status(StatusCode::OK));
            let (send, gone, reply) = streamed();
            let run = tunnel(Stream::new(
                source,
                Sink::Channel(Some(PollSender::new(send)), gone),
            ));
            tokio::spawn(async move {
                let _held = (slot, forget);
                if let Err(error) = run.await {
                    crate::log::emit(
                        crate::log::session_level(&error),
                        "transport/internet/splithttp",
                        &format!("session rejected or closed: {error:#}"),
                    );
                }
            });
            Ok(response.body(reply)?)
        }
    }
}

/// Serves one QUIC connection.
pub async fn serve_h3<F, R>(
    connection: quinn::Connection,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut http: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .send_grease(false)
        .max_field_section_size(header_limit(&settings.config) as u64)
        .build(h3_quinn::Connection::new(connection))
        .await?;
    let trusted: Arc<[String]> = Arc::from(trusted);
    let mut requests = JoinSet::new();
    loop {
        let resolver = tokio::select! {
            _ = requests.join_next(), if !requests.is_empty() => continue,
            accepted = http.accept() => match accepted {
                Ok(Some(resolver)) => resolver,
                Ok(None) => return Ok(()),
                Err(error) if error.is_h3_no_error() => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        };
        let (settings, trusted, handle) = (settings.clone(), Arc::clone(&trusted), handle.clone());
        requests.spawn(async move {
            if let Err(error) = h3_request(resolver, settings, trusted, handle).await {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("request failed: {error:#}"),
                );
            }
        });
    }
}

async fn h3_request<F, R>(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    settings: Arc<Settings>,
    trusted: Arc<[String]>,
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R,
    R: Future<Output = Result<()>>,
{
    let (request, stream) = resolver.resolve_request().await?;
    let (parts, ()) = request.into_parts();
    let (action, use_download_config) = action(&settings, &parts);
    let (mut send, receive) = stream.split();
    let config = settings.response_config(use_download_config);
    let status = |code| base_headers(config, &parts, code);
    match action {
        Action::Refuse(code) => {
            let builder = if code == StatusCode::NOT_FOUND {
                Response::builder().status(code)
            } else {
                status(code)
            };
            send.send_response(builder.body(())?).await?;
            send.finish().await?;
            Ok(())
        }
        Action::Preflight => {
            send.send_response(status(StatusCode::OK).body(())?).await?;
            send.finish().await?;
            Ok(())
        }
        Action::Packet(session, seq) => {
            let declared = parts
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()?.parse().ok());
            let (code, uncached) = Box::pin(receive_packet(
                config,
                &parts.headers,
                declared,
                Reader::H3(receive),
                &session,
                seq,
            ))
            .await?;
            let mut response = status(code);
            if uncached {
                response = response.header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            send.send_response(response.body(())?).await?;
            send.finish().await?;
            Ok(())
        }
        Action::StreamUp(session, keepalive) => {
            let Some(mut finished) = Box::pin(offer_stream(Reader::H3(receive), &session)).await
            else {
                send.send_response(status(StatusCode::CONFLICT).body(())?)
                    .await?;
                send.finish().await?;
                return Ok(());
            };
            let response = unbuffered(status(StatusCode::OK)).body(())?;
            send.send_response(response).await?;
            loop {
                let pause = Duration::from_secs(config.stream_up_secs.random() as u64);
                tokio::select! {
                    _ = &mut finished => break,
                    () = tokio::time::sleep(pause), if keepalive && !pause.is_zero() => {
                        if send
                            .send_data(vec![b'X'; config.padding.random()].into())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send.finish().await;
            Ok(())
        }
        Action::Download(session) => {
            let Ok(_slot) = settings.store.slots.clone().try_acquire_owned() else {
                send.send_response(status(StatusCode::SERVICE_UNAVAILABLE).body(())?)
                    .await?;
                send.finish().await?;
                return Ok(());
            };
            let body = session.is_none().then(|| Reader::H3(receive));
            let Some((source, _forget)) = download_source(&settings, body, session) else {
                send.send_response(status(StatusCode::CONFLICT).body(())?)
                    .await?;
                send.finish().await?;
                return Ok(());
            };
            let forwarded = crate::ws::forwarded_client_ip(&parts.headers, &trusted);
            let response = download_headers(config, status(StatusCode::OK)).body(())?;
            send.send_response(response).await?;
            if let Err(error) = handle(
                Stream::new(source, Sink::H3(Box::new(H3Sink::new(send)))),
                forwarded,
            )
            .await
            {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("session rejected or closed: {error:#}"),
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod window_tests {
    use std::future::poll_fn;

    use super::*;

    /// Bytes an HTTP/2 client may upload before the server application reads anything.
    pub(crate) async fn upload_credit(builder: h2::server::Builder) -> usize {
        let (client, server) = tokio::io::duplex(8 << 20);
        let server = tokio::spawn(async move {
            let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
            let mut held = Vec::new();
            while let Some(request) = connection.accept().await {
                held.push(request);
            }
        });
        let (client, connection) = h2::client::Builder::new()
            .max_send_buffer_size(32 << 20)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut client = client.ready().await.unwrap();
        // Let the server's SETTINGS and WINDOW_UPDATE arrive first.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let request = http::Request::post("http://example.test/x")
            .body(())
            .unwrap();
        let (_response, mut send) = client.send_request(request, false).unwrap();
        send.reserve_capacity(32 << 20);
        let mut credit = 0;
        while let Ok(Some(Ok(size))) = timeout(
            Duration::from_millis(100),
            poll_fn(|cx| send.poll_capacity(cx)),
        )
        .await
        {
            credit = size;
        }
        driver.abort();
        server.abort();
        credit
    }

    /// SETTINGS_MAX_CONCURRENT_STREAMS as the client sees it.
    async fn stream_limit(builder: h2::server::Builder) -> usize {
        let (client, server) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
            while connection.accept().await.is_some() {}
        });
        let (_client, mut connection) = h2::client::handshake::<_>(client).await.unwrap();
        let _ = timeout(Duration::from_millis(100), &mut connection).await;
        let limit = connection.max_concurrent_send_streams();
        server.abort();
        limit
    }

    // An upload whose target reads nothing keeps its stream's window; the connection
    // must have room left for the other streams.
    #[tokio::test]
    async fn unread_uploads_do_not_stop_the_others() {
        let (client, server) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut connection = server_builder()
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            let mut unread = Vec::new();
            while let Some(request) = connection.accept().await {
                unread.push(request);
            }
        });
        let (client, connection) = h2::client::Builder::new()
            .max_send_buffer_size(32 << 20)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut held = Vec::new();
        // The last of these must still be able to send.
        for stream in 0..40 {
            let mut client = client.clone().ready().await.unwrap();
            let request = http::Request::post("http://example.test/x")
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();
            let mut left = H2_WINDOW as usize;
            while left > 0 {
                send.reserve_capacity(left);
                let capacity =
                    timeout(Duration::from_secs(2), poll_fn(|cx| send.poll_capacity(cx)))
                        .await
                        .unwrap_or_else(|_| {
                            panic!("stream {stream} stalled behind unread uploads")
                        });
                let size = capacity.unwrap().unwrap().min(left);
                send.send_data(vec![0; size].into(), false).unwrap();
                left -= size;
            }
            held.push((response, send));
        }
        driver.abort();
        server.abort();
    }

    // A client holding one connection (XMUX, gRPC) puts every flow on it.
    #[tokio::test]
    async fn stream_limits_match_the_go_servers() {
        assert_eq!(stream_limit(server_builder()).await, 250);
        assert!(stream_limit(crate::grpc::server_builder()).await >= u32::MAX as usize);
    }

    // Both XHTTP and gRPC servers start with the bounded base window and grow
    // adaptively via BDP within the process-wide window budget.
    #[tokio::test]
    async fn xhttp_upload_window_covers_h2_refresh_lag() {
        assert_eq!(upload_credit(server_builder()).await, H2_WINDOW as usize);
    }

    #[tokio::test]
    async fn grpc_upload_window_is_bounded() {
        assert_eq!(
            upload_credit(crate::grpc::server_builder()).await,
            bdp::H2_BASE_WINDOW as usize
        );
    }

    #[tokio::test]
    async fn xhttp_server_unread_uploads_stay_within_memory_budget() {
        let credit = upload_credit(server_builder()).await;
        assert!(
            credit <= 128 << 10,
            "initial XHTTP server stream window is {credit} bytes (expected <= 128 KiB)"
        );
    }

    #[tokio::test]
    async fn grpc_server_unread_uploads_stay_within_memory_budget() {
        let credit = upload_credit(crate::grpc::server_builder()).await;
        assert!(
            credit <= 128 << 10,
            "initial gRPC server stream window is {credit} bytes (expected <= 128 KiB)"
        );
    }

    // A packet-up upload has no end of its own: the session ends with its response,
    // as in Xray, instead of waiting for the idle reaper with its target connection.
    #[tokio::test]
    async fn a_finished_response_ends_a_packet_upload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (packets, queue) = mpsc::channel(4);
        let queue = Queue::new(queue, 4);
        let (tx, _rx) = mpsc::channel(2);
        let (_dropped, gone) = oneshot::channel();
        let mut stream = Stream::new(
            Source::Queue(Box::new(queue)),
            Sink::Channel(Some(PollSender::new(tx)), gone),
        );
        let mut byte = [0u8; 1];
        // The sender stays alive, as the session's does: nothing ends the read.
        assert!(
            timeout(Duration::from_millis(50), stream.read(&mut byte))
                .await
                .is_err()
        );
        stream.shutdown().await.unwrap();
        let read = timeout(Duration::from_secs(1), stream.read(&mut byte)).await;
        assert_eq!(read.unwrap().unwrap(), 0);
        drop(packets);
    }

    // Packets that have already arrived fill one read; the end of the upload is
    // reported by the next read, after the data.
    #[tokio::test]
    async fn a_read_takes_every_packet_that_has_arrived() {
        use tokio::io::AsyncReadExt;
        let (packets, queue) = mpsc::channel(8);
        let queue = Queue::new(queue, 8);
        let global = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let budget = Arc::new(SessionBudget::new(global));
        for seq in 0..3u64 {
            let data = BudgetedBytes {
                data: PacketData::Single(Bytes::from(vec![seq as u8; 1000])),
                len: 0,
                budget: budget.clone(),
            };
            packets.send(Packet::Data(seq, data)).await.unwrap();
        }
        drop(packets);
        let (tx, _rx) = mpsc::channel(2);
        let (_dropped, gone) = oneshot::channel();
        let mut stream = Stream::new(
            Source::Queue(Box::new(queue)),
            Sink::Channel(Some(PollSender::new(tx)), gone),
        );
        let mut buffer = [0u8; 2500];
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 2500);
        assert!(buffer[..1000].iter().all(|&b| b == 0));
        assert!(buffer[1000..2000].iter().all(|&b| b == 1));
        assert!(buffer[2000..].iter().all(|&b| b == 2));
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 500);
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn upload_reservations_are_accounted_before_reading_and_released_on_drop() {
        let (packets, _queue) = mpsc::channel(1);
        let budget = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let session = Session {
            packets,
            queue: Mutex::new(None),
            queue_taken: AtomicBool::new(true),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            budget: Arc::new(SessionBudget::new(budget.clone())),
        };
        session.budget.credit.mark_claimed();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let mut reserved = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut reserved, 100, 10_000, deadline).await);
        assert!(reserve_budget(&mut reserved, 150, 10_000, deadline).await);
        assert_eq!(reserved.len, 250);
        assert_eq!(session.budget.session.used(), 250);
        // Large global budget borrows a single quantum for the claimed session.
        assert_eq!(budget.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(budget.used() - session.budget.credit.local_available(), 250);
        reserved.release_excess(120);
        assert_eq!(session.budget.session.used(), 120);
        assert_eq!(budget.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(budget.used() - session.budget.credit.local_available(), 120);
        drop(reserved);
        assert_eq!(session.budget.session.used(), 0);
        assert_eq!(session.budget.credit.local_available(), 0);
        assert_eq!(budget.used(), 0);

        // A full global budget refuses new reservations without charging the
        // session counter; callers cannot retain an unaccounted read buffer.
        budget.bytes.store(MAX_BUFFERED_BYTES, Release);
        let mut blocked = BudgetedBytes::reservation(&session);
        assert!(
            !reserve_budget(
                &mut blocked,
                1,
                MAX_SESSION_BUFFERED_BYTES,
                tokio::time::Instant::now() + Duration::from_millis(20),
            )
            .await
        );
        assert_eq!(blocked.len, 0);
        assert_eq!(session.budget.session.used(), 0);
        assert_eq!(session.budget.session.waiters.load(Acquire), 0);
        assert_eq!(budget.waiters.load(Acquire), 0);
        drop(blocked);
        assert_eq!(budget.used(), MAX_BUFFERED_BYTES);
    }

    #[tokio::test]
    async fn budget_waiters_are_scoped_per_session_and_cleaned_up() {
        let (packets, _queue) = mpsc::channel(1);
        let global = Arc::new(ByteBudget::new());
        let session = Session {
            packets,
            queue: Mutex::new(None),
            queue_taken: AtomicBool::new(true),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            budget: Arc::new(SessionBudget::new(global.clone())),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut held = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut held, 1000, 1000, deadline).await);
        assert_eq!(session.budget.session.waiters.load(Acquire), 0);
        assert_eq!(global.waiters.load(Acquire), 0);

        let mut waiter = BudgetedBytes::reservation(&session);
        let task = tokio::spawn(async move {
            let ok = reserve_budget(&mut waiter, 500, 1000, deadline).await;
            (ok, waiter.len)
        });
        // Wait until the waiter registers on the session budget only.
        for _ in 0..50 {
            if session.budget.session.waiters.load(Acquire) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(session.budget.session.waiters.load(Acquire), 1);
        assert_eq!(global.waiters.load(Acquire), 0);

        drop(held);
        let (ok, len) = task.await.unwrap();
        assert!(ok);
        assert_eq!(len, 500);
        assert_eq!(session.budget.session.waiters.load(Acquire), 0);
        assert_eq!(global.waiters.load(Acquire), 0);
    }

    #[test]
    fn session_budget_covers_a_full_reorder_window() {
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        // Default 30 posts of 1 MB: more than the old fixed 8 MiB, under the global cap.
        assert_eq!(session_buffer_limit(&config), 30 * 1_000_000);
        assert!(session_buffer_limit(&config) <= MAX_BUFFERED_BYTES);
        let budget = ByteBudget::new();
        assert!(budget.try_reserve(20_000_000, session_buffer_limit(&config)));
        assert!(!budget.try_reserve(20_000_000, session_buffer_limit(&config)));
    }

    #[tokio::test]
    async fn pre_auth_tunnel_times_out_without_initial_data() {
        let (_packets, queue_rx) = mpsc::channel(4);
        let source = Source::Queue(Box::new(Queue::new(queue_rx, 4)));
        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let mut stream = Stream::with_first_read_timeout(
            source,
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
            Duration::from_millis(40),
        );
        let mut buf = [0u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn pre_auth_tunnel_clears_timeout_after_initial_data() {
        let (packets, queue_rx) = mpsc::channel(4);
        let source = Source::Queue(Box::new(Queue::new(queue_rx, 4)));
        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let mut stream = Stream::with_first_read_timeout(
            source,
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
            Duration::from_millis(50),
        );

        let global = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let budget = Arc::new(SessionBudget::new(global));
        packets
            .send(Packet::Data(
                0,
                BudgetedBytes {
                    data: PacketData::Single(Bytes::from_static(b"hello")),
                    len: 0,
                    budget: budget.clone(),
                },
            ))
            .await
            .unwrap();

        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");

        // Wait past the initial pre-auth timeout; subsequent reads must still succeed.
        tokio::time::sleep(Duration::from_millis(70)).await;
        packets
            .send(Packet::Data(
                1,
                BudgetedBytes {
                    data: PacketData::Single(Bytes::from_static(b"world")),
                    len: 0,
                    budget,
                },
            ))
            .await
            .unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world");
    }

    #[tokio::test]
    async fn server_side_download_settings_split_session() {
        let cfg = Config::parse(serde_json::json!({
            "path": "/upload",
            "mode": "packet-up",
            "downloadSettings": {
                "address": "127.0.0.1",
                "port": 8444,
                "xhttpSettings": {
                    "path": "/download",
                    "host": "dl.example.com"
                }
            }
        }))
        .unwrap();
        assert!(cfg.download_server.is_some());
        let dl_cfg = cfg.download_server.as_ref().unwrap();
        assert_eq!(dl_cfg.address.as_deref(), Some("127.0.0.1"));
        assert_eq!(dl_cfg.port, Some(8444));
        assert_eq!(dl_cfg.xhttp.path, "/download/");
        assert_eq!(dl_cfg.xhttp.host, "dl.example.com");

        let upload_settings = Arc::new(Settings::new(cfg));
        let download_settings = upload_settings.download_settings().unwrap();

        let pad = "X".repeat(120);
        // 1. Upload POST packet-up on upload_settings creates session "sess-42".
        let up_req = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/upload/sess-42/0?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let up_session = match action(&upload_settings, &up_req) {
            (Action::Packet(sess, 0), false) => sess,
            _ => panic!("expected Action::Packet on primary config for upload"),
        };

        // 2. Download GET on companion download_settings correlates to the exact same Session.
        let dl_req = http::Request::builder()
            .method(Method::GET)
            .uri(format!("/download/sess-42?x_padding={pad}"))
            .header(HOST, "dl.example.com")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let dl_session = match action(&download_settings, &dl_req) {
            (Action::Download(Some((id, sess))), false) => {
                assert_eq!(id, "sess-42");
                sess
            }
            _ => panic!("expected Action::Download on companion download_settings"),
        };
        assert!(Arc::ptr_eq(&up_session, &dl_session));

        // 3. Same-listener GET matching downloadSettings path also correlates to the same Session
        //    and selects the downloadSettings config for response headers.
        let same_listener_dl = match action(&upload_settings, &dl_req) {
            (Action::Download(Some((id, sess))), true) => {
                assert_eq!(id, "sess-42");
                sess
            }
            _ => panic!("expected Action::Download on same listener via downloadSettings path"),
        };
        assert!(Arc::ptr_eq(&up_session, &same_listener_dl));
    }

    #[test]
    fn settings_share_process_wide_budget() {
        let a = Settings::default();
        let b = Settings::default();
        assert!(Arc::ptr_eq(&a.store.budget, &b.store.budget));
        assert_eq!(a.store.budget.limit, MAX_BUFFERED_BYTES);
    }

    #[tokio::test]
    async fn slow_reader_does_not_starve_fast_stream() {
        // Shared budget of 4096 bytes with a 2048-byte per-session cap:
        // a stalled reader on session A cannot starve session B.
        let budget = Arc::new(ProcessBudget::with_limit(4096));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, budget.clone()));

        let slow = settings.session("slow-session").unwrap();
        let fast = settings.session("fast-session").unwrap();
        let session_limit = 2048;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);

        // Slow session fills its per-session quota and never reads.
        let mut slow_pkt = BudgetedBytes::reservation(&slow);
        assert!(reserve_budget(&mut slow_pkt, session_limit, session_limit, deadline).await);
        slow_pkt.data = PacketData::Single(Bytes::from(vec![0xAA; session_limit]));
        slow.packets.send(Packet::Data(0, slow_pkt)).await.unwrap();
        assert_eq!(budget.used(), session_limit);

        // Further reservation on the slow session is blocked by its per-session cap.
        let mut slow_extra = BudgetedBytes::reservation(&slow);
        assert!(
            !reserve_budget(
                &mut slow_extra,
                1,
                session_limit,
                tokio::time::Instant::now() + Duration::from_millis(15),
            )
            .await
        );
        drop(slow_extra);

        // Fast session pumps 8 * 1024 = 8192 bytes (2x the total process budget)
        // through its Stream without starving.
        let fast_rx = fast.queue.lock().unwrap().take().unwrap();
        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let mut fast_stream = Stream::new(
            Source::Queue(Box::new(Queue::new(fast_rx, 8))),
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
        );

        let mut buf = vec![0u8; 1024];
        for seq in 0..8u64 {
            let mut pkt = BudgetedBytes::reservation(&fast);
            assert!(
                reserve_budget(
                    &mut pkt,
                    1024,
                    session_limit,
                    tokio::time::Instant::now() + Duration::from_millis(100),
                )
                .await
            );
            pkt.data = PacketData::Single(Bytes::from(vec![seq as u8; 1024]));
            fast.packets.send(Packet::Data(seq, pkt)).await.unwrap();

            let n = fast_stream.read(&mut buf).await.unwrap();
            assert_eq!(n, 1024);
            assert!(buf.iter().all(|&b| b == seq as u8));
            assert_eq!(fast.budget.session.used(), 0);
        }

        // Only the slow session's buffered bytes remain.
        assert_eq!(budget.used(), session_limit);

        // Dropping the slow session releases its reservation.
        settings.forget("slow-session", &slow);
        drop(slow);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn cancel_or_stream_drop_releases_reserved_budget_immediately() {
        let budget = Arc::new(ProcessBudget::with_limit(4096));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, budget.clone()));
        let session = settings.session("cancel-session").unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);

        // 1. In-flight POST reservation cancelled before completion.
        let mut inflight = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut inflight, 512, 4096, deadline).await);
        assert_eq!(budget.used(), 512);
        drop(inflight);
        assert_eq!(budget.used(), 0);
        assert_eq!(session.budget.session.used(), 0);

        // 2. Queued packets (including out-of-order in `early`) released immediately
        // when the download Stream is dropped (RST / cancel).
        let rx = session.queue.lock().unwrap().take().unwrap();
        let mut early = EarlyPackets::new();
        let mut early_pkt = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut early_pkt, 600, 4096, deadline).await);
        early_pkt.data = PacketData::Single(Bytes::from(vec![1u8; 600]));
        early.insert(0, 8, 2, early_pkt);

        let mut queued_pkt = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut queued_pkt, 400, 4096, deadline).await);
        queued_pkt.data = PacketData::Single(Bytes::from(vec![2u8; 400]));
        session
            .packets
            .send(Packet::Data(1, queued_pkt))
            .await
            .unwrap();
        assert_eq!(budget.used(), 1000);
        assert_eq!(session.budget.session.used(), 1000);

        let (tx, _rx) = mpsc::channel(2);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let stream = Stream::new(
            Source::Queue(Box::new(Queue {
                packets: rx,
                early,
                next: 0,
                limit: 8,
                current: None,
                stream: None,
            })),
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
        );

        drop(stream);
        assert_eq!(budget.used(), 0);
        assert_eq!(session.budget.session.used(), 0);
    }

    #[tokio::test]
    async fn budget_exhaustion_applies_backpressure_until_released() {
        // Two independent Settings sharing one ProcessBudget (simulating two inbounds).
        let budget = Arc::new(ProcessBudget::with_limit(1024));
        let config_a = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let config_b = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings_a = Arc::new(Settings::with_budget(config_a, budget.clone()));
        let settings_b = Arc::new(Settings::with_budget(config_b, budget.clone()));

        let sess_a = settings_a.session("inbound-a").unwrap();
        let sess_b = settings_b.session("inbound-b").unwrap();

        // Inbound A exhausts the shared budget.
        let mut hold = BudgetedBytes::reservation(&sess_a);
        assert!(
            reserve_budget(
                &mut hold,
                1024,
                1024,
                tokio::time::Instant::now() + Duration::from_millis(100),
            )
            .await
        );
        assert_eq!(budget.used(), 1024);

        // Inbound B attempts to reserve 512 bytes: must block under backpressure
        // until Inbound A releases space.
        let (started_tx, started_rx) = oneshot::channel();
        let waiter = tokio::spawn({
            let sess_b = sess_b.clone();
            async move {
                let mut req = BudgetedBytes::reservation(&sess_b);
                let _ = started_tx.send(());
                let ok = reserve_budget(
                    &mut req,
                    512,
                    1024,
                    tokio::time::Instant::now() + Duration::from_secs(2),
                )
                .await;
                (ok, req)
            }
        });

        started_rx.await.unwrap();
        // Give the spawned task a moment to park on `freed.notified()`.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());

        // Releasing Inbound A's reservation immediately unblocks Inbound B.
        drop(hold);
        let (ok, req_b) = waiter.await.unwrap();
        assert!(ok);
        assert_eq!(req_b.len, 512);
        assert_eq!(budget.used(), 512);
        assert_eq!(sess_a.budget.session.used(), 0);
        assert_eq!(sess_b.budget.session.used(), 512);
        drop(req_b);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn reload_dropping_old_settings_releases_reservations() {
        let budget = Arc::new(ProcessBudget::with_limit(1024));
        let config_old = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let config_new = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let old_settings = Arc::new(Settings::with_budget(config_old, budget.clone()));
        let new_settings = Arc::new(Settings::with_budget(config_new, budget.clone()));

        // Old Settings buffers packets for an unclaimed session, filling the budget.
        {
            let old_session = old_settings.session("reloaded-session").unwrap();
            let mut pkt = BudgetedBytes::reservation(&old_session);
            assert!(
                reserve_budget(
                    &mut pkt,
                    1024,
                    1024,
                    tokio::time::Instant::now() + Duration::from_millis(100),
                )
                .await
            );
            pkt.data = PacketData::Single(Bytes::from(vec![0x55; 1024]));
            old_session
                .packets
                .send(Packet::Data(0, pkt))
                .await
                .unwrap();
        }
        assert_eq!(budget.used(), 1024);

        // Reload drops old_settings; its sessions and queued reservations must be freed.
        drop(old_settings);
        assert_eq!(budget.used(), 0);

        // New Settings can now reserve the full budget.
        let new_session = new_settings.session("fresh-session").unwrap();
        let mut fresh = BudgetedBytes::reservation(&new_session);
        assert!(
            reserve_budget(
                &mut fresh,
                1024,
                1024,
                tokio::time::Instant::now() + Duration::from_millis(100),
            )
            .await
        );
        assert_eq!(budget.used(), 1024);
        drop(fresh);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn byte_budget_is_cache_line_aligned() {
        assert_eq!(std::mem::align_of::<ByteBudget>(), 128);
        assert!(std::mem::offset_of!(ByteBudget, waiters) >= 128);
        assert_eq!(std::mem::align_of::<SessionShard>(), 128);
    }

    #[tokio::test]
    async fn session_credit_quantum_borrowing_and_small_remaining_fallback() {
        // 1. Large global budget: claimed session serves 16 small reservations
        //    from a single quantum while global usage is below half of limit;
        //    releasing excess trims retained local credit to at most 1 quantum,
        //    and draining returns all remaining local credit.
        let global = Arc::new(ProcessBudget::with_limit(8 * LOCAL_CREDIT_QUANTUM));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, global.clone()));
        let sess = settings.session("quantum-session").unwrap();
        sess.budget.credit.mark_claimed();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);

        let mut batch1 = Vec::new();
        let step = LOCAL_CREDIT_QUANTUM / 16;
        for _ in 0..16 {
            let mut r = BudgetedBytes::reservation(&sess);
            assert!(reserve_budget(&mut r, step, 8 * LOCAL_CREDIT_QUANTUM, deadline).await);
            batch1.push(r);
        }
        assert_eq!(sess.budget.session.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(global.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(sess.budget.credit.local_available(), 0);

        // Borrow two more quanta (total 3 quanta active, still < half limit of 4 quanta).
        let mut batch2 = BudgetedBytes::reservation(&sess);
        assert!(
            reserve_budget(
                &mut batch2,
                2 * LOCAL_CREDIT_QUANTUM,
                8 * LOCAL_CREDIT_QUANTUM,
                deadline
            )
            .await
        );
        assert_eq!(global.used(), 3 * LOCAL_CREDIT_QUANTUM);

        // Releasing 2 quanta while batch1 is still active trims local credit
        // back to 1 quantum and returns 1 quantum to global.
        drop(batch2);
        assert_eq!(sess.budget.session.used(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(sess.budget.credit.local_available(), LOCAL_CREDIT_QUANTUM);
        assert_eq!(global.used(), 2 * LOCAL_CREDIT_QUANTUM);

        // Draining the last reservation returns all unused local credit to global.
        drop(batch1);
        assert_eq!(sess.budget.session.used(), 0);
        assert_eq!(sess.budget.credit.local_available(), 0);
        assert_eq!(global.used(), 0);

        // 2. Remaining global capacity below half-limit quantum threshold:
        //    session B falls back to exact amount instead of falsely failing.
        let tight = Arc::new(ProcessBudget::with_limit(
            2 * LOCAL_CREDIT_QUANTUM + 8 * 1024,
        ));
        let cfg_tight = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let st_tight = Arc::new(Settings::with_budget(cfg_tight, tight.clone()));
        let sess_a = st_tight.session("a").unwrap();
        let sess_b = st_tight.session("b").unwrap();
        sess_a.budget.credit.mark_claimed();
        sess_b.budget.credit.mark_claimed();

        let mut hold_a = BudgetedBytes::reservation(&sess_a);
        assert!(reserve_budget(&mut hold_a, 1024, 2 * LOCAL_CREDIT_QUANTUM, deadline).await);
        assert_eq!(tight.used(), LOCAL_CREDIT_QUANTUM);

        // Remaining budget is `LOCAL_CREDIT_QUANTUM + 8 KiB`; another full
        // quantum borrow would cross `half_limit`, so session B reserves exact.
        let mut hold_b = BudgetedBytes::reservation(&sess_b);
        assert!(
            reserve_budget(
                &mut hold_b,
                LOCAL_CREDIT_QUANTUM + 8 * 1024,
                2 * LOCAL_CREDIT_QUANTUM,
                deadline
            )
            .await
        );
        assert_eq!(tight.used(), 2 * LOCAL_CREDIT_QUANTUM + 8 * 1024);

        drop(hold_b);
        drop(hold_a);
        assert_eq!(tight.used(), 0);
    }

    #[tokio::test]
    async fn unclaimed_packet_up_posts_do_not_exhaust_global_budget() {
        let global = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, global.clone()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);

        // 512 distinct unclaimed sessions each buffering a 1-byte POST must
        // reserve exact bytes (512 B total), not 512 * LOCAL_CREDIT_QUANTUM.
        let mut held = Vec::with_capacity(512);
        for i in 0..512 {
            let sess = settings.session(&format!("unclaimed-{i}")).unwrap();
            let mut r = BudgetedBytes::reservation(&sess);
            assert!(reserve_budget(&mut r, 1, MAX_SESSION_BUFFERED_BYTES, deadline).await);
            assert_eq!(sess.budget.credit.local_available(), 0);
            held.push((sess, r));
        }
        assert_eq!(global.used(), 512);

        // A legitimate session can still immediately reserve megabytes.
        let legit = settings.session("legit-session").unwrap();
        legit.budget.credit.mark_claimed();
        let mut big = BudgetedBytes::reservation(&legit);
        assert!(reserve_budget(&mut big, 16 * 1024 * 1024, MAX_BUFFERED_BYTES, deadline).await);
        assert_eq!(big.len, 16 * 1024 * 1024);

        drop(big);
        drop(held);
        assert_eq!(global.used(), 0);
    }

    #[tokio::test]
    async fn many_active_claimed_sessions_do_not_starve_global_budget() {
        let limit = 64 * LOCAL_CREDIT_QUANTUM;
        let half_limit = limit / 2;
        let global = Arc::new(ProcessBudget::with_limit(limit));
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        let settings = Arc::new(Settings::with_budget(config, global.clone()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);

        // 256 active claimed sessions each holding a 1-byte packet must stop
        // quantum borrowing at `half_limit` so half the budget remains usable.
        let mut held = Vec::with_capacity(256);
        for i in 0..256 {
            let sess = settings.session(&format!("active-{i}")).unwrap();
            sess.budget.credit.mark_claimed();
            let mut r = BudgetedBytes::reservation(&sess);
            assert!(reserve_budget(&mut r, 1, limit, deadline).await);
            held.push((sess, r));
        }
        assert!(
            global.used() <= half_limit + 256,
            "claimed sessions hoarded {} bytes (half_limit={half_limit})",
            global.used()
        );

        // Another session can still immediately reserve nearly half the budget.
        let burst = settings.session("burst-session").unwrap();
        burst.budget.credit.mark_claimed();
        let mut big = BudgetedBytes::reservation(&burst);
        assert!(reserve_budget(&mut big, 30 * LOCAL_CREDIT_QUANTUM, limit, deadline).await);

        // While global usage is at/above half_limit, releasing a packet on a
        // claimed session with remaining bytes must not retain any local credit.
        let mut extra = BudgetedBytes::reservation(&held[0].0);
        assert!(reserve_budget(&mut extra, 1024, limit, deadline).await);
        drop(extra);
        assert_eq!(held[0].0.budget.credit.local_available(), 0);

        drop(big);
        drop(held);
        assert_eq!(global.used(), 0);
    }

    #[tokio::test]
    async fn same_listener_download_settings_matching_and_response_headers() {
        let pad = "X".repeat(120);

        // 1. Overlapping paths ("/" vs "/download/") with download-specific
        //    noSSEHeader, Cookie placement, and response padding header.
        let overlap_cfg = Config::parse(serde_json::json!({
            "path": "/",
            "mode": "packet-up",
            "downloadSettings": {
                "xhttpSettings": {
                    "path": "/download",
                    "noSSEHeader": true,
                    "sessionIDPlacement": "cookie",
                    "xPaddingObfsMode": true,
                    "xPaddingPlacement": "header",
                    "xPaddingHeader": "X-Dl-Pad"
                }
            }
        }))
        .unwrap();
        let overlap_settings = Arc::new(Settings::new(overlap_cfg));

        let up_req = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/sess-ov/0?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let up_sess = match action(&overlap_settings, &up_req) {
            (Action::Packet(sess, 0), false) => sess,
            _ => panic!("expected primary upload packet"),
        };

        let dl_req = http::Request::builder()
            .method(Method::GET)
            .uri("/download/")
            .header("X-Dl-Pad", &pad)
            .header(http::header::COOKIE, "x_session=sess-ov")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let (dl_sess, dl_used) = match action(&overlap_settings, &dl_req) {
            (Action::Download(Some((id, sess))), use_dl) => {
                assert_eq!(id, "sess-ov");
                (sess, use_dl)
            }
            _ => panic!("expected Action::Download on overlapping /download/ path"),
        };
        assert!(
            dl_used,
            "must select downloadSettings config over primary /"
        );
        assert!(Arc::ptr_eq(&up_sess, &dl_sess));

        let active = overlap_settings.response_config(dl_used);
        let dl_resp = download_headers(active, base_headers(active, &dl_req, StatusCode::OK))
            .body(())
            .unwrap();
        assert!(
            dl_resp.headers().get(CONTENT_TYPE).is_none(),
            "downloadSettings noSSEHeader: true must omit text/event-stream"
        );
        assert_eq!(
            dl_resp.headers().get(ACCESS_CONTROL_ALLOW_CREDENTIALS),
            Some(&HeaderValue::from_static("true")),
            "downloadSettings Cookie placement must emit Allow-Credentials"
        );
        assert!(
            dl_resp.headers().get("x-dl-pad").is_some(),
            "downloadSettings response padding header must be emitted"
        );

        let opt_req = http::Request::builder()
            .method(Method::OPTIONS)
            .uri("/download/")
            .header(ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let (opt_act, opt_used) = action(&overlap_settings, &opt_req);
        assert!(matches!(opt_act, Action::Preflight));
        assert!(
            opt_used,
            "OPTIONS on /download/ must select downloadSettings"
        );
        let opt_cfg = overlap_settings.response_config(opt_used);
        let opt_resp = base_headers(opt_cfg, &opt_req, StatusCode::OK)
            .body(())
            .unwrap();
        assert_eq!(
            opt_resp.headers().get(ACCESS_CONTROL_ALLOW_CREDENTIALS),
            Some(&HeaderValue::from_static("true"))
        );
        assert!(opt_resp.headers().get("x-dl-pad").is_some());

        // 2. Same path ("/x/") with different hosts (up.example vs dl.example).
        let host_cfg = Config::parse(serde_json::json!({
            "path": "/x",
            "host": "up.example",
            "mode": "packet-up",
            "downloadSettings": {
                "xhttpSettings": {
                    "path": "/x",
                    "host": "dl.example",
                    "noSSEHeader": true
                }
            }
        }))
        .unwrap();
        let host_settings = Arc::new(Settings::new(host_cfg));

        let up_h_req = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/x/sess-h/0?x_padding={pad}"))
            .header(HOST, "up.example")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let up_h_sess = match action(&host_settings, &up_h_req) {
            (Action::Packet(sess, 0), false) => sess,
            _ => panic!("expected upload packet for up.example"),
        };

        let dl_h_req = http::Request::builder()
            .method(Method::GET)
            .uri(format!("/x/sess-h?x_padding={pad}"))
            .header(HOST, "dl.example")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let dl_h_sess = match action(&host_settings, &dl_h_req) {
            (Action::Download(Some((id, sess))), true) => {
                assert_eq!(id, "sess-h");
                sess
            }
            _ => panic!("expected Action::Download for dl.example on same path"),
        };
        assert!(Arc::ptr_eq(&up_h_sess, &dl_h_sess));

        let opt_h_req = http::Request::builder()
            .method(Method::OPTIONS)
            .uri("/x/sess-h")
            .header(HOST, "dl.example")
            .header(ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&host_settings, &opt_h_req),
            (Action::Preflight, true)
        ));

        // 3. Wildcard primary host + explicit downloadSettings host on same path.
        let wild_cfg = Config::parse(serde_json::json!({
            "path": "/x",
            "mode": "packet-up",
            "downloadSettings": {
                "xhttpSettings": {
                    "path": "/x",
                    "host": "dl.example",
                    "noSSEHeader": true
                }
            }
        }))
        .unwrap();
        let wild_settings = Arc::new(Settings::new(wild_cfg));
        let wild_dl_req = http::Request::builder()
            .method(Method::GET)
            .uri(format!("/x/sess-w?x_padding={pad}"))
            .header(HOST, "dl.example")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&wild_settings, &wild_dl_req),
            (Action::Download(Some(_)), true)
        ));
        let wild_other_req = http::Request::builder()
            .method(Method::GET)
            .uri(format!("/x/sess-w?x_padding={pad}"))
            .header(HOST, "other.example")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&wild_settings, &wild_other_req),
            (Action::Download(Some(_)), false)
        ));
    }

    #[tokio::test]
    async fn stream_one_rejects_session_download_without_creating_session() {
        let cfg = Config::parse(serde_json::json!({
            "path": "/x",
            "mode": "stream-one"
        }))
        .unwrap();
        let settings = Arc::new(Settings::new(cfg));
        let pad = "X".repeat(120);

        let dl_req = http::Request::builder()
            .method(Method::GET)
            .uri(format!("/x/sess-1?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&settings, &dl_req),
            (Action::Refuse(StatusCode::BAD_REQUEST), false)
        ));
        assert_eq!(settings.store.session_count.load(Acquire), 0);

        // Regular stream-one request (empty id) is still accepted.
        let ok_req = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/x/?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&settings, &ok_req),
            (Action::Download(None), false)
        ));
        assert_eq!(settings.store.session_count.load(Acquire), 0);
    }

    #[tokio::test]
    async fn invalid_seq_and_disabled_modes_do_not_leak_zombie_sessions() {
        let pad = "X".repeat(120);

        let pkt_cfg = Config::parse(serde_json::json!({
            "path": "/x",
            "mode": "packet-up"
        }))
        .unwrap();
        let pkt_settings = Arc::new(Settings::new(pkt_cfg));

        // Invalid u64 seq must be rejected without allocating a session.
        let bad_seq = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/x/zombie-seq/not-a-number?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&pkt_settings, &bad_seq),
            (Action::Refuse(StatusCode::INTERNAL_SERVER_ERROR), false)
        ));
        assert_eq!(pkt_settings.store.session_count.load(Acquire), 0);

        // Disallowed stream-up POST (no seq) must not allocate a session.
        let bad_stream_up = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/x/zombie-streamup?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&pkt_settings, &bad_stream_up),
            (Action::Refuse(StatusCode::BAD_REQUEST), false)
        ));
        assert_eq!(pkt_settings.store.session_count.load(Acquire), 0);

        // Disallowed packet-up POST on stream-up server must not allocate a session.
        let su_cfg = Config::parse(serde_json::json!({
            "path": "/x",
            "mode": "stream-up"
        }))
        .unwrap();
        let su_settings = Arc::new(Settings::new(su_cfg));
        let bad_pkt = http::Request::builder()
            .method(Method::POST)
            .uri(format!("/x/zombie-pkt/0?x_padding={pad}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(matches!(
            action(&su_settings, &bad_pkt),
            (Action::Refuse(StatusCode::BAD_REQUEST), false)
        ));
        assert_eq!(su_settings.store.session_count.load(Acquire), 0);
    }

    #[test]
    fn packet_builder_preserves_order_and_zero_copy_large_chunks() {
        let big_a = Bytes::from(vec![0x11u8; COALESCE_THRESHOLD]);
        let big_a_ptr = big_a.as_ptr();
        let big_b = Bytes::from(vec![0x22u8; COALESCE_THRESHOLD + 500]);
        let big_b_ptr = big_b.as_ptr();

        let mut builder = PacketBuilder::new(Vec::new());
        builder.push(Bytes::from_static(b"ab"));
        builder.push(Bytes::from_static(b"cd"));
        builder.push(big_a);
        builder.push(Bytes::from_static(b"ef"));
        builder.push(Bytes::from_static(b"gh"));
        builder.push(big_b);

        let PacketData::Chunks(chunks) = builder.finish() else {
            panic!("expected PacketData::Chunks");
        };
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0].as_ref(), b"abcd");
        assert_eq!(chunks[1].as_ptr(), big_a_ptr);
        assert_eq!(chunks[2].as_ref(), b"efgh");
        assert_eq!(chunks[3].as_ptr(), big_b_ptr);
    }

    #[test]
    fn early_packets_sliding_window_and_overflow_promotion() {
        let global = Arc::new(ProcessBudget::with_limit(MAX_BUFFERED_BYTES));
        let budget = Arc::new(SessionBudget::new(global));
        let make = |tag: u8| BudgetedBytes {
            data: PacketData::Single(Bytes::from(vec![tag])),
            len: 0,
            budget: budget.clone(),
        };
        let mut early = EarlyPackets::new();
        let limit = 4;

        // Within window (seq=2) and overflow (seq=4, seq=5) at next=0.
        early.insert(0, limit, 2, make(2));
        early.insert(0, limit, 4, make(4));
        early.insert(0, limit, 5, make(5));
        assert_eq!(early.len(), 3);
        assert!(early.overflow.is_some());

        // Duplicate seq=4 replaces in-place without inflating count.
        early.insert(0, limit, 4, make(44));
        assert_eq!(early.len(), 3);

        // Direct seq=0 advances next 0->1, promoting seq=4 into window[3].
        early.advance_on_direct(0, limit);
        // Direct seq=1 advances next 1->2, promoting seq=5 into window[3] and clearing overflow.
        early.advance_on_direct(1, limit);
        assert!(early.overflow.is_none());

        // Pop seq=2 from window.
        let p2 = early.pop_next(2, limit).unwrap();
        assert!(matches!(p2.data, PacketData::Single(ref b) if b.as_ref() == [2]));
        // Direct seq=3 advances next 3->4.
        early.advance_on_direct(3, limit);
        // Pop promoted seq=4 (updated value 44) and seq=5.
        let p4 = early.pop_next(4, limit).unwrap();
        assert!(matches!(p4.data, PacketData::Single(ref b) if b.as_ref() == [44]));
        let p5 = early.pop_next(5, limit).unwrap();
        assert!(matches!(p5.data, PacketData::Single(ref b) if b.as_ref() == [5]));
        assert_eq!(early.len(), 0);
    }

    #[tokio::test]
    async fn stream_write_vectored_coalesces_slices_into_one_chunk() {
        use tokio::io::AsyncWriteExt;
        let (_packets, queue_rx) = mpsc::channel(4);
        let (tx, mut rx) = mpsc::channel(4);
        let (_gone_tx, gone_rx) = oneshot::channel();
        let mut stream = Stream::new(
            Source::Queue(Box::new(Queue::new(queue_rx, 4))),
            Sink::Channel(Some(PollSender::new(tx)), gone_rx),
        );
        assert!(stream.is_write_vectored());
        let slices = [
            io::IoSlice::new(b"vless-hdr:"),
            io::IoSlice::new(b""),
            io::IoSlice::new(b"payload-body"),
        ];
        let written = stream.write_vectored(&slices).await.unwrap();
        assert_eq!(written, b"vless-hdr:payload-body".len());
        let chunk = rx.recv().await.unwrap();
        assert_eq!(chunk.as_ref(), b"vless-hdr:payload-body");
    }

    async fn h3_server_loopback_connections(
        client_stream_window: u32,
        server_stream_window: u32,
    ) -> (
        quinn::Endpoint,
        quinn::Endpoint,
        quinn::Connection,
        quinn::Connection,
    ) {
        use quinn::crypto::rustls::QuicServerConfig;
        use quinn::rustls as tls;

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = tls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = tls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cert_der);
        let mut pin = [0u8; 32];
        pin.copy_from_slice(digest.as_ref());

        let mut tls_server = tls::ServerConfig::builder_with_provider(crate::quic::provider())
            .with_protocol_versions(&[&tls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        tls_server.alpn_protocols = vec![b"h3".to_vec()];
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls_server).unwrap(),
        ));
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.stream_receive_window(quinn::VarInt::from_u32(server_stream_window));
        server_transport.receive_window(quinn::VarInt::from_u32(
            server_stream_window.max(65_536) * 4,
        ));
        server_cfg.transport_config(Arc::new(server_transport));

        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let client_crypto = crate::quic::client_crypto(vec![pin], || Ok(vec![]), b"h3").unwrap();
        let mut client_cfg = quinn::ClientConfig::new(client_crypto);
        let mut client_transport = quinn::TransportConfig::default();
        client_transport.stream_receive_window(quinn::VarInt::from_u32(client_stream_window));
        client_transport.receive_window(quinn::VarInt::from_u32(
            client_stream_window.max(65_536) * 4,
        ));
        client_cfg.transport_config(Arc::new(client_transport));

        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);

        let (client_conn, server_conn) = tokio::join!(
            async {
                client_ep
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            },
            async { server_ep.accept().await.unwrap().await.unwrap() },
        );
        (client_ep, server_ep, client_conn, server_conn)
    }

    #[tokio::test]
    async fn h3_server_stream_write_all_without_flush_does_not_deadlock_under_small_window() {
        use tokio::io::AsyncWriteExt;

        let (_client_ep, _server_ep, client_conn, server_conn) =
            h3_server_loopback_connections(4096, 65_536).await;

        let payload = vec![0x5Au8; 32 * 1024];
        let expected_len = payload.len();

        let server_task = tokio::spawn(async move {
            let mut h3_server: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::builder()
                    .send_grease(false)
                    .build(h3_quinn::Connection::new(server_conn))
                    .await
                    .unwrap();
            let resolver = h3_server.accept().await.unwrap().unwrap();
            let (_req, stream) = resolver.resolve_request().await.unwrap();
            let (mut send, recv) = stream.split();
            send.send_response(Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();

            let mut xstream = Stream::new(
                Source::Body(Reader::H3(recv)),
                Sink::H3(Box::new(H3Sink::new(send))),
            );
            // Non-flushing server write exceeding the client's 4 KiB QUIC stream
            // receive window, followed immediately by `read_exact`.
            xstream.write_all(&payload).await.unwrap();
            let mut ack = [0u8; 3];
            xstream.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"ack");
            xstream.shutdown().await.unwrap();
            let _ = timeout(Duration::from_millis(200), h3_server.accept()).await;
        });

        let (mut driver, mut sender) = h3::client::builder()
            .send_grease(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(client_conn))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        let req = http::Request::post("https://localhost/").body(()).unwrap();
        let stream = sender.send_request(req).await.unwrap();
        let (mut c_send, mut c_recv) = stream.split();

        timeout(Duration::from_secs(5), async {
            let resp = c_recv.recv_response().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut received = 0usize;
            while received < expected_len {
                let chunk = c_recv.recv_data().await.unwrap().expect("unexpected EOF");
                received += chunk.remaining();
            }
            c_send.send_data(Bytes::from_static(b"ack")).await.unwrap();
            c_send.finish().await.unwrap();
        })
        .await
        .expect("server H3 Stream write_all + read_exact without flush deadlocked");

        server_task.await.unwrap();
        driver_task.abort();
    }

    #[tokio::test]
    async fn h3_server_stream_drop_while_sending_resets_stream_without_killing_connection() {
        use tokio::io::AsyncWriteExt;

        let (_client_ep, _server_ep, client_conn, server_conn) =
            h3_server_loopback_connections(4096, 65_536).await;

        let (resp1_rx_tx, resp1_rx_rx) = oneshot::channel::<()>();
        let (dropped_tx, dropped_rx) = oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            let mut h3_server: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::builder()
                    .send_grease(false)
                    .build(h3_quinn::Connection::new(server_conn))
                    .await
                    .unwrap();

            // Stream 1: fill the client's 4 KiB window until `poll_write` hits
            // `Pending` (`H3SendState::Sending`), then drop `Stream` mid-DATA-frame.
            let resolver1 = h3_server.accept().await.unwrap().unwrap();
            let (_req1, stream1) = resolver1.resolve_request().await.unwrap();
            let (mut send1, recv1) = stream1.split();
            send1
                .send_response(Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            // Wait until the client has observed the 200 OK headers so our
            // mid-frame RESET_STREAM arrives during DATA reception rather than
            // racing recv_response().
            resp1_rx_rx.await.unwrap();
            let mut x1 = Stream::new(
                Source::Body(Reader::H3(recv1)),
                Sink::H3(Box::new(H3Sink::new(send1))),
            );
            let big = vec![0xEEu8; 32 * 1024];
            let mut pending_hit = false;
            for _ in 0..8 {
                let poll = poll_fn(|cx| Poll::Ready(Pin::new(&mut x1).poll_write(cx, &big))).await;
                if poll.is_pending() {
                    pending_hit = true;
                    break;
                }
            }
            assert!(pending_hit, "expected server H3 Stream poll_write to block");
            assert!(matches!(
                x1.sink,
                Sink::H3(ref h3) if matches!(h3.state, H3SendState::Sending(_))
            ));
            drop(x1);
            let _ = dropped_tx.send(());

            // Stream 2 on the exact same HTTP/3 connection must still work cleanly.
            let resolver2 = h3_server.accept().await.unwrap().unwrap();
            let (_req2, stream2) = resolver2.resolve_request().await.unwrap();
            let (mut send2, recv2) = stream2.split();
            send2
                .send_response(Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            let mut x2 = Stream::new(
                Source::Body(Reader::H3(recv2)),
                Sink::H3(Box::new(H3Sink::new(send2))),
            );
            x2.write_all(b"ok").await.unwrap();
            x2.shutdown().await.unwrap();
            let _ = timeout(Duration::from_millis(200), h3_server.accept()).await;
        });

        let (mut driver, mut sender) = h3::client::builder()
            .send_grease(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(client_conn.clone()))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        // Open Stream 1 and wait for the server to hit Pending and drop it.
        let req1 = http::Request::post("https://localhost/s1")
            .body(())
            .unwrap();
        let (_s1_send, mut s1_recv) = sender.send_request(req1).await.unwrap().split();
        let resp1 = s1_recv.recv_response().await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let _ = resp1_rx_tx.send(());
        dropped_rx.await.unwrap();

        let mut saw_reset = false;
        loop {
            match s1_recv.recv_data().await {
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => {
                    saw_reset = true;
                    break;
                }
            }
        }
        assert!(
            saw_reset,
            "expected dropped mid-frame server H3 Stream to reset QUIC stream"
        );

        // Stream 2 on the same connection must succeed (no H3_FRAME_ERROR).
        let req2 = http::Request::post("https://localhost/s2")
            .body(())
            .unwrap();
        let (_s2_send, mut s2_recv) = sender.send_request(req2).await.unwrap().split();
        timeout(Duration::from_secs(5), async {
            let resp2 = s2_recv.recv_response().await.unwrap();
            assert_eq!(resp2.status(), StatusCode::OK);
            let mut got = Vec::new();
            while let Some(mut chunk) = s2_recv.recv_data().await.unwrap() {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                got.extend_from_slice(&bytes);
            }
            assert_eq!(got, b"ok");
        })
        .await
        .expect("sibling HTTP/3 stream failed after server mid-frame drop");

        assert!(client_conn.close_reason().is_none());
        server_task.await.unwrap();
        driver_task.abort();
    }

    #[tokio::test]
    async fn h3_server_stream_poll_shutdown_keeps_closed_false_while_pending() {
        use tokio::io::AsyncWriteExt;

        let (_client_ep, _server_ep, client_conn, server_conn) =
            h3_server_loopback_connections(4096, 65_536).await;

        let (start_drain_tx, start_drain_rx) = oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            let mut h3_server: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::builder()
                    .send_grease(false)
                    .build(h3_quinn::Connection::new(server_conn))
                    .await
                    .unwrap();
            let resolver = h3_server.accept().await.unwrap().unwrap();
            let (_req, stream) = resolver.resolve_request().await.unwrap();
            let (mut send, recv) = stream.split();
            send.send_response(Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();

            let mut xstream = Stream::new(
                Source::Body(Reader::H3(recv)),
                Sink::H3(Box::new(H3Sink::new(send))),
            );
            let big = vec![0x77u8; 32 * 1024];
            let mut pending_hit = false;
            for _ in 0..8 {
                let poll =
                    poll_fn(|cx| Poll::Ready(Pin::new(&mut xstream).poll_write(cx, &big))).await;
                if poll.is_pending() {
                    pending_hit = true;
                    break;
                }
            }
            assert!(pending_hit);

            // First poll of `poll_shutdown` must return `Pending` and keep
            // `stream.closed == false` until `h3.poll_shutdown` is `Ready`.
            let shutdown_poll =
                poll_fn(|cx| Poll::Ready(Pin::new(&mut xstream).poll_shutdown(cx))).await;
            assert!(shutdown_poll.is_pending());
            assert!(
                !xstream.closed,
                "Stream::poll_shutdown must not set closed=true while Pending"
            );

            let _ = start_drain_tx.send(());
            xstream.shutdown().await.unwrap();
            assert!(xstream.closed);
            let _ = timeout(Duration::from_millis(200), h3_server.accept()).await;
        });

        let (mut driver, mut sender) = h3::client::builder()
            .send_grease(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(client_conn))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        let req = http::Request::post("https://localhost/").body(()).unwrap();
        let (_c_send, mut c_recv) = sender.send_request(req).await.unwrap().split();
        let resp = c_recv.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        start_drain_rx.await.unwrap();
        let mut received = 0usize;
        while let Some(chunk) = c_recv.recv_data().await.unwrap() {
            received += chunk.remaining();
        }
        assert_eq!(received, 32 * 1024);

        server_task.await.unwrap();
        driver_task.abort();
    }
}
