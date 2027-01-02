use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::{Name, RData, RecordType};
use ipnet::IpNet;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::lookup_host;
use tokio::time::timeout;

use crate::domain_trie::{DomainTrie, is_indexable};
use crate::geodata::{DomainKind, Geodata};
use crate::routing::Domains;
use crate::tls_stream::TlsStream;
use xcommon::ip_set::{IpRangeSet, IpRangeSetBuilder};

const CACHE_LIMIT: usize = 4096;
const CACHE_SHARDS: usize = 16;
const L1_CACHE_SLOTS: usize = 64;
const L1_CACHE_MASK: usize = L1_CACHE_SLOTS - 1;

#[inline]
fn empty_ips() -> Arc<[IpAddr]> {
    static EMPTY_IPS: std::sync::OnceLock<Arc<[IpAddr]>> = std::sync::OnceLock::new();
    Arc::clone(EMPTY_IPS.get_or_init(|| Arc::from([])))
}

#[repr(align(128))]
struct CachePadded<T>(T);

impl<T: Default> Default for CachePadded<T> {
    fn default() -> Self {
        Self(T::default())
    }
}

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

struct L1Entry {
    cache_id: u64,
    generation: u64,
    key_hash: u64,
    key: Arc<str>,
    ips: Arc<[IpAddr]>,
    expires: Instant,
}

thread_local! {
    static ANSWER_L1_TLS: std::cell::RefCell<[Option<L1Entry>; L1_CACHE_SLOTS]> = const {
        std::cell::RefCell::new([const { None }; L1_CACHE_SLOTS])
    };
}

type AllowTagged<'a> = &'a (dyn Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync);
type AllowAddr<'a> = &'a (dyn Fn(SocketAddr) -> Option<crate::address::Options> + Sync);

#[inline]
fn fast_name_hash(name: &str) -> u64 {
    // FNV-1a 64-bit hash: avoids running SipHash twice per cache/singleflight access.
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in name.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^ (hash >> 32)
}

#[inline]
fn fast_shard_index(name: &str) -> usize {
    (fast_name_hash(name) as usize) & (CACHE_SHARDS - 1)
}

struct ShardEntry {
    key: Arc<str>,
    cached: Cached,
    seq: u64,
}

#[derive(Default)]
struct AnswerShard {
    map: HashMap<Arc<str>, ShardEntry>,
    heap: BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>,
    next_seq: u64,
}

#[derive(Default)]
struct AnswerShardSlot {
    generation: AtomicU64,
    lock: std::sync::RwLock<AnswerShard>,
}

/// A bounded, sharded map from (lowercase) names to shared answers with expiry.
///
/// A hot hit serves directly from a 64-slot per-shard generation-guarded
/// thread-local L1 cache without touching any shard lock; an L1 miss takes one
/// cache-line-padded shard read lock, allocates nothing and clones an `Arc`.
/// A full shard first drops entries past `expires + grace` and then the entry
/// closest to expiry in O(log N) via a per-shard min-heap, so the bound holds
/// whatever names clients ask for.
pub(crate) struct AnswerCache {
    id: u64,
    shards: Box<[CachePadded<AnswerShardSlot>; CACHE_SHARDS]>,
    per_shard: usize,
    /// How long an expired answer is still worth keeping; `None` keeps it until
    /// evicted for room (serve-stale without a limit).
    grace: Option<Duration>,
}

#[derive(Clone)]
pub(crate) struct Cached {
    pub ips: Arc<[IpAddr]>,
    pub expires: Instant,
}

impl AnswerCache {
    pub(crate) fn new(limit: usize, grace: Option<Duration>) -> Self {
        Self {
            id: NEXT_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            shards: Box::new(std::array::from_fn(|_| Default::default())),
            per_shard: limit.div_ceil(CACHE_SHARDS).max(1),
            grace,
        }
    }

    fn shard(&self, name: &str) -> &AnswerShardSlot {
        &self.shards[fast_shard_index(name)]
    }

    /// The answer stored for `name`, expired or not, using caller-supplied `now`.
    pub(crate) fn get_at(&self, name: &str, now: Instant) -> Option<Cached> {
        let key_hash = fast_name_hash(name);
        let shard_idx = (key_hash as usize) & (CACHE_SHARDS - 1);
        let slot_idx =
            ((key_hash ^ self.id.wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize) & L1_CACHE_MASK;
        let shard_slot = &self.shards[shard_idx];
        let generation = shard_slot.generation.load(Ordering::Acquire);
        if let Some(hit) = ANSWER_L1_TLS
            .try_with(|cell| {
                let slots = cell.borrow();
                if let Some(entry) = &slots[slot_idx]
                    && entry.cache_id == self.id
                    && entry.generation == generation
                    && entry.key_hash == key_hash
                    && entry.key.as_ref() == name
                    && now < entry.expires
                {
                    return Some(Cached {
                        ips: Arc::clone(&entry.ips),
                        expires: entry.expires,
                    });
                }
                None
            })
            .ok()
            .flatten()
        {
            return Some(hit);
        }

        let (found, shard_gen) = {
            let guard = shard_slot.lock.read().unwrap_or_else(|e| e.into_inner());
            let found = guard.map.get(name).map(|entry| {
                let key = (now < entry.cached.expires).then(|| Arc::clone(&entry.key));
                (key, entry.cached.clone())
            });
            let shard_gen = shard_slot.generation.load(Ordering::Acquire);
            (found, shard_gen)
        };
        let (key, cached) = found?;
        if let Some(key) = key {
            let old = ANSWER_L1_TLS
                .try_with(|cell| {
                    let mut slots = cell.borrow_mut();
                    slots[slot_idx].replace(L1Entry {
                        cache_id: self.id,
                        generation: shard_gen,
                        key_hash,
                        key,
                        ips: Arc::clone(&cached.ips),
                        expires: cached.expires,
                    })
                })
                .ok()
                .flatten();
            drop(old);
        }
        Some(cached)
    }

    /// The answer stored for `name`, expired or not.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn get(&self, name: &str) -> Option<Cached> {
        self.get_at(name, Instant::now())
    }

    /// Fresh (unexpired) addresses for `name`, reading the monotonic clock once.
    pub(crate) fn get_fresh(&self, name: &str) -> Option<Arc<[IpAddr]>> {
        let now = Instant::now();
        self.get_at(name, now)
            .filter(|answer| answer.expires > now)
            .map(|answer| answer.ips)
    }

    pub(crate) fn insert(&self, name: &str, ips: Arc<[IpAddr]>, ttl: Duration) {
        let now = Instant::now();
        self.insert_at(name, ips, now, now + ttl);
    }

    fn insert_fresh(&self, name: &str, ips: &Arc<[IpAddr]>, expires: Instant) {
        let now = Instant::now();
        if expires > now {
            self.insert_at(name, Arc::clone(ips), now, expires);
        }
    }

    fn insert_at(&self, name: &str, ips: Arc<[IpAddr]>, now: Instant, expires: Instant) {
        let shard_slot = self.shard(name);
        let mut shard = shard_slot.lock.write().unwrap_or_else(|e| e.into_inner());
        let AnswerShard {
            map,
            heap,
            next_seq,
        } = &mut *shard;
        let mut invalidated = false;

        *next_seq = next_seq.wrapping_add(1);
        let seq = *next_seq;
        let cached = Cached { ips, expires };

        // Single hash lookup on update; only bump generation when replacing or
        // evicting a still-live entry (expired entries are already rejected by L1).
        let key: Arc<str> = if let Some(entry) = map.get_mut(name) {
            if entry.cached.expires > now {
                invalidated = true;
            }
            entry.cached = cached;
            entry.seq = seq;
            Arc::clone(&entry.key)
        } else {
            if map.len() >= self.per_shard {
                if let Some(grace) = self.grace {
                    while let Some(Reverse((exp, hseq, key))) = heap.peek() {
                        let is_live = map.get(key).is_some_and(|entry| entry.seq == *hseq);
                        if !is_live {
                            heap.pop();
                            continue;
                        }
                        if now
                            .checked_duration_since(*exp)
                            .is_some_and(|elapsed| elapsed >= grace)
                        {
                            let Reverse((_, _, key)) = heap.pop().unwrap();
                            if let Some(removed) = map.remove(&key)
                                && removed.cached.expires > now
                            {
                                invalidated = true;
                            }
                        } else {
                            break;
                        }
                    }
                }
                if map.len() >= self.per_shard {
                    while let Some(Reverse((_, hseq, key))) = heap.pop() {
                        if map.get(&key).is_some_and(|entry| entry.seq == hseq) {
                            if let Some(removed) = map.remove(&key)
                                && removed.cached.expires > now
                            {
                                invalidated = true;
                            }
                            break;
                        }
                    }
                }
            }
            let k: Arc<str> = Arc::from(name);
            map.insert(
                Arc::clone(&k),
                ShardEntry {
                    key: Arc::clone(&k),
                    cached,
                    seq,
                },
            );
            k
        };
        if invalidated {
            shard_slot.generation.fetch_add(1, Ordering::Release);
        }
        heap.push(Reverse((expires, seq, key)));

        if heap.len() > self.per_shard.saturating_mul(2) {
            heap.clear();
            for entry in map.values() {
                heap.push(Reverse((
                    entry.cached.expires,
                    entry.seq,
                    Arc::clone(&entry.key),
                )));
            }
        }
    }

    pub(crate) fn clear(&self) {
        for shard_slot in self.shards.iter() {
            let mut guard = shard_slot.lock.write().unwrap_or_else(|e| e.into_inner());
            if !guard.map.is_empty() {
                guard.map.clear();
                guard.heap.clear();
                shard_slot.generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock.read().unwrap().map.len())
            .sum()
    }
}

/// `name` without a trailing dot, lowercased; borrowed when already so.
fn normalized_name(name: &str) -> std::borrow::Cow<'_, str> {
    let name = name.trim_end_matches('.');
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(name.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    }
}

/// Positive answers of the system resolver (`getaddrinfo`) are reused this long.
/// Xray asks the system on every dial; so does glibc unless the host runs a
/// caching daemon. Short enough to follow DNS-based failover and geo-steering
/// (CDN records are rarely below 20-30 s), long enough to fold the bursts in
/// which a client opens many connections to one site into one lookup.
pub(crate) const SYSTEM_POSITIVE_TTL: Duration = Duration::from_secs(10);
/// Failed system lookups are remembered briefly so a burst of connections to a
/// dead name does not tie up the blocking pool, without hiding a recovery.
pub(crate) const SYSTEM_NEGATIVE_TTL: Duration = Duration::from_secs(2);
/// Bound on distinct names (anti-DoS: clients choose the names).
const SYSTEM_CACHE_LIMIT: usize = 4096;
/// Default timeout for bounded system resolver (`getaddrinfo`) lookups.
pub(crate) const SYSTEM_LOOKUP_TIMEOUT: Duration = Duration::from_millis(4000);

type SystemSingleflightResult = std::result::Result<Arc<[IpAddr]>, Arc<str>>;
type SystemSingleflightValue = tokio::sync::watch::Receiver<Option<SystemSingleflightResult>>;
type SystemSingleflightShard = Mutex<HashMap<Arc<str>, SystemSingleflightValue>>;

struct SystemInflightGuard<'a> {
    shard: &'a SystemSingleflightShard,
    key: Option<Arc<str>>,
    tx: Option<tokio::sync::watch::Sender<Option<SystemSingleflightResult>>>,
}

impl<'a> SystemInflightGuard<'a> {
    fn complete(mut self, result: SystemSingleflightResult) {
        if let Some(key) = self.key.take() {
            let mut map = self.shard.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result));
        }
    }
}

impl Drop for SystemInflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut map = self.shard.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key);
        }
        // Drop sender after removing the shard entry so waking waiters never re-read a dead slot.
        let _ = self.tx.take();
    }
}

/// A short-lived cache in front of the system resolver; see [`SYSTEM_POSITIVE_TTL`].
pub(crate) struct SystemCache {
    cache: AnswerCache,
    inflight: Box<[CachePadded<SystemSingleflightShard>; CACHE_SHARDS]>,
}

impl Default for SystemCache {
    fn default() -> Self {
        Self {
            cache: AnswerCache::new(SYSTEM_CACHE_LIMIT, Some(Duration::ZERO)),
            inflight: Box::new(std::array::from_fn(|_| Default::default())),
        }
    }
}

fn system_cache_key(name: &str) -> std::borrow::Cow<'_, str> {
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(name.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    }
}

impl SystemCache {
    /// Fresh (unexpired) cached addresses of `name` (an empty answer is a cached
    /// failure), or `None` when a lookup is needed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn get_fresh(&self, name: &str) -> Option<Arc<[IpAddr]>> {
        let name = system_cache_key(name);
        self.cache.get_fresh(&name)
    }

    /// The addresses of `name` (an empty answer is a cached failure), or `None`
    /// when they must be asked for.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn get(&self, name: &str) -> Option<Arc<[IpAddr]>> {
        self.get_fresh(name)
    }

    fn insert_normalized(&self, name: &str, ips: Option<&[IpAddr]>) -> Arc<[IpAddr]> {
        match ips {
            Some(ips) if !ips.is_empty() => {
                let mut kept: Vec<IpAddr> = Vec::with_capacity(ips.len().min(MAX_ANSWER_IPS));
                for ip in ips {
                    if kept.len() < MAX_ANSWER_IPS && !kept.contains(ip) {
                        kept.push(*ip);
                    }
                }
                let shared: Arc<[IpAddr]> = kept.into();
                self.cache
                    .insert(name, Arc::clone(&shared), SYSTEM_POSITIVE_TTL);
                shared
            }
            _ => {
                let empty = empty_ips();
                self.cache
                    .insert(name, Arc::clone(&empty), SYSTEM_NEGATIVE_TTL);
                empty
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn insert(&self, name: &str, ips: Option<&[IpAddr]>) {
        let name = system_cache_key(name);
        self.insert_normalized(&name, ips);
    }

    pub(crate) fn clear(&self) {
        self.cache.clear();
    }

    /// Resolves `name` via the system resolver (`getaddrinfo`) with sharded
    /// singleflight deduplication, `SYSTEM_LOOKUPS` concurrency limiting,
    /// bounded `limit` timeout, and short-lived positive/negative caching.
    pub(crate) async fn resolve(&self, name: &str, limit: Duration) -> Result<Arc<[IpAddr]>> {
        let key_cow = system_cache_key(name);
        let key_str: &str = key_cow.as_ref();
        if let Some(ips) = self.cache.get_fresh(key_str) {
            ensure!(!ips.is_empty(), "failed to resolve {name} (cached)");
            return Ok(ips);
        }
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let shard: &SystemSingleflightShard = &self.inflight[fast_shard_index(key_str)];
            let role = {
                let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rx) = map.get(key_str) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    let key: Arc<str> = Arc::from(key_str);
                    map.insert(Arc::clone(&key), rx);
                    Ok(SystemInflightGuard {
                        shard,
                        key: Some(key),
                        tx: Some(tx),
                    })
                }
            };
            match role {
                Ok(guard) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let lookup_res = if remaining.is_zero() {
                        Err(anyhow::anyhow!("system DNS lookup timed out for {name}"))
                    } else {
                        match timeout(remaining, async {
                            let _permit = SYSTEM_LOOKUPS.acquire().await?;
                            Ok::<_, anyhow::Error>(
                                lookup_host((name, 0))
                                    .await?
                                    .map(|a| a.ip())
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .await
                        {
                            Ok(Ok(ips)) => Ok(ips),
                            Ok(Err(err)) => Err(err),
                            Err(_) => {
                                Err(anyhow::anyhow!("system DNS lookup timed out for {name}"))
                            }
                        }
                    };
                    match lookup_res {
                        Ok(ips) if !ips.is_empty() => {
                            let kept = self.insert_normalized(key_str, Some(&ips));
                            guard.complete(Ok(Arc::clone(&kept)));
                            return Ok(kept);
                        }
                        Ok(_) => {
                            self.insert_normalized(key_str, None);
                            let msg: Arc<str> =
                                Arc::from(format!("system DNS returned no addresses for {name}"));
                            guard.complete(Err(Arc::clone(&msg)));
                            bail!("{msg}");
                        }
                        Err(err) => {
                            self.insert_normalized(key_str, None);
                            let msg: Arc<str> = Arc::from(err.to_string());
                            guard.complete(Err(msg));
                            return Err(err);
                        }
                    }
                }
                Err(mut rx) => loop {
                    if let Some(res) = rx.borrow().clone() {
                        return res.map_err(|msg| anyhow::anyhow!("{msg}"));
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        bail!("system DNS lookup timed out for {name}");
                    }
                    match timeout(remaining, rx.changed()).await {
                        Ok(Ok(())) => continue,
                        Ok(Err(_)) => {
                            if let Some(res) = rx.borrow().clone() {
                                return res.map_err(|msg| anyhow::anyhow!("{msg}"));
                            }
                            // Leader was cancelled before finishing; check cache then retry.
                            if let Some(ips) = self.cache.get_fresh(key_str) {
                                ensure!(!ips.is_empty(), "failed to resolve {name} (cached)");
                                return Ok(ips);
                            }
                            break;
                        }
                        Err(_) => bail!("system DNS lookup timed out for {name}"),
                    }
                },
            }
        }
    }
}

/// Caps concurrent blocking `getaddrinfo` calls so a dead system resolver cannot
/// exhaust tokio's blocking pool.
static SYSTEM_LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
/// Max addresses kept per answer (a hostile upstream can return thousands).
const MAX_ANSWER_IPS: usize = 64;
const QUERY_TIMEOUT: Duration = Duration::from_millis(4000);

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    hosts: HostMap,
    #[serde(default)]
    servers: Vec<ServerConfig>,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    disable_cache: bool,
    #[serde(default)]
    disable_fallback: bool,
    #[serde(default)]
    disable_fallback_if_match: bool,
    #[serde(default)]
    query_strategy: Strategy,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    serve_stale: bool,
    #[serde(default, rename = "serveExpiredTTL")]
    serve_expired_ttl: u64,
    #[serde(default)]
    enable_parallel_query: bool,
    #[serde(default)]
    use_system_hosts: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HostValue {
    One(String),
    Many(Vec<String>),
}

enum HostTarget {
    Ips {
        all: Arc<[IpAddr]>,
        v4: Arc<[IpAddr]>,
        v6: Arc<[IpAddr]>,
    },
    Alias(Box<str>),
    /// Xray `"#<rcode>"`: answer with this RCODE (`#0` = empty answer).
    Rcode(u16),
}

impl HostTarget {
    fn from_ips(mut ips: Vec<IpAddr>) -> Self {
        dedup_ips(&mut ips);
        let all: Arc<[IpAddr]> = ips.into();
        let v4_count = all.iter().filter(|ip| ip.is_ipv4()).count();
        let v6_count = all.len() - v4_count;
        let v4: Arc<[IpAddr]> = if v4_count == all.len() {
            Arc::clone(&all)
        } else if v4_count == 0 {
            empty_ips()
        } else {
            all.iter().copied().filter(IpAddr::is_ipv4).collect()
        };
        let v6: Arc<[IpAddr]> = if v6_count == all.len() {
            Arc::clone(&all)
        } else if v6_count == 0 {
            empty_ips()
        } else {
            all.iter().copied().filter(IpAddr::is_ipv6).collect()
        };
        Self::Ips { all, v4, v6 }
    }
}

/// DNS RCODE carried as an error (Xray `dns.RCodeError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsRcode(pub u16);

impl std::fmt::Display for DnsRcode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNS rcode {}", self.0)
    }
}

impl std::error::Error for DnsRcode {}

/// `hosts` object keeping the written order (Xray evaluates rules in order).
#[derive(Default)]
struct HostMap(Vec<(String, HostValue)>);

impl<'de> Deserialize<'de> for HostMap {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = HostMap;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a DNS hosts object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(entry) = map.next_entry::<String, HostValue>()? {
                    out.push(entry);
                }
                Ok(HostMap(out))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ServerConfig {
    Address(String),
    WithDomains(ServerObject),
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerObject {
    address: String,
    port: Option<u16>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    skip_fallback: bool,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    query_strategy: Option<String>,
    #[serde(default, rename = "expectedIPs")]
    expected_ips: Vec<String>,
    #[serde(default)]
    disable_cache: bool,
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default, rename = "expectIPs")]
    expect_ips: Vec<String>,
    #[serde(default, rename = "unexpectedIPs")]
    unexpected_ips: Vec<String>,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    final_query: bool,
    /// Names Xray ignores; kept to report them.
    #[serde(flatten)]
    extra: HashMap<String, serde_json::Value>,
}

#[derive(Default, Clone, Copy)]
enum Strategy {
    #[default]
    UseIP,
    UseIPv4,
    UseIPv6,
}

/// Xray `resolveQueryStrategy`: case-insensitive with `_`/`-` aliases. `UseSys`
/// maps to `UseIP` (no route check here). Unknown values are rejected.
impl<'de> Deserialize<'de> for Strategy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let key = text.to_ascii_lowercase().replace(['_', '-'], "");
        match key.as_str() {
            "" | "useip" | "usesys" | "usesystem" => Ok(Self::UseIP),
            "useip4" | "useipv4" => Ok(Self::UseIPv4),
            "useip6" | "useipv6" => Ok(Self::UseIPv6),
            _ => Err(serde::de::Error::custom(format!(
                "unknown DNS queryStrategy {text:?}"
            ))),
        }
    }
}

enum ServerAddress {
    System,
    FakeDns,
    Udp(UdpUpstream),
    Tcp(TcpUpstream),
    Tls(TlsUpstream),
    Https(HttpsUpstream),
    Quic(QuicUpstream),
    H3(H3Upstream),
}

const POOL_MAX_IDLE: usize = 4;
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const UDP_POOL_MAX_IDLE: usize = 8;
const UDP_SOCKET_MAX_USES: u32 = 64;
const DOQ_NO_ERROR: u32 = 0;

struct UdpUpstream {
    address: SocketAddr,
    local: bool,
    pool: Mutex<Vec<(crate::address::Options, tokio::net::UdpSocket, Instant, u32)>>,
}

impl UdpUpstream {
    fn new(address: SocketAddr, local: bool) -> Self {
        Self {
            address,
            local,
            pool: Mutex::new(Vec::new()),
        }
    }

    fn take_pooled(
        &self,
        options: &crate::address::Options,
    ) -> Option<(tokio::net::UdpSocket, u32)> {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        pool.retain(|(_, _, used, uses)| {
            now.duration_since(*used) < POOL_IDLE_TTL && *uses < UDP_SOCKET_MAX_USES
        });
        let pos = pool.iter().rposition(|(opts, _, _, _)| opts == options)?;
        let (_, socket, _, uses) = pool.swap_remove(pos);
        Some((socket, uses))
    }

    fn put_pooled(
        &self,
        options: &crate::address::Options,
        socket: tokio::net::UdpSocket,
        uses: u32,
    ) {
        if uses >= UDP_SOCKET_MAX_USES {
            return;
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        pool.retain(|(_, _, used, u)| {
            now.duration_since(*used) < POOL_IDLE_TTL && *u < UDP_SOCKET_MAX_USES
        });
        if pool.len() < UDP_POOL_MAX_IDLE {
            pool.push((options.clone(), socket, now, uses));
        }
    }

    fn clear_pool(&self) {
        self.pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

struct TcpUpstream {
    address: SocketAddr,
    local: bool,
    pool: Mutex<Vec<(crate::address::Options, tokio::net::TcpStream, Instant)>>,
}

impl TcpUpstream {
    fn new(address: SocketAddr, local: bool) -> Self {
        Self {
            address,
            local,
            pool: Mutex::new(Vec::new()),
        }
    }

    fn take_pooled(&self, options: &crate::address::Options) -> Option<tokio::net::TcpStream> {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        pool.retain(|(_, _, used)| now.duration_since(*used) < POOL_IDLE_TTL);
        let pos = pool.iter().rposition(|(opts, _, _)| opts == options)?;
        let (_, stream, _) = pool.swap_remove(pos);
        Some(stream)
    }

    fn put_pooled(&self, options: &crate::address::Options, stream: tokio::net::TcpStream) {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        pool.retain(|(_, _, used)| now.duration_since(*used) < POOL_IDLE_TTL);
        if pool.len() < POOL_MAX_IDLE {
            pool.push((options.clone(), stream, now));
        }
    }

    fn clear_pool(&self) {
        self.pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

type QuicEndpointPair = Mutex<(Option<quinn::Endpoint>, Option<quinn::Endpoint>)>;

fn get_or_create_quic_endpoint(
    endpoints: &QuicEndpointPair,
    is_v6: bool,
) -> Result<quinn::Endpoint> {
    let mut guard = endpoints.lock().unwrap_or_else(|e| e.into_inner());
    let slot = if is_v6 { &mut guard.1 } else { &mut guard.0 };
    if let Some(ep) = slot.as_ref() {
        return Ok(ep.clone());
    }
    let local: SocketAddr = if is_v6 {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let udp_socket = crate::quic::socket(local)?;
    let ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        udp_socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    *slot = Some(ep.clone());
    Ok(ep)
}

fn rebind_quic_endpoints(endpoints: &QuicEndpointPair) -> (bool, bool) {
    let mut guard = endpoints.lock().unwrap_or_else(|e| e.into_inner());
    let v4_rebound = if let Some(ep) = guard.0.as_ref() {
        let ok = crate::quic::socket((Ipv4Addr::UNSPECIFIED, 0).into())
            .ok()
            .and_then(|sock| ep.rebind(sock).ok())
            .is_some();
        if !ok {
            guard.0 = None;
        }
        ok
    } else {
        false
    };
    let v6_rebound = if let Some(ep) = guard.1.as_ref() {
        let ok = crate::quic::socket((Ipv6Addr::UNSPECIFIED, 0).into())
            .ok()
            .and_then(|sock| ep.rebind(sock).ok())
            .is_some();
        if !ok {
            guard.1 = None;
        }
        ok
    } else {
        false
    };
    (v4_rebound, v6_rebound)
}

struct PooledQuic {
    id: u64,
    generation: u64,
    peer: SocketAddr,
    conn: quinn::Connection,
    last_used: Instant,
}

struct QuicUpstream {
    host: String,
    port: u16,
    local: bool,
    pool: Mutex<Option<PooledQuic>>,
    endpoints: QuicEndpointPair,
    dial_lock: tokio::sync::Mutex<()>,
    next_id: AtomicU64,
    generation: AtomicU64,
    #[cfg(test)]
    zero_rtt_accepted: AtomicU64,
    #[cfg(test)]
    zero_rtt_rejected: AtomicU64,
}

impl QuicUpstream {
    fn parse(rest: &str, port: Option<u16>, local: bool) -> Result<Self> {
        ensure!(
            !rest.contains('?') && !rest.contains('#'),
            "DoQ URL query/fragment is unsupported"
        );
        let authority = rest
            .split_once('/')
            .map_or(rest, |(authority, _)| authority);
        ensure!(!authority.is_empty(), "DoQ URL lacks authority");
        let (host, explicit_port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .context("invalid DoQ IPv6 endpoint")?;
            host.parse::<Ipv6Addr>()
                .context("invalid DoQ IPv6 address")?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .context("invalid DoQ endpoint suffix")?,
                )
            };
            (host, port)
        } else if authority.parse::<IpAddr>().is_ok() {
            (authority, None)
        } else {
            authority
                .rsplit_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)))
        };
        let explicit_port = explicit_port
            .map(|value| value.parse::<u16>().context("invalid DoQ port"))
            .transpose()?;
        ensure!(
            port.zip(explicit_port)
                .is_none_or(|(left, right)| left == right),
            "conflicting DoQ ports"
        );
        let port = explicit_port.or(port).unwrap_or(853);
        ensure!(port != 0, "invalid DoQ port");
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        ensure!(!host.is_empty(), "empty DoQ host");
        quinn::rustls::pki_types::ServerName::try_from(host.clone())
            .context("invalid DoQ server name")?;
        Ok(Self {
            host,
            port,
            local,
            pool: Mutex::new(None),
            endpoints: Mutex::new((None, None)),
            dial_lock: tokio::sync::Mutex::new(()),
            next_id: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            #[cfg(test)]
            zero_rtt_accepted: AtomicU64::new(0),
            #[cfg(test)]
            zero_rtt_rejected: AtomicU64::new(0),
        })
    }
}

fn rebuild_https_uri_with_port(uri: &http::Uri, host: &str, port: u16) -> Result<http::Uri> {
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut parts = uri.clone().into_parts();
    parts.authority = Some(authority.parse()?);
    Ok(http::Uri::from_parts(parts)?)
}

struct PooledH3 {
    id: u64,
    generation: u64,
    peer: SocketAddr,
    conn: quinn::Connection,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    driver: Arc<AbortOnDrop<()>>,
    last_used: Instant,
}

struct H3Upstream {
    host: String,
    port: u16,
    local: bool,
    uri: http::Uri,
    pool: Mutex<Option<PooledH3>>,
    endpoints: QuicEndpointPair,
    dial_lock: tokio::sync::Mutex<()>,
    next_id: AtomicU64,
    generation: AtomicU64,
}

impl H3Upstream {
    fn parse(rest: &str, port: Option<u16>, local: bool) -> Result<Self> {
        let uri: http::Uri = format!("https://{rest}")
            .parse()
            .context("invalid DoH3 URL")?;
        ensure!(uri.scheme_str() == Some("https"), "invalid DoH3 URL scheme");
        let authority = uri.authority().context("DoH3 URL lacks authority")?;
        ensure!(uri.path().starts_with('/'), "DoH3 URL lacks path");
        ensure!(uri.query().is_none(), "DoH3 URL query is unsupported");
        let auth_str = authority.as_str();
        let (host, explicit_port) = if let Some(bracketed) = auth_str.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .context("invalid DoH3 IPv6 endpoint")?;
            host.parse::<Ipv6Addr>()
                .context("invalid DoH3 IPv6 address")?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .context("invalid DoH3 endpoint suffix")?,
                )
            };
            (host, port)
        } else if auth_str.parse::<IpAddr>().is_ok() {
            (auth_str, None)
        } else {
            auth_str
                .rsplit_once(':')
                .map_or((auth_str, None), |(host, port)| (host, Some(port)))
        };
        let explicit_port = explicit_port
            .map(|value| value.parse::<u16>().context("invalid DoH3 port"))
            .transpose()?;
        ensure!(
            port.zip(explicit_port)
                .is_none_or(|(left, right)| left == right),
            "conflicting DoH3 ports"
        );
        let port = explicit_port.or(port).unwrap_or(443);
        ensure!(port != 0, "invalid DoH3 port");
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        ensure!(!host.is_empty(), "empty DoH3 host");
        quinn::rustls::pki_types::ServerName::try_from(host.clone())
            .context("invalid DoH3 server name")?;
        let uri = if explicit_port.is_none() && port != 443 {
            rebuild_https_uri_with_port(&uri, &host, port).context("invalid DoH3 URL with port")?
        } else {
            uri
        };
        Ok(Self {
            host,
            port,
            local,
            uri,
            pool: Mutex::new(None),
            endpoints: Mutex::new((None, None)),
            dial_lock: tokio::sync::Mutex::new(()),
            next_id: AtomicU64::new(1),
            generation: AtomicU64::new(0),
        })
    }
}

struct PooledH2 {
    id: u64,
    generation: u64,
    peer: SocketAddr,
    options: Arc<crate::address::Options>,
    sender: h2::client::SendRequest<bytes::Bytes>,
    driver: Arc<AbortOnDrop<Result<(), h2::Error>>>,
    last_used: Instant,
}

struct HttpsUpstream {
    tls: TlsUpstream,
    local: bool,
    uri: http::Uri,
    pool: Mutex<Option<PooledH2>>,
    dial_lock: tokio::sync::Mutex<()>,
    next_id: AtomicU64,
    generation: AtomicU64,
}

impl HttpsUpstream {
    fn parse(address: &str, port: Option<u16>, local: bool) -> Result<Self> {
        let uri: http::Uri = address.parse().context("invalid DoH URL")?;
        ensure!(uri.scheme_str() == Some("https"), "DoH URL must use HTTPS");
        let authority = uri.authority().context("DoH URL lacks authority")?;
        ensure!(uri.path().starts_with('/'), "DoH URL lacks path");
        ensure!(uri.query().is_none(), "DoH URL query is unsupported");
        let explicit_port = authority.port_u16();
        let tls = TlsUpstream::parse_with_default(authority.as_str(), port, 443, local)?;
        let uri = if explicit_port.is_none() && tls.port != 443 {
            rebuild_https_uri_with_port(&uri, &tls.host, tls.port)
                .context("invalid DoH URL with port")?
        } else {
            uri
        };
        Ok(Self {
            tls,
            local,
            uri,
            pool: Mutex::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
            next_id: AtomicU64::new(1),
            generation: AtomicU64::new(0),
        })
    }
}
struct TlsUpstream {
    host: String,
    port: u16,
    local: bool,
    server_name: ServerName<'static>,
    pool: Mutex<
        Vec<(
            SocketAddr,
            crate::address::Options,
            TlsStream<rustls::ClientSide>,
            Instant,
        )>,
    >,
}

impl TlsUpstream {
    fn parse(address: &str, port: Option<u16>, local: bool) -> Result<Self> {
        Self::parse_with_default(address, port, 853, local)
    }

    fn parse_with_default(
        address: &str,
        port: Option<u16>,
        default_port: u16,
        local: bool,
    ) -> Result<Self> {
        let address = address.strip_suffix('/').unwrap_or(address);
        let (host, explicit_port) = if let Some(bracketed) = address.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .context("invalid DoT IPv6 endpoint")?;
            host.parse::<std::net::Ipv6Addr>()
                .context("invalid DoT IPv6 address")?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .context("invalid DoT endpoint suffix")?,
                )
            };
            (host, port)
        } else if address.parse::<IpAddr>().is_ok() {
            (address, None)
        } else {
            address
                .rsplit_once(':')
                .map_or((address, None), |(host, port)| (host, Some(port)))
        };
        let explicit_port = explicit_port
            .map(|value| value.parse::<u16>().context("invalid DoT port"))
            .transpose()?;
        ensure!(
            port.zip(explicit_port)
                .is_none_or(|(left, right)| left == right),
            "conflicting DoT ports"
        );
        let port = explicit_port.or(port).unwrap_or(default_port);
        ensure!(port != 0, "invalid DoT port");
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let server_name = ServerName::try_from(host.clone()).context("invalid DoT server name")?;
        Ok(Self {
            host,
            port,
            local,
            server_name,
            pool: Mutex::new(Vec::new()),
        })
    }

    fn take_pooled(
        &self,
        allow_tcp: AllowAddr<'_>,
    ) -> Option<(
        SocketAddr,
        crate::address::Options,
        TlsStream<rustls::ClientSide>,
    )> {
        let now = Instant::now();
        loop {
            let candidate = {
                let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                pool.retain(|(_, _, _, used)| now.duration_since(*used) < POOL_IDLE_TTL);
                pool.pop()
            };
            let (peer, opts, stream, _) = candidate?;
            if self.local || allow_tcp(peer).as_ref() == Some(&opts) {
                return Some((peer, opts, stream));
            }
        }
    }

    fn put_pooled(
        &self,
        peer: SocketAddr,
        options: crate::address::Options,
        stream: TlsStream<rustls::ClientSide>,
    ) {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        pool.retain(|(_, _, _, used)| now.duration_since(*used) < POOL_IDLE_TTL);
        if pool.len() < POOL_MAX_IDLE {
            pool.push((peer, options, stream, now));
        }
    }
}
fn load_system_certificates() -> Result<Vec<CertificateDer<'static>>> {
    const FILES: [&str; 5] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    const DIRS: [&str; 3] = [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
        "/data/misc/user/0/cacerts-added",
    ];

    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        let bundle = std::fs::read(path).context("read configured system CA bundle")?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle)
            .filter_map(Result::ok)
            .collect();
        ensure!(
            !certs.is_empty(),
            "configured SSL_CERT_FILE has no usable certificates"
        );
        return Ok(certs);
    }

    if let Some(bundle) = FILES.into_iter().find_map(|path| std::fs::read(path).ok()) {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle)
            .filter_map(Result::ok)
            .collect();
        if !certs.is_empty() {
            return Ok(certs);
        }
    }

    let mut certs = Vec::new();
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Some(env_dirs) = std::env::var_os("SSL_CERT_DIR") {
        dirs.extend(std::env::split_paths(&env_dirs));
    }
    for dir in DIRS {
        dirs.push(std::path::PathBuf::from(dir));
    }

    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(data) = std::fs::read(&path) else {
                continue;
            };
            for cert in CertificateDer::pem_slice_iter(&data).filter_map(Result::ok) {
                certs.push(cert);
            }
        }
        // On Android 14+, /apex/com.android.conscrypt/cacerts is the canonical store;
        // if we loaded system roots there, still check user-added certs, skip legacy dupes.
        if !certs.is_empty() && dir == std::path::Path::new("/apex/com.android.conscrypt/cacerts") {
            if let Ok(entries) = std::fs::read_dir("/data/misc/user/0/cacerts-added") {
                for entry in entries.flatten() {
                    if let Ok(data) = std::fs::read(entry.path()) {
                        for cert in CertificateDer::pem_slice_iter(&data).filter_map(Result::ok) {
                            certs.push(cert);
                        }
                    }
                }
            }
            break;
        }
    }

    ensure!(
        !certs.is_empty(),
        "no system root certificates; pin the server certificate instead"
    );
    Ok(certs)
}

pub fn system_certificates() -> Result<Vec<CertificateDer<'static>>> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return load_system_certificates();
    }
    static CACHE: std::sync::OnceLock<Vec<CertificateDer<'static>>> = std::sync::OnceLock::new();
    if let Some(cached) = CACHE.get() {
        return Ok(cached.clone());
    }
    let loaded = load_system_certificates()?;
    let _ = CACHE.set(loaded.clone());
    Ok(loaded)
}

pub fn system_roots_arc() -> Result<Arc<RootCertStore>> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return Ok(Arc::new(system_roots()?));
    }
    static ROOTS_CACHE: std::sync::OnceLock<Arc<RootCertStore>> = std::sync::OnceLock::new();
    if let Some(cached) = ROOTS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let loaded = Arc::new(system_roots()?);
    let _ = ROOTS_CACHE.set(Arc::clone(&loaded));
    Ok(loaded)
}

pub fn system_roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let (loaded, _) = roots.add_parsable_certificates(load_system_certificates()?);
    ensure!(loaded != 0, "system CA bundle has no usable certificates");
    Ok(roots)
}

fn system_tls_config() -> Result<Arc<ClientConfig>> {
    let roots = system_roots_arc()?;
    let config = ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_root_certificates(roots)
        .with_no_client_auth()?;
    Ok(Arc::new(config))
}

fn load_quinn_roots() -> Result<quinn::rustls::RootCertStore> {
    let mut roots = quinn::rustls::RootCertStore::empty();
    let (loaded, _) = roots.add_parsable_certificates(system_certificates()?);
    ensure!(loaded != 0, "system CA bundle has no usable certificates");
    Ok(roots)
}

pub(crate) fn system_quinn_roots() -> Result<Arc<quinn::rustls::RootCertStore>> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return Ok(Arc::new(load_quinn_roots()?));
    }
    static ROOTS_CACHE: std::sync::OnceLock<Arc<quinn::rustls::RootCertStore>> =
        std::sync::OnceLock::new();
    if let Some(cached) = ROOTS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let loaded = Arc::new(load_quinn_roots()?);
    let _ = ROOTS_CACHE.set(Arc::clone(&loaded));
    Ok(loaded)
}

fn build_doq_client_config(
    roots: impl Into<Arc<quinn::rustls::RootCertStore>>,
) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(quinn::rustls::crypto::aws_lc_rs::default_provider());
    let mut crypto = quinn::rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"doq".to_vec()];
    crypto.enable_early_data = true;
    crypto.resumption = quinn::rustls::client::Resumption::in_memory_sessions(256);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    let mut config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(POOL_IDLE_TTL.try_into()?))
        .keep_alive_interval(None)
        .max_concurrent_bidi_streams(100u32.into())
        .max_concurrent_uni_streams(0u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn system_doq_client_config() -> Result<quinn::ClientConfig> {
    build_doq_client_config(system_quinn_roots()?)
}

fn build_h3_client_config(
    roots: impl Into<Arc<quinn::rustls::RootCertStore>>,
) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(quinn::rustls::crypto::aws_lc_rs::default_provider());
    let mut crypto = quinn::rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    let mut config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(POOL_IDLE_TTL.try_into()?))
        .keep_alive_interval(None)
        .max_concurrent_bidi_streams(100u32.into())
        .max_concurrent_uni_streams(10u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn system_h3_client_config() -> Result<quinn::ClientConfig> {
    build_h3_client_config(system_quinn_roots()?)
}

#[derive(Clone)]
struct SharedDnsErr {
    rcode: Option<u16>,
    message: Arc<str>,
}

impl SharedDnsErr {
    fn from_anyhow(err: &anyhow::Error) -> Self {
        let rcode = err.downcast_ref::<DnsRcode>().map(|r| r.0);
        let message: Arc<str> = Arc::from(err.to_string());
        Self { rcode, message }
    }

    fn into_anyhow(self) -> anyhow::Error {
        if let Some(code) = self.rcode {
            anyhow::Error::new(DnsRcode(code))
        } else {
            anyhow::anyhow!("{}", self.message)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum QueryFamily {
    Both = 0,
    V4Only = 1,
    V6Only = 2,
}

#[derive(Clone, Eq, PartialEq)]
struct SingleflightKey(Arc<str>, QueryFamily, bool);

trait SingleflightKeyView {
    fn key_parts(&self) -> (&str, QueryFamily, bool);
}

impl SingleflightKeyView for SingleflightKey {
    #[inline]
    fn key_parts(&self) -> (&str, QueryFamily, bool) {
        (&self.0, self.1, self.2)
    }
}

impl std::hash::Hash for SingleflightKey {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

struct SingleflightKeyRef<'a>(&'a str, QueryFamily, bool);

impl SingleflightKeyView for SingleflightKeyRef<'_> {
    #[inline]
    fn key_parts(&self) -> (&str, QueryFamily, bool) {
        (self.0, self.1, self.2)
    }
}

impl<'a> std::borrow::Borrow<dyn SingleflightKeyView + 'a> for SingleflightKey {
    #[inline]
    fn borrow(&self) -> &(dyn SingleflightKeyView + 'a) {
        self
    }
}

impl PartialEq for dyn SingleflightKeyView + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn SingleflightKeyView + '_ {}

impl std::hash::Hash for dyn SingleflightKeyView + '_ {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

type SingleflightResult = std::result::Result<Arc<[IpAddr]>, SharedDnsErr>;
type SingleflightValue = tokio::sync::watch::Receiver<Option<SingleflightResult>>;
type SingleflightShard = Mutex<HashMap<SingleflightKey, SingleflightValue>>;

struct InflightGuard<'a> {
    shard: &'a SingleflightShard,
    key: Option<SingleflightKey>,
    tx: Option<tokio::sync::watch::Sender<Option<SingleflightResult>>>,
}

impl<'a> InflightGuard<'a> {
    fn complete(mut self, result: SingleflightResult) {
        if let Some(key) = self.key.take() {
            let mut map = self.shard.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result));
        }
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut map = self.shard.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key);
        }
        // Drop sender after removing the shard entry so waking waiters never re-read a dead slot.
        let _ = self.tx.take();
    }
}

struct Server {
    policy: usize,
    address: ServerAddress,
    domains: Domains,
    skip_fallback: bool,
    /// Routing sees this instead of the resolver's tag.
    tag: String,
    query_strategy: Option<Strategy>,
    disable_cache: bool,
    timeout: Duration,
    expect_ips: IpRangeSet,
    unexpected_ips: IpRangeSet,
    /// `"*"` in expectIPs / unexpectedIPs: filter only reorders, never drops the answer.
    expect_prior: bool,
    unexpected_prior: bool,
    client_subnet: Option<ClientSubnet>,
    final_query: bool,
}

pub struct Resolver {
    exact_hosts: HashMap<Box<str>, Vec<(usize, HostTarget)>>,
    pattern_host_targets: Vec<(usize, HostTarget)>,
    pattern_host_trie: DomainTrie<u32>,
    pattern_host_fallback: Vec<(u32, Domains)>,
    servers: Vec<Server>,
    strategy: Strategy,
    /// Whether unmatched servers are asked at all, and after a domain match.
    fallback: (bool, bool),
    pub tag: String,
    /// Indexed by `QueryFamily as usize`.
    cache: Option<[AnswerCache; 3]>,
    inflight: Box<[CachePadded<SingleflightShard>; CACHE_SHARDS]>,
    serve_stale: bool,
    serve_expired_ttl: Duration,
    enable_parallel_query: bool,
    tls: Option<Arc<ClientConfig>>,
    doh_tls: Option<Arc<ClientConfig>>,
    doq: Option<quinn::ClientConfig>,
    doh3: Option<quinn::ClientConfig>,
    fakedns: Option<Arc<crate::fakedns::FakeDns>>,
    has_fakedns_server: bool,
}

fn parse_ip_endpoint(
    text: &str,
    explicit_port: Option<u16>,
    default_port: u16,
) -> Result<SocketAddr> {
    let text = text.trim().trim_end_matches('/');
    if let Ok(addr) = text.parse::<SocketAddr>() {
        let port = explicit_port.unwrap_or(addr.port());
        ensure!(port != 0, "invalid DNS upstream port");
        return Ok(SocketAddr::new(addr.ip(), port));
    }
    let ip: IpAddr = text
        .parse()
        .with_context(|| format!("DNS upstream must be an IP, localhost, udp://, tcp://, tls://, https://, quic://, or h3:// (got {text:?})"))?;
    let port = explicit_port.unwrap_or(default_port);
    ensure!(port != 0, "invalid DNS upstream port");
    Ok(SocketAddr::new(ip, port))
}

fn load_system_hosts(
    exact_hosts: &mut HashMap<Box<str>, Vec<(usize, HostTarget)>>,
    next_rule_idx: &mut usize,
) {
    #[cfg(unix)]
    let path = "/etc/hosts";
    #[cfg(windows)]
    let path = r"C:\Windows\System32\drivers\etc\hosts";
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut by_name: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut parts = line.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        for name in parts {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            let entry = by_name.entry(name).or_default();
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }
    }
    for (name, ips) in by_name {
        let rule_idx = *next_rule_idx;
        *next_rule_idx += 1;
        exact_hosts
            .entry(name.into_boxed_str())
            .or_default()
            .push((rule_idx, HostTarget::from_ips(ips)));
    }
}

fn parse_client_subnet(text: &str) -> Result<Option<ClientSubnet>> {
    if text.is_empty() {
        return Ok(None);
    }
    if let Ok(net) = text.parse::<IpNet>() {
        return Ok(Some(ClientSubnet::new(net.network(), net.prefix_len(), 0)));
    }
    let ip: IpAddr = text
        .parse()
        .with_context(|| format!("invalid DNS clientIp: {text}"))?;
    let prefix = if ip.is_ipv4() { 24 } else { 56 };
    let net = IpNet::new(ip, prefix)
        .with_context(|| format!("invalid DNS clientIp prefix: {text}/{prefix}"))?;
    Ok(Some(ClientSubnet::new(net.network(), prefix, 0)))
}

fn compile_ip_nets(items: &[String], geodata: &mut Geodata) -> Result<IpRangeSet> {
    let mut builder = IpRangeSetBuilder::default();
    for item in items {
        if item == "*" {
            // Xray "priority" mode, handled by the caller.
            continue;
        }
        if let Some((group, _)) = geodata.cidrs(item)? {
            for net in group {
                builder.add(net);
            }
        } else if let Ok(net) = item.parse::<IpNet>() {
            builder.add(net);
        } else if let Ok(ip) = item.parse::<IpAddr>() {
            builder.add(IpNet::from(ip));
        } else {
            bail!("invalid DNS IP matcher: {item}");
        }
    }
    Ok(builder.build())
}

fn dedup_ips(ips: &mut Vec<IpAddr>) {
    let mut write = 0;
    for read in 0..ips.len() {
        let ip = ips[read];
        if !ips[..write].contains(&ip) {
            ips[write] = ip;
            write += 1;
            if write == MAX_ANSWER_IPS {
                break;
            }
        }
    }
    ips.truncate(write);
}

fn build_hickory_name(name: &str) -> Result<Name> {
    if name.len() < 255 {
        let mut buf = [0u8; 255];
        buf[..name.len()].copy_from_slice(name.as_bytes());
        buf[name.len()] = b'.';
        let fqdn =
            std::str::from_utf8(&buf[..name.len() + 1]).expect("valid UTF-8 name with ASCII dot");
        Ok(Name::from_ascii(fqdn)?)
    } else {
        Ok(Name::from_ascii(format!("{name}."))?)
    }
}

fn resolve_query_name<'a>(cell: &'a std::sync::OnceLock<Name>, name: &str) -> Result<&'a Name> {
    if let Some(q) = cell.get() {
        return Ok(q);
    }
    let built = build_hickory_name(name)?;
    Ok(cell.get_or_init(|| built))
}

struct SmallHostHits {
    inline: [u32; 8],
    len: usize,
    overflow: Vec<u32>,
}

impl SmallHostHits {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [0; 8],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, idx: u32) {
        if !self.overflow.is_empty() {
            self.overflow.push(idx);
        } else if self.len < self.inline.len() {
            self.inline[self.len] = idx;
            self.len += 1;
        } else {
            self.overflow.reserve(16);
            self.overflow.extend_from_slice(&self.inline);
            self.overflow.push(idx);
        }
    }

    #[inline]
    fn sort_dedup(&mut self) {
        if !self.overflow.is_empty() {
            self.overflow.sort_unstable();
            self.overflow.dedup();
        } else if self.len > 1 {
            let slice = &mut self.inline[..self.len];
            slice.sort_unstable();
            let mut w = 1;
            for r in 1..slice.len() {
                if slice[r] != slice[w - 1] {
                    slice[w] = slice[r];
                    w += 1;
                }
            }
            self.len = w;
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u32] {
        if !self.overflow.is_empty() {
            &self.overflow
        } else {
            &self.inline[..self.len]
        }
    }
}

struct PatternHostAcc<'a> {
    trie: &'a mut DomainTrie<u32>,
    fallback: Vec<String>,
    dense_idx: u32,
}

impl PatternHostAcc<'_> {
    fn add_exact(&mut self, text: &str) {
        let lower = normalized_name(text);
        if is_indexable(lower.as_ref()) {
            self.trie.insert_exact_multi(lower.as_ref(), self.dense_idx);
        } else {
            self.fallback.push(format!("full:{text}"));
        }
    }

    fn add_suffix(&mut self, text: &str) {
        let stripped = text.strip_prefix('.').unwrap_or(text);
        let lower = normalized_name(stripped);
        if is_indexable(lower.as_ref()) {
            self.trie
                .insert_suffix_multi(lower.as_ref(), self.dense_idx);
        } else {
            self.fallback.push(format!("domain:{text}"));
        }
    }
}

impl Resolver {
    pub fn compile(config: Config, geodata: &mut Geodata) -> Result<Self> {
        let mut exact_hosts: HashMap<Box<str>, Vec<(usize, HostTarget)>> = HashMap::new();
        let mut pattern_host_targets: Vec<(usize, HostTarget)> = Vec::new();
        let mut pattern_host_trie: DomainTrie<u32> = DomainTrie::new();
        let mut pattern_host_fallback: Vec<(u32, Domains)> = Vec::new();
        let mut next_rule_idx: usize = 0;
        for (pattern, value) in config.hosts.0 {
            let target = match value {
                HostValue::One(text) => match text.parse::<IpAddr>() {
                    Ok(ip) => HostTarget::from_ips(vec![ip]),
                    Err(_) if text.starts_with('#') => HostTarget::Rcode(
                        text[1..]
                            .parse::<u16>()
                            .with_context(|| format!("invalid DNS host rcode: {text}"))?,
                    ),
                    Err(_) => {
                        ensure!(!text.is_empty(), "empty DNS host mapping");
                        HostTarget::Alias(
                            text.trim_end_matches('.')
                                .to_ascii_lowercase()
                                .into_boxed_str(),
                        )
                    }
                },
                HostValue::Many(list) => {
                    ensure!(!list.is_empty(), "empty DNS host mapping list");
                    let ips = list
                        .iter()
                        .map(|item| {
                            item.parse::<IpAddr>()
                                .with_context(|| format!("invalid DNS host IP: {item}"))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    HostTarget::from_ips(ips)
                }
            };
            let rule_idx = next_rule_idx;
            next_rule_idx += 1;
            let exact_key = if let Some(rest) = pattern.strip_prefix("full:") {
                Some(rest)
            } else if !pattern.contains(':') {
                Some(pattern.as_str())
            } else {
                None
            };
            if let Some(key) = exact_key {
                let normalized = key.trim_end_matches('.').to_ascii_lowercase();
                exact_hosts
                    .entry(normalized.into_boxed_str())
                    .or_default()
                    .push((rule_idx, target));
            } else {
                let dense_idx = u32::try_from(pattern_host_targets.len())
                    .context("too many DNS pattern host rules")?;
                let mut acc = PatternHostAcc {
                    trie: &mut pattern_host_trie,
                    fallback: Vec::new(),
                    dense_idx,
                };
                let matched_geo = geodata.visit_domains(&pattern, |kind, val| {
                    match kind {
                        DomainKind::Full => acc.add_exact(val),
                        DomainKind::Domain => acc.add_suffix(val),
                        DomainKind::Keyword => acc.fallback.push(format!("keyword:{val}")),
                        DomainKind::Regexp => acc.fallback.push(format!("regexp:{val}")),
                    }
                    Ok(())
                })?;
                if !matched_geo {
                    match pattern.split_once(':') {
                        Some(("full", text)) => acc.add_exact(text),
                        Some(("domain", text)) => acc.add_suffix(text),
                        _ => acc.fallback.push(pattern),
                    }
                }
                if !acc.fallback.is_empty() {
                    let matcher = Domains::compile(acc.fallback, geodata)?;
                    pattern_host_fallback.push((dense_idx, matcher));
                }
                pattern_host_targets.push((rule_idx, target));
            }
        }
        pattern_host_trie.seal();
        if config.use_system_hosts {
            load_system_hosts(&mut exact_hosts, &mut next_rule_idx);
        }
        let default_subnet = parse_client_subnet(&config.client_ip)?;
        // Match infra/conf/dns.go buildPolicyID. Endpoints, TTL/cache, timeout
        // and finalQuery aren't policy boundaries. Rule list order doesn't matter.
        let mut policies = HashMap::new();
        let normalized = |s: &str| s.trim().to_lowercase();
        let rules = |items: &[String]| {
            let mut list: Vec<_> = items.iter().map(|s| normalized(s)).collect();
            list.sort_unstable();
            list
        };
        let mut servers = config
            .servers
            .into_iter()
            .map(|server| {
                let obj = match server {
                    ServerConfig::Address(address) => ServerObject {
                        address,
                        ..Default::default()
                    },
                    ServerConfig::WithDomains(obj) => obj,
                };
                let address = if obj.address.eq_ignore_ascii_case("localhost") {
                    ServerAddress::System
                } else if matches!(
                    obj.address.to_ascii_lowercase().as_str(),
                    "fakedns" | "fakedns+others"
                ) {
                    ServerAddress::FakeDns
                } else if let Some(authority) = obj.address.strip_prefix("tls+local://") {
                    ServerAddress::Tls(TlsUpstream::parse(authority, obj.port, true)?)
                } else if let Some(authority) = obj.address.strip_prefix("tls://") {
                    ServerAddress::Tls(TlsUpstream::parse(authority, obj.port, false)?)
                } else if let Some(rest) = obj.address.strip_prefix("https+local://") {
                    ServerAddress::Https(HttpsUpstream::parse(
                        &format!("https://{rest}"),
                        obj.port,
                        true,
                    )?)
                } else if obj.address.starts_with("https://") {
                    ServerAddress::Https(HttpsUpstream::parse(&obj.address, obj.port, false)?)
                } else if let Some(rest) = obj.address.strip_prefix("quic+local://") {
                    ServerAddress::Quic(QuicUpstream::parse(rest, obj.port, true)?)
                } else if let Some(rest) = obj.address.strip_prefix("quic://") {
                    ServerAddress::Quic(QuicUpstream::parse(rest, obj.port, false)?)
                } else if let Some(rest) = obj.address.strip_prefix("h3+local://") {
                    ServerAddress::H3(H3Upstream::parse(rest, obj.port, true)?)
                } else if let Some(rest) = obj.address.strip_prefix("h3://") {
                    ServerAddress::H3(H3Upstream::parse(rest, obj.port, false)?)
                } else if let Some(authority) = obj.address.strip_prefix("tcp+local://") {
                    ServerAddress::Tcp(TcpUpstream::new(
                        parse_ip_endpoint(authority, obj.port, 53)?,
                        true,
                    ))
                } else if let Some(authority) = obj.address.strip_prefix("tcp://") {
                    ServerAddress::Tcp(TcpUpstream::new(
                        parse_ip_endpoint(authority, obj.port, 53)?,
                        false,
                    ))
                } else if let Some(authority) = obj.address.strip_prefix("udp+local://") {
                    ServerAddress::Udp(UdpUpstream::new(
                        parse_ip_endpoint(authority, obj.port, 53)?,
                        true,
                    ))
                } else if let Some(authority) = obj.address.strip_prefix("udp://") {
                    ServerAddress::Udp(UdpUpstream::new(
                        parse_ip_endpoint(authority, obj.port, 53)?,
                        false,
                    ))
                } else {
                    ServerAddress::Udp(UdpUpstream::new(
                        parse_ip_endpoint(&obj.address, obj.port, 53)?,
                        false,
                    ))
                };
                let client_subnet = if obj.client_ip.is_empty() {
                    default_subnet
                } else {
                    parse_client_subnet(&obj.client_ip)?
                };
                if !obj.extra.is_empty() {
                    crate::log::warn(
                        "infra/conf",
                        &format!(
                            "dns server {}: ignoring unknown fields {:?}",
                            obj.address,
                            obj.extra.keys().collect::<Vec<_>>()
                        ),
                    );
                }
                let expected = if obj.expected_ips.is_empty() {
                    &obj.expect_ips
                } else {
                    &obj.expected_ips
                };
                let key = (
                    matches!(address, ServerAddress::FakeDns),
                    obj.client_ip.clone(),
                    obj.skip_fallback,
                    normalized(obj.query_strategy.as_deref().unwrap_or_default()),
                    normalized(&obj.tag),
                    rules(&obj.domains),
                    rules(expected),
                    rules(&obj.expect_ips),
                    rules(&obj.unexpected_ips),
                );
                let id = policies.len();
                Ok(Server {
                    policy: *policies.entry(key).or_insert(id),
                    address,
                    domains: Domains::compile(obj.domains, geodata)?,
                    skip_fallback: obj.skip_fallback,
                    tag: obj.tag,
                    query_strategy: obj
                        .query_strategy
                        .map(|s| serde_json::from_value(serde_json::Value::String(s)))
                        .transpose()?,
                    disable_cache: obj.disable_cache,
                    timeout: if obj.timeout_ms > 0 {
                        Duration::from_millis(obj.timeout_ms)
                    } else {
                        QUERY_TIMEOUT
                    },
                    expect_ips: compile_ip_nets(expected, geodata)?,
                    unexpected_ips: compile_ip_nets(&obj.unexpected_ips, geodata)?,
                    expect_prior: expected.iter().any(|item| item == "*"),
                    unexpected_prior: obj.unexpected_ips.iter().any(|item| item == "*"),
                    client_subnet,
                    final_query: obj.final_query,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if servers.is_empty() {
            servers.push(Server {
                policy: 0,
                address: ServerAddress::System,
                domains: Domains::default(),
                skip_fallback: false,
                tag: String::new(),
                query_strategy: None,
                disable_cache: false,
                timeout: QUERY_TIMEOUT,
                expect_ips: IpRangeSet::default(),
                unexpected_ips: IpRangeSet::default(),
                expect_prior: false,
                unexpected_prior: false,
                client_subnet: default_subnet,
                final_query: false,
            });
        }
        let tls = servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::Tls(_)))
            .then(system_tls_config)
            .transpose()?;
        let doh_tls = if servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::Https(_)))
        {
            let mut config = (*system_tls_config()?).clone();
            config.alpn_protocols = vec![b"h2".as_slice().into()];
            Some(Arc::new(config))
        } else {
            None
        };
        let doq = servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::Quic(_)))
            .then(system_doq_client_config)
            .transpose()?;
        let doh3 = servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::H3(_)))
            .then(system_h3_client_config)
            .transpose()?;
        let has_fakedns_server = servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::FakeDns));
        let fakedns = if has_fakedns_server {
            Some(Arc::new(crate::fakedns::FakeDns::compile(Vec::new())?))
        } else {
            None
        };
        Ok(Self {
            exact_hosts,
            pattern_host_targets,
            pattern_host_trie,
            pattern_host_fallback,
            servers,
            strategy: config.query_strategy,
            fallback: (!config.disable_fallback, !config.disable_fallback_if_match),
            tag: config.tag,
            cache: (!config.disable_cache).then(|| {
                // Expired answers are kept as long as serve-stale may still use them.
                let grace = match (config.serve_stale, config.serve_expired_ttl) {
                    (false, _) => Some(Duration::ZERO),
                    (true, 0) => None,
                    (true, secs) => Some(Duration::from_secs(secs)),
                };
                std::array::from_fn(|_| AnswerCache::new(CACHE_LIMIT, grace))
            }),
            inflight: Box::new(std::array::from_fn(|_| Default::default())),
            serve_stale: config.serve_stale,
            serve_expired_ttl: Duration::from_secs(config.serve_expired_ttl),
            enable_parallel_query: config.enable_parallel_query,
            tls,
            doh_tls,
            doq,
            doh3,
            fakedns,
            has_fakedns_server,
        })
    }

    pub fn set_fakedns(&mut self, fakedns: Arc<crate::fakedns::FakeDns>) {
        self.fakedns = Some(fakedns);
    }

    pub fn fakedns(&self) -> Option<&Arc<crate::fakedns::FakeDns>> {
        self.fakedns.as_ref()
    }

    #[inline]
    fn effective_families(&self, family: QueryFamily) -> (bool, bool) {
        match (self.strategy, family) {
            (Strategy::UseIP, QueryFamily::Both) => (true, true),
            (Strategy::UseIP, QueryFamily::V4Only) => (true, false),
            (Strategy::UseIP, QueryFamily::V6Only) => (false, true),
            (Strategy::UseIPv4, QueryFamily::Both | QueryFamily::V4Only) => (true, false),
            (Strategy::UseIPv4, QueryFamily::V6Only) => (false, false),
            (Strategy::UseIPv6, QueryFamily::Both | QueryFamily::V6Only) => (false, true),
            (Strategy::UseIPv6, QueryFamily::V4Only) => (false, false),
        }
    }

    /// Synchronous cache-hit fast path for pre-lowercased domains (no `hosts` hit,
    /// non-FakeDNS). Returns `None` when hosts could apply, strategy excludes the
    /// family, or the cache is disabled/missed/expired.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn lookup_cached_normalized(
        &self,
        lower_name: &str,
        family: QueryFamily,
    ) -> Option<Arc<[IpAddr]>> {
        let name = lower_name.trim_end_matches('.');
        if name.is_empty() {
            return None;
        }
        let (v4, v6) = self.effective_families(family);
        if !v4 && !v6 {
            return None;
        }
        if !self.exact_hosts.is_empty() && self.exact_hosts.contains_key(name) {
            return None;
        }
        if !self.pattern_host_trie.is_empty() && self.pattern_host_trie.contains_normalized(name) {
            return None;
        }
        if !self.pattern_host_fallback.is_empty()
            && self
                .pattern_host_fallback
                .iter()
                .any(|(_, matcher)| matcher.matches_normalized(name))
        {
            return None;
        }
        let cache = self.cache.as_ref()?;
        cache[family as usize].get_fresh(name)
    }

    /// Resolves `name` for internal use (routing, dialing). The `fakedns` server is
    /// skipped, as in Xray (`FakeEnable` is only set for DNS-protocol queries).
    pub async fn lookup(
        &self,
        name: &str,
        ipv4_only: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
        allow_tcp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
    ) -> Result<Vec<IpAddr>> {
        let family = if ipv4_only {
            QueryFamily::V4Only
        } else {
            QueryFamily::Both
        };
        self.lookup_shared_inner(name, family, false, &allow_udp, &allow_tcp)
            .await
            .map(|ips| ips.to_vec())
    }

    /// Like [`Self::lookup`]; `fake` enables the `fakedns` server (answers to clients
    /// of the `dns` outbound/inbound only).
    pub async fn lookup_with(
        &self,
        name: &str,
        ipv4_only: bool,
        fake: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
        allow_tcp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
    ) -> Result<Vec<IpAddr>> {
        let family = if ipv4_only {
            QueryFamily::V4Only
        } else {
            QueryFamily::Both
        };
        self.lookup_shared_inner(name, family, fake, &allow_udp, &allow_tcp)
            .await
            .map(|ips| ips.to_vec())
    }

    /// Like [`Self::lookup_with`]; a cached answer is shared, not copied.
    pub async fn lookup_shared(
        &self,
        name: &str,
        ipv4_only: bool,
        fake: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
        allow_tcp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
    ) -> Result<Arc<[IpAddr]>> {
        let family = if ipv4_only {
            QueryFamily::V4Only
        } else {
            QueryFamily::Both
        };
        self.lookup_shared_family(name, family, fake, allow_udp, allow_tcp)
            .await
    }

    /// Like [`Self::lookup_shared`], supporting `Both`, `V4Only`, and `V6Only` queries.
    pub(crate) async fn lookup_shared_family(
        &self,
        name: &str,
        family: QueryFamily,
        fake: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
        allow_tcp: impl Fn(&str, SocketAddr) -> Option<crate::address::Options> + Sync,
    ) -> Result<Arc<[IpAddr]>> {
        self.lookup_shared_inner(name, family, fake, &allow_udp, &allow_tcp)
            .await
    }

    async fn lookup_shared_inner(
        &self,
        name: &str,
        family: QueryFamily,
        fake: bool,
        allow_udp: AllowTagged<'_>,
        allow_tcp: AllowTagged<'_>,
    ) -> Result<Arc<[IpAddr]>> {
        let mut name = normalized_name(name);
        ensure!(!name.is_empty(), "empty domain name");
        let (v4, v6) = self.effective_families(family);
        if !self.exact_hosts.is_empty() || !self.pattern_host_targets.is_empty() {
            for _ in 0..4 {
                // Xray merges every matching rule in config order: an RCODE rule wins,
                // IPs are concatenated, and the first alias is followed up to 4 hops.
                let exact_hits = self
                    .exact_hosts
                    .get(name.as_ref())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let mut pattern_hits = SmallHostHits::new();
                if !self.pattern_host_trie.is_empty() {
                    self.pattern_host_trie
                        .for_each_match_normalized(name.as_ref(), |dense_idx| {
                            pattern_hits.push(dense_idx);
                        });
                }
                if !self.pattern_host_fallback.is_empty() {
                    for (dense_idx, matcher) in &self.pattern_host_fallback {
                        if matcher.matches_normalized(name.as_ref()) {
                            pattern_hits.push(*dense_idx);
                        }
                    }
                }
                pattern_hits.sort_dedup();
                let p_hits = pattern_hits.as_slice();
                let total_hits = exact_hits.len() + p_hits.len();
                if total_hits == 0 {
                    break;
                }
                if total_hits == 1 {
                    let target = if let Some((_, target)) = exact_hits.first() {
                        target
                    } else {
                        &self.pattern_host_targets[p_hits[0] as usize].1
                    };
                    match target {
                        HostTarget::Rcode(code) => bail!(DnsRcode(*code)),
                        HostTarget::Ips {
                            all,
                            v4: ip4,
                            v6: ip6,
                        } => {
                            let selected = match (v4, v6) {
                                (true, true) => all,
                                (true, false) => ip4,
                                (false, true) => ip6,
                                (false, false) => bail!("DNS host mapping excluded by strategy"),
                            };
                            ensure!(
                                !selected.is_empty(),
                                "DNS host mapping excluded by strategy"
                            );
                            return Ok(Arc::clone(selected));
                        }
                        HostTarget::Alias(target) => {
                            if target.as_ref() != name.as_ref() {
                                name = std::borrow::Cow::Borrowed(target.as_ref());
                                continue;
                            }
                            break;
                        }
                    }
                }
                let mut ips: Vec<IpAddr> = Vec::new();
                let mut alias: Option<&str> = None;
                let mut ei = 0usize;
                let mut pi = 0usize;
                while ei < exact_hits.len() || pi < p_hits.len() {
                    let target = if pi >= p_hits.len()
                        || (ei < exact_hits.len()
                            && exact_hits[ei].0 < self.pattern_host_targets[p_hits[pi] as usize].0)
                    {
                        let t = &exact_hits[ei].1;
                        ei += 1;
                        t
                    } else {
                        let t = &self.pattern_host_targets[p_hits[pi] as usize].1;
                        pi += 1;
                        t
                    };
                    match target {
                        HostTarget::Rcode(code) => bail!(DnsRcode(*code)),
                        HostTarget::Ips { all, .. } => ips.extend_from_slice(all),
                        HostTarget::Alias(target) => {
                            alias.get_or_insert(target.as_ref());
                        }
                    }
                }
                if !ips.is_empty() {
                    dedup_ips(&mut ips);
                    ips.retain(|ip| (v4 && ip.is_ipv4()) || (v6 && ip.is_ipv6()));
                    ensure!(!ips.is_empty(), "DNS host mapping excluded by strategy");
                    return Ok(ips.into());
                }
                match alias {
                    Some(alias) if alias != name.as_ref() => {
                        name = std::borrow::Cow::Borrowed(alias);
                    }
                    _ => break,
                }
            }
        }
        if !v4 && !v6 {
            match family {
                QueryFamily::V4Only => bail!("DNS strategy excludes IPv4"),
                QueryFamily::V6Only => bail!("DNS strategy excludes IPv6"),
                QueryFamily::Both => bail!("DNS strategy excludes all IP families"),
            }
        }
        let name: &str = &name;
        let cache = self.cache.as_ref().map(|caches| &caches[family as usize]);

        // Compute server order before consulting the shared real-IP cache when FakeDNS
        // is enabled, so an internal (`fake = false`) cached answer cannot bypass FakeDNS.
        let mut precomputed_order = None;
        let mut bypass_cache = false;
        if fake && self.has_fakedns_server {
            let order = self.server_order(name);
            let fakedns_eligible = self.fakedns.is_some()
                && order.iter().any(|server| {
                    matches!(server.address, ServerAddress::FakeDns)
                        && match server.query_strategy {
                            Some(Strategy::UseIP) | None => v4 || v6,
                            Some(Strategy::UseIPv4) => v4,
                            Some(Strategy::UseIPv6) => v6,
                        }
                });
            if fakedns_eligible {
                bypass_cache = true;
            }
            if let Some(first) = order.first()
                && matches!(first.address, ServerAddress::FakeDns)
            {
                let (sv4, sv6) = match first.query_strategy {
                    Some(Strategy::UseIP) | None => (v4, v6),
                    Some(Strategy::UseIPv4) => (v4, false),
                    Some(Strategy::UseIPv6) => (false, v6),
                };
                if (sv4 || sv6)
                    && let Some(fakedns) = &self.fakedns
                {
                    let ips = fakedns.resolve(name, sv4, sv6);
                    if !ips.is_empty() {
                        return Ok(ips.into());
                    }
                }
                if order.len() == 1 || (first.final_query && !self.enable_parallel_query) {
                    if !bypass_cache && let Some(cache) = cache {
                        let now = Instant::now();
                        if let Some(answer) = cache.get_at(name, now)
                            && (answer.expires > now
                                || (self.serve_stale
                                    && (self.serve_expired_ttl.is_zero()
                                        || now.duration_since(answer.expires)
                                            <= self.serve_expired_ttl)))
                        {
                            return Ok(answer.ips);
                        }
                    }
                    bail!("no address from configured DNS servers");
                }
            }
            precomputed_order = Some(order);
        }

        let mut stale_ips = None;
        if !bypass_cache && let Some(cache) = cache {
            let now = Instant::now();
            if let Some(answer) = cache.get_at(name, now) {
                if answer.expires > now {
                    return Ok(answer.ips);
                }
                if self.serve_stale
                    && (self.serve_expired_ttl.is_zero()
                        || now.duration_since(answer.expires) <= self.serve_expired_ttl)
                {
                    stale_ips = Some(answer.ips);
                }
            }
        }

        let shard: &SingleflightShard = &self.inflight[fast_shard_index(name)];
        loop {
            let role = {
                let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
                let key_ref = SingleflightKeyRef(name, family, fake);
                if let Some(rx) = map.get(&key_ref as &dyn SingleflightKeyView) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    let key = SingleflightKey(Arc::from(name), family, fake);
                    map.insert(key.clone(), rx);
                    Ok(InflightGuard {
                        shard,
                        key: Some(key),
                        tx: Some(tx),
                    })
                }
            };
            match role {
                Ok(guard) => {
                    let result = Box::pin(self.execute_lookup(
                        name,
                        v4,
                        v6,
                        fake,
                        cache,
                        stale_ips.as_ref(),
                        precomputed_order.take(),
                        allow_udp,
                        allow_tcp,
                    ))
                    .await;
                    match result {
                        Ok(ips) => {
                            guard.complete(Ok(Arc::clone(&ips)));
                            return Ok(ips);
                        }
                        Err(err) => {
                            guard.complete(Err(SharedDnsErr::from_anyhow(&err)));
                            return Err(err);
                        }
                    }
                }
                Err(mut rx) => loop {
                    if let Some(res) = rx.borrow().clone() {
                        return res.map_err(SharedDnsErr::into_anyhow);
                    }
                    if rx.changed().await.is_err() {
                        if let Some(res) = rx.borrow().clone() {
                            return res.map_err(SharedDnsErr::into_anyhow);
                        }
                        // Leader was cancelled before finishing; check cache then retry as fresh lookup.
                        if !bypass_cache && let Some(ips) = cache.and_then(|c| c.get_fresh(name)) {
                            return Ok(ips);
                        }
                        break;
                    }
                },
            }
        }
    }

    fn server_order(&self, name: &str) -> ServerOrder<'_> {
        self.order(|server| {
            server.domains.matches_normalized(name)
                || matches!(server.address, ServerAddress::System) && is_local_name(name)
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_lookup(
        &self,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
        cache: Option<&AnswerCache>,
        stale_ips: Option<&Arc<[IpAddr]>>,
        precomputed_order: Option<ServerOrder<'_>>,
        allow_udp: AllowTagged<'_>,
        allow_tcp: AllowTagged<'_>,
    ) -> Result<Arc<[IpAddr]>> {
        let order = precomputed_order.unwrap_or_else(|| self.server_order(name));
        let order: &[&Server] = &order;
        let query = std::sync::OnceLock::new();
        let expiry = |ttl: u32| Instant::now() + Duration::from_secs(u64::from(ttl.min(86400)));
        let finalize =
            |mut ips: Vec<IpAddr>, expires: Instant, disable_cache: bool| -> Arc<[IpAddr]> {
                dedup_ips(&mut ips);
                let ips: Arc<[IpAddr]> = ips.into();
                if let Some(cache) = cache
                    && !disable_cache
                {
                    cache.insert_fresh(name, &ips, expires);
                }
                ips
            };
        if self.enable_parallel_query {
            let start = if fake
                && let Some(first) = order.first()
                && matches!(first.address, ServerAddress::FakeDns)
            {
                if let Some((ips, _)) = self
                    .query_server(first, name, &query, v4, v6, fake, allow_udp, allow_tcp)
                    .await?
                {
                    return Ok(ips.into());
                }
                1
            } else {
                0
            };
            let remaining_servers = &order[start..];
            if remaining_servers.len() == 1 {
                let server = remaining_servers[0];
                if let Some((ips, ttl)) = self
                    .query_server(server, name, &query, v4, v6, fake, allow_udp, allow_tcp)
                    .await?
                {
                    if matches!(server.address, ServerAddress::FakeDns) {
                        return Ok(ips.into());
                    }
                    return Ok(finalize(ips, expiry(ttl), server.disable_cache));
                }
            } else if remaining_servers.len() > 1 {
                let mut pending = FuturesUnordered::new();
                // Race real requests across all groups. FakeDNS mutates the reverse
                // map, so resolve it only when its group can return immediately.
                let mut groups = Vec::new();
                for group in remaining_servers.chunk_by(|a, b| a.policy == b.policy) {
                    let index = groups.len();
                    let mut remaining = 0usize;
                    let mut deferred = None;
                    for &server in group {
                        if matches!(server.address, ServerAddress::FakeDns) {
                            if fake {
                                // Same policy means the same address families and pool.
                                deferred = Some(server);
                            }
                            continue;
                        }
                        remaining += 1;
                        let query = &query;
                        pending.push(async move {
                            let result = self
                                .query_server(
                                    server, name, query, v4, v6, fake, allow_udp, allow_tcp,
                                )
                                .await;
                            (index, server.disable_cache, result)
                        });
                    }
                    groups.push((remaining, None, deferred));
                }
                let mut first = 0;
                while let Some((remaining, answer, deferred)) = groups.get_mut(first) {
                    // An in-memory answer was ready before any network reply,
                    // even if the group waited behind a higher-priority server.
                    if let Some(server) = deferred.take()
                        && let Some((ips, _)) = self
                            .query_server(server, name, &query, v4, v6, fake, allow_udp, allow_tcp)
                            .await?
                    {
                        return Ok(ips.into());
                    }
                    if let Some((ips, expires, disable_cache)) = answer.take() {
                        return Ok(finalize(ips, expires, disable_cache));
                    }
                    if *remaining == 0 {
                        first += 1;
                        continue;
                    }
                    let Some((index, disable_cache, result)) = pending.next().await else {
                        break;
                    };
                    let (remaining, winner, _) = &mut groups[index];
                    *remaining -= 1;
                    if let Ok(Some((ips, ttl))) = result {
                        winner.get_or_insert((ips, expiry(ttl), disable_cache));
                    }
                }
            }
        } else {
            for &server in order {
                let Some((ips, ttl)) = self
                    .query_server(server, name, &query, v4, v6, fake, allow_udp, allow_tcp)
                    .await?
                else {
                    if server.final_query {
                        break;
                    }
                    continue;
                };
                if matches!(server.address, ServerAddress::FakeDns) {
                    return Ok(ips.into());
                }
                return Ok(finalize(ips, expiry(ttl), server.disable_cache));
            }
        }
        if let Some(ips) = stale_ips {
            return Ok(Arc::clone(ips));
        }
        bail!("no address from configured DNS servers")
    }

    #[allow(clippy::too_many_arguments)]
    async fn query_server(
        &self,
        server: &Server,
        name: &str,
        query: &std::sync::OnceLock<Name>,
        v4: bool,
        v6: bool,
        fake: bool,
        allow_udp: AllowTagged<'_>,
        allow_tcp: AllowTagged<'_>,
    ) -> Result<Option<(Vec<IpAddr>, u32)>> {
        let (sv4, sv6) = match server.query_strategy {
            Some(Strategy::UseIP) => (v4, v6),
            Some(Strategy::UseIPv4) => (v4, false),
            Some(Strategy::UseIPv6) => (false, v6),
            None => (v4, v6),
        };
        if !sv4 && !sv6 {
            return Ok(None);
        }
        let tag = if server.tag.is_empty() {
            &self.tag
        } else {
            &server.tag
        };
        let allow_udp: AllowAddr<'_> = &|address| allow_udp(tag, address);
        let allow_tcp: AllowAddr<'_> = &|address| allow_tcp(tag, address);
        let (mut ips, ttl) = match &server.address {
            ServerAddress::FakeDns => {
                if !fake {
                    return Ok(None);
                }
                let Some(fakedns) = &self.fakedns else {
                    return Ok(None);
                };
                let ips = fakedns.resolve(name, sv4, sv6);
                return Ok((!ips.is_empty()).then_some((ips, 0)));
            }
            ServerAddress::System => {
                let Ok(addresses) = system_lookup(name, 0, server.timeout).await else {
                    return Ok(None);
                };
                let ips = addresses
                    .into_iter()
                    .map(|addr| addr.ip())
                    .filter(|ip| (sv4 && ip.is_ipv4()) || (sv6 && ip.is_ipv6()))
                    .collect::<Vec<_>>();
                (ips, SYSTEM_POSITIVE_TTL.as_secs() as u32)
            }
            address => {
                let opts_holder = match address {
                    ServerAddress::Udp(upstream) => {
                        if upstream.local {
                            Some(crate::address::Options::default())
                        } else {
                            match allow_udp(upstream.address) {
                                Some(options) => Some(options),
                                None => return Ok(None),
                            }
                        }
                    }
                    ServerAddress::Tcp(upstream) => {
                        if upstream.local {
                            Some(crate::address::Options::default())
                        } else {
                            match allow_tcp(upstream.address) {
                                Some(options) => Some(options),
                                None => return Ok(None),
                            }
                        }
                    }
                    _ => None,
                };
                let transport = match address {
                    ServerAddress::Udp(upstream) => {
                        QueryTransport::Udp(upstream, opts_holder.as_ref().unwrap())
                    }
                    ServerAddress::Tcp(upstream) => {
                        QueryTransport::Tcp(upstream, opts_holder.as_ref().unwrap())
                    }
                    ServerAddress::Tls(upstream) => QueryTransport::Tls(
                        upstream,
                        self.tls
                            .as_ref()
                            .context("DoT client configuration unavailable")?,
                    ),
                    ServerAddress::Https(upstream) => QueryTransport::Https(
                        upstream,
                        self.doh_tls
                            .as_ref()
                            .context("DoH client configuration unavailable")?,
                    ),
                    ServerAddress::Quic(upstream) => QueryTransport::Quic(
                        upstream,
                        self.doq
                            .as_ref()
                            .context("DoQ client configuration unavailable")?,
                    ),
                    ServerAddress::H3(upstream) => QueryTransport::H3(
                        upstream,
                        self.doh3
                            .as_ref()
                            .context("DoH3 client configuration unavailable")?,
                    ),
                    _ => return Ok(None),
                };
                let (ips, ttl, complete) = resolve_records(
                    transport,
                    name,
                    query,
                    QueryOptions {
                        v4: sv4,
                        v6: sv6,
                        timeout: server.timeout,
                        client_subnet: server.client_subnet,
                    },
                    allow_udp,
                    allow_tcp,
                )
                .await;
                // A failed A/AAAA branch must not poison the cache with a partial answer.
                (ips, if complete { ttl } else { 0 })
            }
        };
        if !server.expect_ips.is_empty() {
            if !server.expect_prior {
                ips.retain(|ip| server.expect_ips.contains(ip.to_canonical()));
            } else if ips.len() <= 64 {
                let mut mask = 0u64;
                for (i, ip) in ips.iter().enumerate() {
                    if server.expect_ips.contains(ip.to_canonical()) {
                        mask |= 1u64 << i;
                    }
                }
                if mask != 0 {
                    let mut idx = 0usize;
                    ips.retain(|_| {
                        let keep = (mask & (1u64 << idx)) != 0;
                        idx += 1;
                        keep
                    });
                }
            } else {
                let kept: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| server.expect_ips.contains(ip.to_canonical()))
                    .collect();
                if !kept.is_empty() {
                    ips = kept;
                }
            }
        }
        if !server.unexpected_ips.is_empty() {
            if !server.unexpected_prior {
                ips.retain(|ip| !server.unexpected_ips.contains(ip.to_canonical()));
            } else if ips.len() <= 64 {
                let mut mask = 0u64;
                for (i, ip) in ips.iter().enumerate() {
                    if !server.unexpected_ips.contains(ip.to_canonical()) {
                        mask |= 1u64 << i;
                    }
                }
                if mask != 0 {
                    let mut idx = 0usize;
                    ips.retain(|_| {
                        let keep = (mask & (1u64 << idx)) != 0;
                        idx += 1;
                        keep
                    });
                }
            } else {
                let kept: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| !server.unexpected_ips.contains(ip.to_canonical()))
                    .collect();
                if !kept.is_empty() {
                    ips = kept;
                }
            }
        }
        if ips.is_empty() {
            return Ok(None);
        }
        Ok(Some((ips, ttl)))
    }
}

impl Resolver {
    pub fn reset_pools(&self) {
        for cache in self.cache.iter().flatten() {
            cache.clear();
        }
        BOOTSTRAP_DNS_CACHE.clear();
        if let Some(cache) = DNS_PACKET_SYSTEM_CACHE.get() {
            cache.clear();
        }
        FORWARD_UDP_POOL.clear();
        for server in &self.servers {
            match &server.address {
                ServerAddress::Udp(upstream) => {
                    upstream.clear_pool();
                }
                ServerAddress::Tcp(upstream) => {
                    upstream.clear_pool();
                }
                ServerAddress::Tls(upstream) => {
                    upstream
                        .pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                }
                ServerAddress::Https(upstream) => {
                    upstream.generation.fetch_add(1, Ordering::Relaxed);
                    let stale = upstream
                        .pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(pooled) = stale {
                        pooled.driver.abort();
                    }
                }
                ServerAddress::Quic(upstream) => {
                    upstream.generation.fetch_add(1, Ordering::Relaxed);
                    let stale = upstream
                        .pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(pooled) = stale {
                        pooled.conn.close(DOQ_NO_ERROR.into(), b"");
                    }
                    let mut eps = upstream.endpoints.lock().unwrap_or_else(|e| e.into_inner());
                    eps.0 = None;
                    eps.1 = None;
                }
                ServerAddress::H3(upstream) => {
                    upstream.generation.fetch_add(1, Ordering::Relaxed);
                    let stale = upstream
                        .pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(pooled) = stale {
                        pooled.conn.close(DOQ_NO_ERROR.into(), b"");
                        pooled.driver.abort();
                    }
                    let mut eps = upstream.endpoints.lock().unwrap_or_else(|e| e.into_inner());
                    eps.0 = None;
                    eps.1 = None;
                }
                _ => {}
            }
        }
    }

    /// Fast Rebind handler for network / route / IP changes: flushes DNS cache
    /// and UDP/TCP/TLS/DoH pools immediately, and attempts live QUIC socket rebind
    /// on pooled DoQ/DoH3 upstreams (closing & evicting on failure).
    pub fn on_network_changed(&self) {
        for cache in self.cache.iter().flatten() {
            cache.clear();
        }
        BOOTSTRAP_DNS_CACHE.clear();
        if let Some(cache) = DNS_PACKET_SYSTEM_CACHE.get() {
            cache.clear();
        }
        FORWARD_UDP_POOL.clear();
        for server in &self.servers {
            match &server.address {
                ServerAddress::Udp(upstream) => {
                    upstream.clear_pool();
                }
                ServerAddress::Tcp(upstream) => {
                    upstream.clear_pool();
                }
                ServerAddress::Tls(upstream) => {
                    upstream
                        .pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                }
                ServerAddress::Https(upstream) => {
                    upstream.generation.fetch_add(1, Ordering::Relaxed);
                    let stale = upstream
                        .pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(pooled) = stale {
                        pooled.driver.abort();
                    }
                }
                ServerAddress::Quic(upstream) => {
                    let (v4_rebound, v6_rebound) = rebind_quic_endpoints(&upstream.endpoints);
                    let stale = {
                        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(pooled) = guard.as_ref() {
                            let migrated = pooled.conn.close_reason().is_none()
                                && if pooled.peer.is_ipv6() {
                                    v6_rebound
                                } else {
                                    v4_rebound
                                };
                            if migrated {
                                continue;
                            }
                        }
                        upstream.generation.fetch_add(1, Ordering::Relaxed);
                        guard.take()
                    };
                    if let Some(pooled) = stale {
                        pooled.conn.close(DOQ_NO_ERROR.into(), b"network changed");
                    }
                }
                ServerAddress::H3(upstream) => {
                    let (v4_rebound, v6_rebound) = rebind_quic_endpoints(&upstream.endpoints);
                    let stale = {
                        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(pooled) = guard.as_ref() {
                            let migrated = pooled.conn.close_reason().is_none()
                                && if pooled.peer.is_ipv6() {
                                    v6_rebound
                                } else {
                                    v4_rebound
                                };
                            if migrated {
                                continue;
                            }
                        }
                        upstream.generation.fetch_add(1, Ordering::Relaxed);
                        guard.take()
                    };
                    if let Some(pooled) = stale {
                        pooled.conn.close(DOQ_NO_ERROR.into(), b"network changed");
                        pooled.driver.abort();
                    }
                }
                _ => {}
            }
        }
    }

    /// Xray's order: the servers matching the domain, then the rest where
    /// falling back is allowed; the first server if that leaves none.
    fn order(&self, matches: impl Fn(&&Server) -> bool) -> ServerOrder<'_> {
        let Some(first) = self.servers.first() else {
            return ServerOrder::Heap(Vec::new());
        };
        if self.servers.len() == 1 {
            return ServerOrder::Inline {
                buf: [first; INLINE_SERVER_ORDER],
                len: 1,
            };
        }
        let (always, after_match) = self.fallback;
        if self.servers.len() <= INLINE_SERVER_ORDER {
            let mut buf = [first; INLINE_SERVER_ORDER];
            let mut len = 0usize;
            if !always {
                for server in &self.servers {
                    if matches(&server) {
                        buf[len] = server;
                        len += 1;
                    }
                }
            } else if !after_match {
                for server in &self.servers {
                    if matches(&server) {
                        buf[len] = server;
                        len += 1;
                    }
                }
                if len == 0 {
                    for server in &self.servers {
                        if !server.skip_fallback {
                            buf[len] = server;
                            len += 1;
                        }
                    }
                }
            } else {
                let mut fb_buf = [first; INLINE_SERVER_ORDER];
                let mut fb_len = 0usize;
                for server in &self.servers {
                    if matches(&server) {
                        buf[len] = server;
                        len += 1;
                    } else if !server.skip_fallback {
                        fb_buf[fb_len] = server;
                        fb_len += 1;
                    }
                }
                buf[len..len + fb_len].copy_from_slice(&fb_buf[..fb_len]);
                len += fb_len;
            }
            if len == 0 {
                buf[0] = first;
                len = 1;
            }
            // Xray `sortClients`: the list ends at the first `finalQuery` server.
            if let Some(position) = buf[..len].iter().position(|server| server.final_query) {
                len = position + 1;
            }
            return ServerOrder::Inline { buf, len };
        }
        let mut order = Vec::with_capacity(self.servers.len());
        if !always {
            for server in &self.servers {
                if matches(&server) {
                    order.push(server);
                }
            }
        } else if !after_match {
            for server in &self.servers {
                if matches(&server) {
                    order.push(server);
                }
            }
            if order.is_empty() {
                for server in &self.servers {
                    if !server.skip_fallback {
                        order.push(server);
                    }
                }
            }
        } else {
            let mut fallback = Vec::new();
            for server in &self.servers {
                if matches(&server) {
                    order.push(server);
                } else if !server.skip_fallback {
                    fallback.push(server);
                }
            }
            order.extend(fallback);
        }
        if order.is_empty() {
            order.push(first);
        }
        // Xray `sortClients`: the list ends at the first `finalQuery` server.
        if let Some(position) = order.iter().position(|server| server.final_query) {
            order.truncate(position + 1);
        }
        ServerOrder::Heap(order)
    }
}

const INLINE_SERVER_ORDER: usize = 16;

enum ServerOrder<'a> {
    Inline {
        buf: [&'a Server; INLINE_SERVER_ORDER],
        len: usize,
    },
    Heap(Vec<&'a Server>),
}

impl<'a> std::ops::Deref for ServerOrder<'a> {
    type Target = [&'a Server];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

#[derive(Clone, Copy)]
enum QueryTransport<'a> {
    Udp(&'a UdpUpstream, &'a crate::address::Options),
    Tcp(&'a TcpUpstream, &'a crate::address::Options),
    Tls(&'a TlsUpstream, &'a Arc<ClientConfig>),
    Https(&'a HttpsUpstream, &'a Arc<ClientConfig>),
    Quic(&'a QuicUpstream, &'a quinn::ClientConfig),
    H3(&'a H3Upstream, &'a quinn::ClientConfig),
}

#[derive(Clone, Copy)]
struct QueryOptions {
    v4: bool,
    v6: bool,
    timeout: Duration,
    client_subnet: Option<ClientSubnet>,
}

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const DNS_MAX_NAME_WIRE: usize = 255;
// 12 (header) + 255 (max QNAME) + 4 (QTYPE+QCLASS) + 11 (OPT RR) + 4 (ECS opt hdr) + 4 (ECS meta) + 16 (IPv6) = 306
const DNS_FAST_QUERY_BUF_LEN: usize = 12 + DNS_MAX_NAME_WIRE + 4 + 11 + 4 + 4 + 16;
// Leading 2-byte TCP/DoT/DoQ length prefix + max fast query wire packet = 308
const DNS_FAST_FRAMED_BUF_LEN: usize = 2 + DNS_FAST_QUERY_BUF_LEN;

#[derive(Clone, Copy)]
enum QueryBytes<'a> {
    /// DNS query with 2-byte big-endian length prefix already stored in `[0..2]`.
    Framed(&'a [u8]),
    /// Raw unframed DNS wire bytes (slow hickory fallback).
    Raw(&'a [u8]),
}

impl<'a> QueryBytes<'a> {
    #[inline]
    fn wire(self) -> &'a [u8] {
        match self {
            Self::Framed(buf) => &buf[2..],
            Self::Raw(buf) => buf,
        }
    }
}

/// Encodes an A/AAAA standard query (optionally with RFC 7871 EDNS0 Client Subnet)
/// directly into `out`, returning `(wire_len, qname_len)` on success.
fn encode_fast_query_into(
    out: &mut [u8],
    id: u16,
    domain: &str,
    qtype: u16,
    client_subnet: Option<ClientSubnet>,
) -> Option<(usize, usize)> {
    if (qtype != DNS_TYPE_A && qtype != DNS_TYPE_AAAA) || out.len() < DNS_FAST_QUERY_BUF_LEN {
        return None;
    }
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    if trimmed.is_empty() || trimmed.len() > DNS_MAX_NAME_WIRE - 2 {
        return None;
    }
    out[0..2].copy_from_slice(&id.to_be_bytes());
    out[2] = 0x01; // QR=0, OPCODE=0, AA=0, TC=0, RD=1
    out[3] = 0x00; // RA=0, Z=0, RCODE=0
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out[6..12].fill(0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0

    let mut pos = 12usize;
    for label in trimmed.as_bytes().split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        if pos + 1 + label.len() >= 12 + DNS_MAX_NAME_WIRE {
            return None;
        }
        out[pos] = label.len() as u8;
        pos += 1;
        out[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    out[pos] = 0;
    pos += 1;
    let qname_len = pos - 12;
    out[pos..pos + 2].copy_from_slice(&qtype.to_be_bytes());
    out[pos + 2..pos + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pos += 4;

    if let Some(subnet) = client_subnet {
        let source_prefix = subnet.source_prefix();
        let scope_prefix = subnet.scope_prefix();
        let mut octets = [0u8; 16];
        let family: u16 = match subnet.addr() {
            IpAddr::V4(v4) => {
                if source_prefix > 32 {
                    return None;
                }
                octets[..4].copy_from_slice(&v4.octets());
                1
            }
            IpAddr::V6(v6) => {
                if source_prefix > 128 {
                    return None;
                }
                octets.copy_from_slice(&v6.octets());
                2
            }
        };
        let addr_len = usize::from(source_prefix).div_ceil(8);
        let opt_len = 4 + addr_len;
        let rdlen = 4 + opt_len;
        if pos + 11 + rdlen > out.len() {
            return None;
        }
        // ARCOUNT = 1
        out[10..12].copy_from_slice(&1u16.to_be_bytes());
        // RFC 6891 OPT pseudo-RR: root name (0), TYPE=OPT(41), CLASS=1232, TTL=0, RDLENGTH
        out[pos] = 0x00;
        out[pos + 1..pos + 3].copy_from_slice(&41u16.to_be_bytes());
        out[pos + 3..pos + 5].copy_from_slice(&1232u16.to_be_bytes());
        out[pos + 5..pos + 9].copy_from_slice(&0u32.to_be_bytes());
        out[pos + 9..pos + 11].copy_from_slice(&(rdlen as u16).to_be_bytes());
        pos += 11;
        // RFC 7871 ECS option: CODE=8, LENGTH, FAMILY, SOURCE_PREFIX, SCOPE_PREFIX, ADDRESS
        out[pos..pos + 2].copy_from_slice(&8u16.to_be_bytes());
        out[pos + 2..pos + 4].copy_from_slice(&(opt_len as u16).to_be_bytes());
        out[pos + 4..pos + 6].copy_from_slice(&family.to_be_bytes());
        out[pos + 6] = source_prefix;
        out[pos + 7] = scope_prefix;
        pos += 8;
        out[pos..pos + addr_len].copy_from_slice(&octets[..addr_len]);
        let rem = source_prefix % 8;
        if rem != 0 {
            out[pos + addr_len - 1] &= 0xFFu8 << (8 - rem);
        }
        pos += addr_len;
    }

    Some((pos, qname_len))
}

#[cfg(test)]
fn encode_fast_query_wire(
    id: u16,
    domain: &str,
    qtype: u16,
) -> Option<([u8; DNS_FAST_QUERY_BUF_LEN], usize)> {
    let mut buf = [0u8; DNS_FAST_QUERY_BUF_LEN];
    let (len, _) = encode_fast_query_into(&mut buf, id, domain, qtype, None)?;
    Some((buf, len))
}

fn decode_dns_name_wire(
    packet: &[u8],
    start: usize,
    out: &mut [u8; DNS_MAX_NAME_WIRE],
) -> Option<(usize, usize)> {
    const MAX_JUMPS: usize = 64;
    let mut pos = start;
    let mut out_len = 0usize;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        let b = *packet.get(pos)?;
        match b & 0xC0 {
            0x00 => {
                let label_len = usize::from(b);
                pos += 1;
                if label_len == 0 {
                    if out_len >= DNS_MAX_NAME_WIRE {
                        return None;
                    }
                    out[out_len] = 0;
                    out_len += 1;
                    return Some((out_len, next_offset.unwrap_or(pos)));
                }
                let label = packet.get(pos..pos + label_len)?;
                if out_len + 1 + label_len >= DNS_MAX_NAME_WIRE {
                    return None;
                }
                out[out_len] = b;
                out_len += 1;
                for &ch in label {
                    out[out_len] = ch.to_ascii_lowercase();
                    out_len += 1;
                }
                pos += label_len;
            }
            0xC0 => {
                let b2 = *packet.get(pos + 1)?;
                let target = usize::from(u16::from_be_bytes([b & 0x3F, b2]));
                if target >= packet.len() || target == pos {
                    return None;
                }
                if next_offset.is_none() {
                    next_offset = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return None;
                }
                pos = target;
            }
            _ => return None,
        }
    }
}

fn wire_name_to_string(wire: &[u8]) -> Option<String> {
    if wire.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(wire.len().saturating_sub(2));
    let mut pos = 0usize;
    loop {
        let len = usize::from(*wire.get(pos)?);
        pos += 1;
        if len == 0 {
            return (pos == wire.len() && !out.is_empty()).then_some(out);
        }
        if len > 63 {
            return None;
        }
        let label = wire.get(pos..pos + len)?;
        let label_str = std::str::from_utf8(label).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(label_str);
        pos += len;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FastReply {
    Answer {
        ips: Vec<IpAddr>,
        ttl: u32,
        next_cname: Option<String>,
    },
    ErrorRcode(u8),
    Truncated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FastParseStatus {
    Parsed(FastReply),
    Mismatch,
    Fallback,
}

const DNS_TYPE_OPT: u16 = 41;

fn skip_dns_name_wire(packet: &[u8], mut pos: usize) -> Option<usize> {
    let mut consumed = 0usize;
    loop {
        let b = *packet.get(pos)?;
        match b & 0xC0 {
            0x00 => {
                let label_len = usize::from(b);
                pos += 1;
                if label_len == 0 {
                    return Some(pos);
                }
                consumed += 1 + label_len;
                if consumed >= DNS_MAX_NAME_WIRE || pos + label_len > packet.len() {
                    return None;
                }
                pos += label_len;
            }
            0xC0 => {
                packet.get(pos + 1)?;
                return Some(pos + 2);
            }
            _ => return None,
        }
    }
}

/// Scans `skip_count` RRs (e.g. Authority) followed by `arcount` Additional RRs
/// looking for any RFC 6891 EDNS0 OPT RR carrying a non-zero upper RCODE byte.
/// Returns `Some(true)` if an extended RCODE is present, `Some(false)` if none,
/// and `None` if any RR is truncated or malformed.
fn check_additional_opt_extended_rcode(
    bytes: &[u8],
    mut pos: usize,
    skip_count: usize,
    arcount: u16,
) -> Option<bool> {
    for _ in 0..skip_count {
        pos = skip_dns_name_wire(bytes, pos)?;
        if pos + 10 > bytes.len() {
            return None;
        }
        let rdlen = usize::from(u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]));
        pos = pos.checked_add(10)?.checked_add(rdlen)?;
        if pos > bytes.len() {
            return None;
        }
    }
    for _ in 0..arcount {
        pos = skip_dns_name_wire(bytes, pos)?;
        if pos + 10 > bytes.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let ext_rcode = bytes[pos + 4];
        let rdlen = usize::from(u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]));
        pos = pos.checked_add(10)?.checked_add(rdlen)?;
        if pos > bytes.len() {
            return None;
        }
        if rtype == DNS_TYPE_OPT && ext_rcode != 0 {
            return Some(true);
        }
    }
    Some(false)
}

fn parse_fast_reply(
    bytes: &[u8],
    expected_id: u16,
    expected_qname_lower: &[u8],
    expected_qtype: u16,
) -> FastParseStatus {
    if bytes.len() < 12
        || u16::from_be_bytes([bytes[0], bytes[1]]) != expected_id
        || (bytes[2] & 0xf8) != 0x80
    {
        return FastParseStatus::Mismatch;
    }
    let truncated = (bytes[2] & 0x02) != 0;
    let rcode = bytes[3] & 0x0f;
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]);
    let nscount = u16::from_be_bytes([bytes[8], bytes[9]]);
    let arcount = u16::from_be_bytes([bytes[10], bytes[11]]);

    if qdcount != 1 {
        return FastParseStatus::Mismatch;
    }

    let mut name_buf = [0u8; DNS_MAX_NAME_WIRE];
    let Some((qname_len, after_qname)) = decode_dns_name_wire(bytes, 12, &mut name_buf) else {
        return FastParseStatus::Fallback;
    };
    if after_qname + 4 > bytes.len() {
        return FastParseStatus::Fallback;
    }
    let qtype = u16::from_be_bytes([bytes[after_qname], bytes[after_qname + 1]]);
    let qclass = u16::from_be_bytes([bytes[after_qname + 2], bytes[after_qname + 3]]);
    if &name_buf[..qname_len] != expected_qname_lower
        || qtype != expected_qtype
        || qclass != DNS_CLASS_IN
    {
        return FastParseStatus::Mismatch;
    }
    if truncated {
        return FastParseStatus::Parsed(FastReply::Truncated);
    }

    let answers_start = after_qname + 4;
    let total_rrs = usize::from(ancount)
        .saturating_add(usize::from(nscount))
        .saturating_add(usize::from(arcount));
    if total_rrs.saturating_mul(11) > bytes.len().saturating_sub(answers_start) {
        return FastParseStatus::Fallback;
    }
    if rcode != 0 {
        if total_rrs == 0 && answers_start != bytes.len() {
            return FastParseStatus::Fallback;
        }
        return FastParseStatus::Parsed(FastReply::ErrorRcode(rcode));
    }
    if ancount == 0 {
        if nscount == 0 && arcount == 0 && answers_start != bytes.len() {
            return FastParseStatus::Fallback;
        }
        if arcount > 0 {
            match check_additional_opt_extended_rcode(
                bytes,
                answers_start,
                usize::from(nscount),
                arcount,
            ) {
                Some(false) => {}
                Some(true) | None => return FastParseStatus::Fallback,
            }
        }
        return FastParseStatus::Parsed(FastReply::Answer {
            ips: Vec::new(),
            ttl: 0,
            next_cname: None,
        });
    }

    if expected_qname_lower.len() > DNS_MAX_NAME_WIRE {
        return FastParseStatus::Fallback;
    }
    let mut current_buf = [0u8; DNS_MAX_NAME_WIRE];
    current_buf[..expected_qname_lower.len()].copy_from_slice(expected_qname_lower);
    let mut current_len = expected_qname_lower.len();

    let mut target_buf = [0u8; DNS_MAX_NAME_WIRE];
    let mut alias_buf = [0u8; DNS_MAX_NAME_WIRE];
    let mut ttl = u32::MAX;
    let mut found_alias = false;

    for hop in 0..8 {
        let mut pos = answers_start;
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut alias_len = 0usize;

        for _ in 0..ancount {
            let name_matches = if hop == 0
                && pos + 2 <= bytes.len()
                && bytes[pos] == 0xC0
                && bytes[pos + 1] == 0x0C
            {
                pos += 2;
                true
            } else {
                let Some((rr_name_len, after_name)) =
                    decode_dns_name_wire(bytes, pos, &mut name_buf)
                else {
                    return FastParseStatus::Fallback;
                };
                pos = after_name;
                name_buf[..rr_name_len] == current_buf[..current_len]
            };

            if pos + 10 > bytes.len() {
                return FastParseStatus::Fallback;
            }
            let rtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
            let rclass = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]);
            let rr_ttl = u32::from_be_bytes([
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            let rdlen = usize::from(u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]));
            pos += 10;
            let rdata_end = match pos.checked_add(rdlen) {
                Some(end) if end <= bytes.len() => end,
                _ => return FastParseStatus::Fallback,
            };
            if rclass != DNS_CLASS_IN {
                return FastParseStatus::Fallback;
            }

            match (expected_qtype, rtype) {
                (DNS_TYPE_A, DNS_TYPE_A) => {
                    if rdlen != 4 {
                        return FastParseStatus::Fallback;
                    }
                    if name_matches {
                        ips.push(IpAddr::V4(Ipv4Addr::new(
                            bytes[pos],
                            bytes[pos + 1],
                            bytes[pos + 2],
                            bytes[pos + 3],
                        )));
                        ttl = ttl.min(rr_ttl);
                    }
                }
                (DNS_TYPE_AAAA, DNS_TYPE_AAAA) => {
                    if rdlen != 16 {
                        return FastParseStatus::Fallback;
                    }
                    if name_matches {
                        let octets: [u8; 16] = bytes[pos..rdata_end].try_into().unwrap();
                        ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                        ttl = ttl.min(rr_ttl);
                    }
                }
                (_, DNS_TYPE_CNAME) => {
                    let Some((tlen, tafter)) = decode_dns_name_wire(bytes, pos, &mut target_buf)
                    else {
                        return FastParseStatus::Fallback;
                    };
                    if tafter != rdata_end {
                        return FastParseStatus::Fallback;
                    }
                    if name_matches {
                        alias_buf[..tlen].copy_from_slice(&target_buf[..tlen]);
                        alias_len = tlen;
                        ttl = ttl.min(rr_ttl);
                    }
                }
                _ => {}
            }
            pos = rdata_end;
        }

        if hop == 0 {
            if nscount == 0 && arcount == 0 {
                if pos != bytes.len() {
                    return FastParseStatus::Fallback;
                }
            } else if arcount > 0 {
                match check_additional_opt_extended_rcode(bytes, pos, usize::from(nscount), arcount)
                {
                    Some(false) => {}
                    Some(true) | None => return FastParseStatus::Fallback,
                }
            }
        }
        if !ips.is_empty() {
            return FastParseStatus::Parsed(FastReply::Answer {
                ips,
                ttl,
                next_cname: None,
            });
        }
        if alias_len == 0 {
            break;
        }
        current_buf[..alias_len].copy_from_slice(&alias_buf[..alias_len]);
        current_len = alias_len;
        found_alias = true;
    }

    if !found_alias {
        return FastParseStatus::Parsed(FastReply::Answer {
            ips: Vec::new(),
            ttl: 0,
            next_cname: None,
        });
    }
    let Some(next_cname) = wire_name_to_string(&current_buf[..current_len]) else {
        return FastParseStatus::Fallback;
    };
    FastParseStatus::Parsed(FastReply::Answer {
        ips: Vec::new(),
        ttl,
        next_cname: Some(next_cname),
    })
}

#[derive(Clone, Copy)]
enum WireQuery<'a> {
    Fast {
        qname_wire: &'a [u8],
        domain: &'a str,
        qtype: u16,
    },
    Slow(&'a Query),
}

enum ExchangeReply {
    Fast(FastReply),
    Slow(Message),
}

impl ExchangeReply {
    #[inline]
    fn is_truncated(&self) -> bool {
        match self {
            Self::Fast(FastReply::Truncated) => true,
            Self::Fast(_) => false,
            Self::Slow(msg) => msg.metadata.truncation,
        }
    }

    #[inline]
    fn is_ok_noerror(&self) -> bool {
        match self {
            Self::Fast(FastReply::Answer { .. }) => true,
            Self::Fast(_) => false,
            Self::Slow(msg) => {
                !msg.metadata.truncation && msg.metadata.response_code == ResponseCode::NoError
            }
        }
    }
}

fn checked_wire_reply(bytes: &[u8], id: u16, query: WireQuery<'_>) -> Result<ExchangeReply> {
    match query {
        WireQuery::Fast {
            qname_wire,
            domain,
            qtype,
        } => match parse_fast_reply(bytes, id, qname_wire, qtype) {
            FastParseStatus::Parsed(reply) => Ok(ExchangeReply::Fast(reply)),
            FastParseStatus::Mismatch => bail!("DNS reply does not match the query"),
            FastParseStatus::Fallback => {
                let qname = build_hickory_name(domain)?;
                let kind = if qtype == DNS_TYPE_A {
                    RecordType::A
                } else {
                    RecordType::AAAA
                };
                let slow_query = Query::query(qname, kind);
                Ok(ExchangeReply::Slow(checked_reply(bytes, id, &slow_query)?))
            }
        },
        WireQuery::Slow(slow_query) => {
            Ok(ExchangeReply::Slow(checked_reply(bytes, id, slow_query)?))
        }
    }
}

thread_local! {
    static QUERY_ID_RNG: std::cell::RefCell<([u8; 256], usize)> = const {
        std::cell::RefCell::new(([0u8; 256], 256))
    };
}

fn generate_query_id(transport: QueryTransport<'_>) -> Result<u16> {
    if matches!(transport, QueryTransport::Quic(..)) {
        // RFC 9250 §4.2.1: queries sent over DoQ MUST set the DNS Message ID to 0.
        Ok(0)
    } else {
        let mut fill_err = false;
        let id = QUERY_ID_RNG
            .try_with(|cell| {
                let mut state = cell.borrow_mut();
                if state.1 >= state.0.len() {
                    if aws_lc_rs::rand::fill(&mut state.0).is_err() {
                        fill_err = true;
                        return 0;
                    }
                    state.1 = 0;
                }
                let pos = state.1;
                state.1 = pos + 2;
                u16::from_ne_bytes([state.0[pos], state.0[pos + 1]])
            })
            .ok();
        if fill_err {
            bail!("DNS query ID generation failed");
        }
        if let Some(id) = id {
            Ok(id)
        } else {
            let mut random = [0u8; 2];
            aws_lc_rs::rand::fill(&mut random)
                .map_err(|_| anyhow::anyhow!("DNS query ID generation failed"))?;
            Ok(u16::from_ne_bytes(random))
        }
    }
}

async fn resolve_records(
    transport: QueryTransport<'_>,
    name: &str,
    query: &std::sync::OnceLock<Name>,
    options: QueryOptions,
    allow_udp: AllowAddr<'_>,
    allow_tcp: AllowAddr<'_>,
) -> (Vec<IpAddr>, u32, bool) {
    let find = |enabled, kind| async move {
        if enabled {
            timeout(
                options.timeout,
                resolve(
                    transport,
                    name,
                    query,
                    kind,
                    options.client_subnet,
                    allow_udp,
                    allow_tcp,
                ),
            )
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        }
    };
    let (a, aaaa) = tokio::join!(
        find(options.v4, RecordType::A),
        find(options.v6, RecordType::AAAA)
    );
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    let complete = (!options.v4 || a.is_some()) && (!options.v6 || aaaa.is_some());
    for (mut records, expires) in [a, aaaa].into_iter().flatten() {
        if !records.is_empty() {
            if ips.is_empty() {
                ips = records;
            } else {
                ips.append(&mut records);
            }
            ttl = ttl.min(expires);
        }
    }
    (ips, ttl, complete)
}

async fn resolve(
    transport: QueryTransport<'_>,
    domain: &str,
    query_cell: &std::sync::OnceLock<Name>,
    kind: RecordType,
    client_subnet: Option<ClientSubnet>,
    allow_udp: AllowAddr<'_>,
    allow_tcp: AllowAddr<'_>,
) -> Result<(Vec<IpAddr>, u32)> {
    let mut ttl = u32::MAX;
    let mut cname_str: Option<String> = None;
    let mut cname_hickory: Option<Name> = None;
    let qtype_u16 = match kind {
        RecordType::A => Some(DNS_TYPE_A),
        RecordType::AAAA => Some(DNS_TYPE_AAAA),
        _ => None,
    };

    for _ in 0..8 {
        let current_str = cname_str.as_deref().unwrap_or(domain);
        let mut framed_buf = [0u8; DNS_FAST_FRAMED_BUF_LEN];
        let fast_encoded = if cname_hickory.is_none() {
            qtype_u16.and_then(|qt| {
                encode_fast_query_into(&mut framed_buf[2..], 0, current_str, qt, client_subnet)
            })
        } else {
            None
        };

        let reply = if let Some((wire_len, qname_len)) = fast_encoded {
            let id = generate_query_id(transport)?;
            framed_buf[0..2].copy_from_slice(&(wire_len as u16).to_be_bytes());
            framed_buf[2..4].copy_from_slice(&id.to_be_bytes());
            let qname_range = 14..14 + qname_len;
            if framed_buf[qname_range.clone()]
                .iter()
                .any(|b| b.is_ascii_uppercase())
            {
                framed_buf[qname_range.clone()].make_ascii_lowercase();
            }
            let qt = qtype_u16.unwrap();
            exchange_wire(
                transport,
                id,
                QueryBytes::Framed(&framed_buf[..2 + wire_len]),
                WireQuery::Fast {
                    qname_wire: &framed_buf[qname_range],
                    domain: current_str,
                    qtype: qt,
                },
                allow_udp,
                allow_tcp,
            )
            .await?
        } else {
            let current_name = match &cname_hickory {
                Some(n) => n.clone(),
                None => match &cname_str {
                    Some(s) => build_hickory_name(s)?,
                    None => resolve_query_name(query_cell, domain)?.clone(),
                },
            };
            let id = generate_query_id(transport)?;
            let query = Query::query(current_name, kind);
            let mut message = Message::new(id, MessageType::Query, OpCode::Query);
            message.metadata.recursion_desired = true;
            message.add_query(query);
            if let Some(subnet) = client_subnet {
                let mut edns = Edns::new();
                edns.set_max_payload(1232);
                edns.options_mut().insert(EdnsOption::Subnet(subnet));
                message.set_edns(edns);
            }
            let raw_query = message.to_vec()?;
            let query = message.queries.swap_remove(0);
            drop(message);
            exchange_wire(
                transport,
                id,
                QueryBytes::Raw(&raw_query),
                WireQuery::Slow(&query),
                allow_udp,
                allow_tcp,
            )
            .await?
        };

        match reply {
            ExchangeReply::Fast(FastReply::Answer {
                ips,
                ttl: answer_ttl,
                next_cname,
            }) => {
                if !ips.is_empty() {
                    return Ok((ips, ttl.min(answer_ttl)));
                }
                if let Some(target) = next_cname {
                    ttl = ttl.min(answer_ttl);
                    cname_str = Some(target);
                    continue;
                }
                return Ok((Vec::new(), 0));
            }
            ExchangeReply::Fast(_) => {
                bail!("DNS upstream did not return a successful answer");
            }
            ExchangeReply::Slow(answer) => {
                let mut found_alias = false;
                let mut cur_name_opt = cname_hickory.take();
                if cur_name_opt.is_none()
                    && let Some(s) = cname_str.take()
                {
                    cur_name_opt = Some(build_hickory_name(&s)?);
                }
                let fallback_base = if cur_name_opt.is_none() {
                    Some(resolve_query_name(query_cell, domain)?)
                } else {
                    None
                };
                for _ in 0..8 {
                    let current = cur_name_opt
                        .as_ref()
                        .unwrap_or_else(|| fallback_base.unwrap());
                    let mut ips = Vec::new();
                    let mut alias = None;
                    for record in answer
                        .answers
                        .iter()
                        .filter(|record| &record.name == current)
                    {
                        match (kind, &record.data) {
                            (RecordType::A, RData::A(ip)) => ips.push(IpAddr::V4(ip.0)),
                            (RecordType::AAAA, RData::AAAA(ip)) => ips.push(IpAddr::V6(ip.0)),
                            (_, RData::CNAME(target)) => alias = Some(&target.0),
                            _ => continue,
                        }
                        ttl = ttl.min(record.ttl);
                    }
                    if !ips.is_empty() {
                        return Ok((ips, ttl));
                    }
                    let Some(target) = alias else { break };
                    cur_name_opt = Some(target.clone());
                    found_alias = true;
                }
                if !found_alias {
                    return Ok((Vec::new(), 0));
                }
                cname_hickory = cur_name_opt;
            }
        }
    }
    bail!("DNS CNAME chain is too long")
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> AbortOnDrop<T> {
    fn abort(&self) {
        self.0.abort();
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct H2EvictGuard<'a> {
    upstream: &'a HttpsUpstream,
    conn_id: u64,
    armed: bool,
}

impl<'a> H2EvictGuard<'a> {
    fn new(upstream: &'a HttpsUpstream, conn_id: u64) -> Self {
        Self {
            upstream,
            conn_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for H2EvictGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = self.upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_ref().is_some_and(|c| c.id == self.conn_id) {
                *guard = None;
            }
        }
    }
}

static CONTENT_TYPE_DNS_MESSAGE: http::HeaderValue =
    http::HeaderValue::from_static("application/dns-message");

async fn send_doh_request(
    sender: h2::client::SendRequest<bytes::Bytes>,
    uri: &http::Uri,
    bytes: bytes::Bytes,
) -> Result<bytes::Bytes> {
    let mut sender = sender.ready().await?;
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri.clone())
        .header(http::header::CONTENT_TYPE, CONTENT_TYPE_DNS_MESSAGE.clone())
        .header(http::header::ACCEPT, CONTENT_TYPE_DNS_MESSAGE.clone())
        .body(())?;
    let (response, mut body) = sender.send_request(request, false)?;
    body.send_data(bytes, true)?;
    let response = response.await?;
    ensure!(
        response.status().is_success(),
        "DoH upstream returned HTTP error"
    );
    let mut body = response.into_body();
    let mut first: Option<bytes::Bytes> = None;
    let mut multi: Option<Vec<u8>> = None;
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        if chunk.is_empty() {
            continue;
        }
        if let Some(buf) = multi.as_mut() {
            ensure!(buf.len() + chunk.len() <= 65535, "DoH response too large");
            buf.extend_from_slice(&chunk);
        } else if let Some(prev) = first.take() {
            ensure!(prev.len() + chunk.len() <= 65535, "DoH response too large");
            let mut buf = Vec::with_capacity((prev.len() + chunk.len()).max(512));
            buf.extend_from_slice(&prev);
            buf.extend_from_slice(&chunk);
            multi = Some(buf);
        } else {
            ensure!(chunk.len() <= 65535, "DoH response too large");
            first = Some(chunk);
        }
    }
    if let Some(buf) = multi {
        Ok(bytes::Bytes::from(buf))
    } else {
        Ok(first.unwrap_or_default())
    }
}

async fn doq_stream_exchange(
    conn: &quinn::Connection,
    bytes: QueryBytes<'_>,
    query: WireQuery<'_>,
) -> Result<ExchangeReply> {
    let (mut send, mut recv) = conn.open_bi().await?;
    match bytes {
        QueryBytes::Framed(framed) => {
            send.write_all(framed).await?;
        }
        QueryBytes::Raw(raw) => {
            let len = u16::try_from(raw.len()).context("DoQ query too large")?;
            let mut framed = Vec::with_capacity(2 + raw.len());
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(raw);
            send.write_all(&framed).await?;
        }
    }
    send.finish()?;
    let mut buf = PooledUdpBuf::take();
    let mut filled = 0usize;
    while filled < 2 {
        let Some(n) = recv.read(&mut buf[filled..]).await? else {
            bail!("unexpected EOF reading DoQ length");
        };
        filled += n;
    }
    let resp_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    ensure!(resp_len > 0, "empty DoQ response");
    let total = 2 + resp_len;
    if total <= buf.len() {
        if filled < total {
            recv.read_exact(&mut buf[filled..total]).await?;
        }
        return checked_wire_reply(&buf[2..total], 0, query);
    }
    let mut response = vec![0u8; resp_len];
    let already = (filled - 2).min(resp_len);
    response[..already].copy_from_slice(&buf[2..2 + already]);
    drop(buf);
    if already < resp_len {
        recv.read_exact(&mut response[already..]).await?;
    }
    checked_wire_reply(&response, 0, query)
}

enum DoqDialed {
    ZeroRtt(quinn::Connection, quinn::ZeroRttAccepted),
    OneRtt(quinn::Connection),
}

async fn dial_doq_conn(
    upstream: &QuicUpstream,
    config: &quinn::ClientConfig,
    peer: SocketAddr,
) -> Result<DoqDialed> {
    let endpoint = get_or_create_quic_endpoint(&upstream.endpoints, peer.is_ipv6())?;
    let connecting = endpoint.connect_with(config.clone(), peer, &upstream.host)?;
    match connecting.into_0rtt() {
        Ok((conn, zero_rtt_accepted)) => Ok(DoqDialed::ZeroRtt(conn, zero_rtt_accepted)),
        Err(connecting) => {
            let conn = connecting.await.context("DoQ handshake failed")?;
            Ok(DoqDialed::OneRtt(conn))
        }
    }
}

async fn exchange_doq_0rtt(
    upstream: &QuicUpstream,
    conn: &quinn::Connection,
    zero_rtt_accepted: quinn::ZeroRttAccepted,
    bytes: QueryBytes<'_>,
    query: WireQuery<'_>,
) -> Result<ExchangeReply> {
    let _ = upstream;
    match doq_stream_exchange(conn, bytes, query).await {
        Ok(reply) => {
            let accepted = zero_rtt_accepted.await;
            #[cfg(test)]
            if accepted {
                upstream.zero_rtt_accepted.fetch_add(1, Ordering::Relaxed);
            } else {
                upstream.zero_rtt_rejected.fetch_add(1, Ordering::Relaxed);
            }
            let _ = accepted;
            Ok(reply)
        }
        Err(first_err) => {
            let accepted = zero_rtt_accepted.await;
            #[cfg(test)]
            if accepted {
                upstream.zero_rtt_accepted.fetch_add(1, Ordering::Relaxed);
            } else {
                upstream.zero_rtt_rejected.fetch_add(1, Ordering::Relaxed);
            }
            let _ = accepted;
            if conn.close_reason().is_some() {
                return Err(first_err).context("DoQ 0-RTT connection failed");
            }
            // 0-RTT was rejected (or stream reset before 1-RTT), but the 1-RTT handshake
            // succeeded; retry the query once on the established 1-RTT connection.
            doq_stream_exchange(conn, bytes, query)
                .await
                .context("DoQ 1-RTT retry after 0-RTT rejection failed")
        }
    }
}

fn interleave_families(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = addresses.iter().copied().filter(SocketAddr::is_ipv6);
    let mut v4 = addresses.iter().copied().filter(SocketAddr::is_ipv4);
    let first_is_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let mut out = Vec::with_capacity(addresses.len());
    loop {
        let (a, b) = if first_is_v6 {
            (v6.next(), v4.next())
        } else {
            (v4.next(), v6.next())
        };
        match (a, b) {
            (Some(x), Some(y)) => {
                out.push(x);
                out.push(y);
            }
            (Some(x), None) | (None, Some(x)) => out.push(x),
            (None, None) => break,
        }
    }
    out
}

fn evict_quic_conn(upstream: &QuicUpstream, conn_id: u64) {
    let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
    if guard.as_ref().is_some_and(|c| c.id == conn_id) {
        guard.take();
    }
}

async fn doq_exchange(
    upstream: &QuicUpstream,
    config: &quinn::ClientConfig,
    bytes: QueryBytes<'_>,
    query: WireQuery<'_>,
    allow_udp: AllowAddr<'_>,
) -> Result<ExchangeReply> {
    let current_gen = upstream.generation.load(Ordering::Relaxed);
    let candidate = {
        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = guard.as_mut()
            && conn.generation == current_gen
            && conn.last_used.elapsed() < POOL_IDLE_TTL
            && conn.conn.close_reason().is_none()
        {
            conn.last_used = Instant::now();
            Some((conn.id, conn.peer, conn.conn.clone()))
        } else {
            guard.take();
            None
        }
    };
    let pooled = if let Some((cid, peer, conn)) = candidate {
        if upstream.local || allow_udp(peer).is_some() {
            Some((cid, conn))
        } else {
            evict_quic_conn(upstream, cid);
            None
        }
    } else {
        None
    };

    if let Some((tried_id, conn)) = &pooled {
        if let Ok(reply) = doq_stream_exchange(conn, bytes, query).await {
            return Ok(reply);
        }
        evict_quic_conn(upstream, *tried_id);
    }

    // Serialize dialing so concurrent queries (e.g. A + AAAA) share one QUIC connection.
    let _dial_guard = upstream.dial_lock.lock().await;

    let dial_gen = upstream.generation.load(Ordering::Relaxed);
    let existing_candidate = {
        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = guard.as_mut()
            && conn.generation == dial_gen
            && pooled
                .as_ref()
                .is_none_or(|(tried_id, _)| conn.id != *tried_id)
            && conn.last_used.elapsed() < POOL_IDLE_TTL
            && conn.conn.close_reason().is_none()
        {
            conn.last_used = Instant::now();
            Some((conn.id, conn.peer, conn.conn.clone()))
        } else {
            guard.take();
            None
        }
    };
    let existing = if let Some((cid, peer, conn)) = existing_candidate {
        if upstream.local || allow_udp(peer).is_some() {
            Some(conn)
        } else {
            evict_quic_conn(upstream, cid);
            None
        }
    } else {
        None
    };

    if let Some(conn) = existing {
        drop(_dial_guard);
        return doq_stream_exchange(&conn, bytes, query).await;
    }

    // Bootstrap with cached system DNS (or direct IP parse) so resolving DoQ never recurses.
    let addresses: Vec<SocketAddr> = bootstrap_resolve(&upstream.host, upstream.port)
        .await?
        .into_iter()
        .filter(|address| upstream.local || allow_udp(*address).is_some())
        .collect();
    ensure!(!addresses.is_empty(), "DoQ upstream is blocked by routing");

    let addresses = interleave_families(addresses);
    if addresses.len() == 1 {
        let peer = addresses[0];
        let dialed = dial_doq_conn(upstream, config, peer).await?;
        let (conn, maybe_reply) = match dialed {
            DoqDialed::ZeroRtt(conn, z) => {
                // Verify 0-RTT acceptance (and any 1-RTT retry) before publishing into the pool
                // so concurrent waiters never see an unverified 0-RTT connection.
                let reply = exchange_doq_0rtt(upstream, &conn, z, bytes, query).await?;
                (conn, Some(reply))
            }
            DoqDialed::OneRtt(conn) => (conn, None),
        };
        let conn_id = upstream.next_id.fetch_add(1, Ordering::Relaxed);
        if conn.close_reason().is_none() && upstream.generation.load(Ordering::Relaxed) == dial_gen
        {
            let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
            guard.replace(PooledQuic {
                id: conn_id,
                generation: dial_gen,
                peer,
                conn: conn.clone(),
                last_used: Instant::now(),
            });
        }
        // Release dial_lock BEFORE running a 1-RTT DNS query RTT so concurrent queries share `conn`.
        drop(_dial_guard);
        if let Some(reply) = maybe_reply {
            return Ok(reply);
        }
        let result = doq_stream_exchange(&conn, bytes, query).await;
        if result.is_err() {
            evict_quic_conn(upstream, conn_id);
        }
        return result;
    }

    // Happy Eyeballs across multiple addresses (up to 4).
    let mut attempts = FuturesUnordered::new();
    for (idx, peer) in addresses.into_iter().take(4).enumerate() {
        attempts.push(async move {
            if idx > 0 {
                tokio::time::sleep(Duration::from_millis(50 * idx as u64)).await;
            }
            match dial_doq_conn(upstream, config, peer).await? {
                DoqDialed::OneRtt(conn) => Ok((peer, conn, None)),
                DoqDialed::ZeroRtt(conn, z) => {
                    // Verify peer reachability on 0-RTT before declaring Happy Eyeballs winner.
                    let reply = exchange_doq_0rtt(upstream, &conn, z, bytes, query).await?;
                    Ok((peer, conn, Some(reply)))
                }
            }
        });
    }
    let mut last_err = None;
    let mut winner = None;
    while let Some(res) = attempts.next().await {
        match res {
            Ok(ok) => {
                winner = Some(ok);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let (peer, conn, maybe_reply) = match winner {
        Some(ok) => ok,
        None => {
            return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoQ connection failed")));
        }
    };
    let conn_id = upstream.next_id.fetch_add(1, Ordering::Relaxed);
    if conn.close_reason().is_none() && upstream.generation.load(Ordering::Relaxed) == dial_gen {
        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
        guard.replace(PooledQuic {
            id: conn_id,
            generation: dial_gen,
            peer,
            conn: conn.clone(),
            last_used: Instant::now(),
        });
    }
    drop(_dial_guard);
    if let Some(reply) = maybe_reply {
        return Ok(reply);
    }
    let result = doq_stream_exchange(&conn, bytes, query).await;
    if result.is_err() {
        evict_quic_conn(upstream, conn_id);
    }
    result
}

fn check_doh3_status(status: http::StatusCode) -> Result<()> {
    ensure!(status.is_success(), "DoH3 upstream returned HTTP error");
    Ok(())
}

async fn send_doh3_request(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    uri: &http::Uri,
    bytes: bytes::Bytes,
) -> Result<bytes::Bytes> {
    use bytes::Buf;
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri.clone())
        .header(http::header::CONTENT_TYPE, CONTENT_TYPE_DNS_MESSAGE.clone())
        .header(http::header::ACCEPT, CONTENT_TYPE_DNS_MESSAGE.clone())
        .body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.send_data(bytes).await?;
    stream.finish().await?;
    let response = stream.recv_response().await?;
    check_doh3_status(response.status())?;
    let mut first: Option<bytes::Bytes> = None;
    let mut multi: Option<Vec<u8>> = None;
    while let Some(mut chunk) = stream.recv_data().await? {
        let rem = chunk.remaining();
        if rem == 0 {
            continue;
        }
        if let Some(buf) = multi.as_mut() {
            ensure!(buf.len() + rem <= 65535, "DoH3 response too large");
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                buf.extend_from_slice(slice);
                let n = slice.len();
                chunk.advance(n);
            }
        } else if let Some(prev) = first.take() {
            ensure!(prev.len() + rem <= 65535, "DoH3 response too large");
            let mut buf = Vec::with_capacity((prev.len() + rem).max(512));
            buf.extend_from_slice(&prev);
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                buf.extend_from_slice(slice);
                let n = slice.len();
                chunk.advance(n);
            }
            multi = Some(buf);
        } else {
            ensure!(rem <= 65535, "DoH3 response too large");
            first = Some(chunk.copy_to_bytes(rem));
        }
    }
    if let Some(buf) = multi {
        Ok(bytes::Bytes::from(buf))
    } else {
        Ok(first.unwrap_or_default())
    }
}

async fn dial_doh3_conn(
    upstream: &H3Upstream,
    config: &quinn::ClientConfig,
    peer: SocketAddr,
) -> Result<(
    quinn::Connection,
    h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    AbortOnDrop<()>,
)> {
    let endpoint = get_or_create_quic_endpoint(&upstream.endpoints, peer.is_ipv6())?;
    let conn = endpoint
        .connect_with(config.clone(), peer, &upstream.host)?
        .await
        .context("DoH3 QUIC handshake failed")?;
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .context("DoH3 HTTP/3 client setup failed")?;
    let driver_task = AbortOnDrop(tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    }));
    Ok((conn, sender, driver_task))
}

fn evict_h3_conn(upstream: &H3Upstream, conn_id: u64) {
    let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
    if guard.as_ref().is_some_and(|c| c.id == conn_id) {
        guard.take();
    }
}

// HTTP status, DNS validation and stream resets are request-local. Only a
// connection failure (including GOAWAY) warrants abandoning this sender.
fn doh3_connection_failed(error: &anyhow::Error) -> bool {
    use h3::error::StreamError;
    matches!(
        error.downcast_ref::<StreamError>(),
        Some(StreamError::ConnectionError { .. } | StreamError::RemoteClosing { .. })
    ) || error.is::<quinn::ConnectionError>()
}

async fn doh3_exchange(
    upstream: &H3Upstream,
    config: &quinn::ClientConfig,
    id: u16,
    bytes: bytes::Bytes,
    query: WireQuery<'_>,
    allow_udp: AllowAddr<'_>,
) -> Result<ExchangeReply> {
    let current_gen = upstream.generation.load(Ordering::Relaxed);
    let candidate = {
        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = guard.as_mut()
            && conn.generation == current_gen
            && conn.last_used.elapsed() < POOL_IDLE_TTL
            && conn.conn.close_reason().is_none()
        {
            conn.last_used = Instant::now();
            Some((
                conn.id,
                conn.peer,
                conn.sender.clone(),
                Arc::clone(&conn.driver),
            ))
        } else {
            guard.take();
            None
        }
    };
    let pooled = if let Some((cid, peer, sender, driver)) = candidate {
        if upstream.local || allow_udp(peer).is_some() {
            Some((cid, sender, driver))
        } else {
            evict_h3_conn(upstream, cid);
            None
        }
    } else {
        None
    };

    let mut tried_id = None;
    if let Some((cid, mut sender, _driver)) = pooled {
        tried_id = Some(cid);
        match send_doh3_request(&mut sender, &upstream.uri, bytes.clone()).await {
            Ok(answer) => return checked_wire_reply(&answer, id, query),
            Err(err) if doh3_connection_failed(&err) => evict_h3_conn(upstream, cid),
            Err(err) => return Err(err),
        }
    }

    let _dial_guard = upstream.dial_lock.lock().await;
    let dial_gen = upstream.generation.load(Ordering::Relaxed);
    let existing_candidate = {
        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = guard.as_mut()
            && conn.generation == dial_gen
            && tried_id.is_none_or(|tried| conn.id != tried)
            && conn.last_used.elapsed() < POOL_IDLE_TTL
            && conn.conn.close_reason().is_none()
        {
            conn.last_used = Instant::now();
            Some((
                conn.id,
                conn.peer,
                conn.sender.clone(),
                Arc::clone(&conn.driver),
            ))
        } else {
            guard.take();
            None
        }
    };
    let existing = if let Some((cid, peer, sender, driver)) = existing_candidate {
        if upstream.local || allow_udp(peer).is_some() {
            Some((cid, sender, driver))
        } else {
            evict_h3_conn(upstream, cid);
            None
        }
    } else {
        None
    };

    if let Some((cid, mut sender, _driver)) = existing {
        drop(_dial_guard);
        let answer = send_doh3_request(&mut sender, &upstream.uri, bytes)
            .await
            .inspect_err(|err| {
                if doh3_connection_failed(err) {
                    evict_h3_conn(upstream, cid);
                }
            })?;
        return checked_wire_reply(&answer, id, query);
    }

    let addresses: Vec<SocketAddr> = bootstrap_resolve(&upstream.host, upstream.port)
        .await?
        .into_iter()
        .filter(|address| upstream.local || allow_udp(*address).is_some())
        .collect();
    ensure!(!addresses.is_empty(), "DoH3 upstream is blocked by routing");

    let addresses = interleave_families(addresses);
    let (peer, conn, mut sender, driver) = if addresses.len() == 1 {
        let peer = addresses[0];
        let (conn, sender, driver) = dial_doh3_conn(upstream, config, peer).await?;
        (peer, conn, sender, driver)
    } else {
        let mut attempts = FuturesUnordered::new();
        for (idx, peer) in addresses.into_iter().take(4).enumerate() {
            attempts.push(async move {
                if idx > 0 {
                    tokio::time::sleep(Duration::from_millis(50 * idx as u64)).await;
                }
                dial_doh3_conn(upstream, config, peer)
                    .await
                    .map(|(conn, sender, driver)| (peer, conn, sender, driver))
            });
        }
        let mut last_err = None;
        let mut winner = None;
        while let Some(res) = attempts.next().await {
            match res {
                Ok(ok) => {
                    winner = Some(ok);
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        match winner {
            Some(ok) => ok,
            None => {
                return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoH3 connection failed")));
            }
        }
    };

    let driver = Arc::new(driver);
    let conn_id = upstream.next_id.fetch_add(1, Ordering::Relaxed);
    if conn.close_reason().is_none() && upstream.generation.load(Ordering::Relaxed) == dial_gen {
        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
        guard.replace(PooledH3 {
            id: conn_id,
            generation: dial_gen,
            peer,
            conn,
            sender: sender.clone(),
            driver: Arc::clone(&driver),
            last_used: Instant::now(),
        });
    }
    // Release dial_lock BEFORE the first DNS query RTT so concurrent queries share this H3 conn.
    drop(_dial_guard);
    let answer = send_doh3_request(&mut sender, &upstream.uri, bytes)
        .await
        .inspect_err(|err| {
            if doh3_connection_failed(err) {
                evict_h3_conn(upstream, conn_id);
            }
        });
    drop(driver);
    checked_wire_reply(&answer?, id, query)
}

async fn exchange_wire(
    transport: QueryTransport<'_>,
    id: u16,
    bytes: QueryBytes<'_>,
    query: WireQuery<'_>,
    allow_udp: AllowAddr<'_>,
    allow_tcp: AllowAddr<'_>,
) -> Result<ExchangeReply> {
    let reply = match transport {
        QueryTransport::Udp(upstream, options) => {
            udp_exchange_with_pool(
                Some(upstream),
                upstream.address,
                options,
                bytes,
                id,
                query,
                allow_tcp,
            )
            .await?
        }
        QueryTransport::Tcp(upstream, options) => {
            if let Some(mut stream) = upstream.take_pooled(options)
                && let Ok(reply) = tcp_exchange(&mut stream, bytes, id, query).await
            {
                upstream.put_pooled(options, stream);
                reply
            } else {
                let mut socket = crate::nodelay(
                    crate::address::connect_tcp_with(upstream.address, options).await?,
                )?;
                let reply = tcp_exchange(&mut socket, bytes, id, query).await?;
                upstream.put_pooled(options, socket);
                reply
            }
        }
        QueryTransport::Tls(upstream, tls) => {
            if let Some((peer, options, mut stream)) = upstream.take_pooled(allow_tcp)
                && let Ok(reply) = tcp_exchange(&mut stream, bytes, id, query).await
            {
                upstream.put_pooled(peer, options, stream);
                reply
            } else {
                // Bootstrap with cached system DNS (or direct IP parse) so resolving DoT never recurses.
                let targets: Vec<(SocketAddr, crate::address::Options)> =
                    bootstrap_resolve(&upstream.host, upstream.port)
                        .await?
                        .into_iter()
                        .filter_map(|address| {
                            if upstream.local {
                                Some((address, crate::address::Options::default()))
                            } else {
                                allow_tcp(address).map(|opts| (address, opts))
                            }
                        })
                        .collect();
                ensure!(!targets.is_empty(), "DoT upstream is blocked by routing");
                let socket = crate::nodelay(
                    crate::address::connect_tcp_any_with(targets.as_slice()).await?,
                )?;
                let peer = socket.peer_addr()?;
                let options = targets
                    .iter()
                    .find(|(addr, _)| *addr == peer)
                    .map(|(_, opts)| opts.clone())
                    .unwrap_or_default();
                let mut stream =
                    TlsStream::connect(socket, tls.clone(), upstream.server_name.clone())
                        .await
                        .context("DoT TLS handshake failed")?;
                let reply = tcp_exchange(&mut stream, bytes, id, query).await?;
                upstream.put_pooled(peer, options, stream);
                reply
            }
        }
        QueryTransport::Https(upstream, tls) => {
            let bytes = bytes::Bytes::copy_from_slice(bytes.wire());
            let current_gen = upstream.generation.load(Ordering::Relaxed);
            let candidate = {
                let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(conn) = guard.as_mut()
                    && conn.generation == current_gen
                    && conn.last_used.elapsed() < POOL_IDLE_TTL
                {
                    conn.last_used = Instant::now();
                    Some((
                        conn.id,
                        conn.peer,
                        Arc::clone(&conn.options),
                        conn.sender.clone(),
                        Arc::clone(&conn.driver),
                    ))
                } else {
                    *guard = None;
                    None
                }
            };
            let pooled = if let Some((cid, peer, opts, sender, driver)) = candidate {
                if upstream.local || allow_tcp(peer).as_ref() == Some(opts.as_ref()) {
                    Some((cid, sender, driver))
                } else {
                    let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.as_ref().is_some_and(|c| c.id == cid) {
                        *guard = None;
                    }
                    None
                }
            } else {
                None
            };
            let mut tried_id = None;
            let pooled_reply = if let Some((cid, sender, _driver)) = pooled {
                tried_id = Some(cid);
                // Evict the pooled connection if the request fails or is cancelled by timeout.
                let mut evict = H2EvictGuard::new(upstream, cid);
                let result = send_doh_request(sender, &upstream.uri, bytes.clone())
                    .await
                    .and_then(|answer| checked_wire_reply(&answer, id, query));
                match result {
                    Ok(reply) => {
                        evict.disarm();
                        Some(reply)
                    }
                    Err(_) => {
                        drop(evict);
                        None
                    }
                }
            } else {
                None
            };
            if let Some(reply) = pooled_reply {
                reply
            } else {
                // Serialize cold dials so concurrent queries (e.g. A + AAAA) share one H2 connection.
                let _dial_guard = upstream.dial_lock.lock().await;
                let dial_gen = upstream.generation.load(Ordering::Relaxed);
                let existing_candidate = {
                    let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(conn) = guard.as_mut()
                        && conn.generation == dial_gen
                        && tried_id.is_none_or(|tried| conn.id != tried)
                        && conn.last_used.elapsed() < POOL_IDLE_TTL
                    {
                        conn.last_used = Instant::now();
                        Some((
                            conn.id,
                            conn.peer,
                            Arc::clone(&conn.options),
                            conn.sender.clone(),
                            Arc::clone(&conn.driver),
                        ))
                    } else {
                        None
                    }
                };
                let existing = if let Some((cid, peer, opts, sender, driver)) = existing_candidate {
                    if upstream.local || allow_tcp(peer).as_ref() == Some(opts.as_ref()) {
                        Some((cid, sender, driver))
                    } else {
                        let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.as_ref().is_some_and(|c| c.id == cid) {
                            *guard = None;
                        }
                        None
                    }
                } else {
                    None
                };
                let (conn_id, sender, _driver) = if let Some(existing) = existing {
                    existing
                } else {
                    // Bootstrap with cached system DNS (or direct IP parse) outside the pool mutex.
                    let targets: Vec<(SocketAddr, crate::address::Options)> =
                        bootstrap_resolve(&upstream.tls.host, upstream.tls.port)
                            .await?
                            .into_iter()
                            .filter_map(|address| {
                                if upstream.local {
                                    Some((address, crate::address::Options::default()))
                                } else {
                                    allow_tcp(address).map(|opts| (address, opts))
                                }
                            })
                            .collect();
                    ensure!(!targets.is_empty(), "DoH upstream is blocked by routing");
                    let socket = crate::nodelay(
                        crate::address::connect_tcp_any_with(targets.as_slice()).await?,
                    )?;
                    let peer = socket.peer_addr()?;
                    let options = targets
                        .iter()
                        .find(|(addr, _)| *addr == peer)
                        .map(|(_, opts)| opts.clone())
                        .unwrap_or_default();
                    let stream =
                        TlsStream::connect(socket, tls.clone(), upstream.tls.server_name.clone())
                            .await
                            .context("DoH TLS handshake failed")?;
                    let mut builder = h2::client::Builder::new();
                    builder.enable_push(false).max_send_buffer_size(64 * 1024);
                    let (sender, connection) = builder.handshake::<_, bytes::Bytes>(stream).await?;
                    let driver = Arc::new(AbortOnDrop(tokio::spawn(connection)));
                    let conn_id = upstream.next_id.fetch_add(1, Ordering::Relaxed);
                    let mut guard = upstream.pool.lock().unwrap_or_else(|e| e.into_inner());
                    if upstream.generation.load(Ordering::Relaxed) == dial_gen {
                        *guard = Some(PooledH2 {
                            id: conn_id,
                            generation: dial_gen,
                            peer,
                            options: Arc::new(options),
                            sender: sender.clone(),
                            driver: Arc::clone(&driver),
                            last_used: Instant::now(),
                        });
                    }
                    (conn_id, sender, driver)
                };
                // Drop dial_lock BEFORE sending the DNS query so concurrent A/AAAA share this H2 conn.
                drop(_dial_guard);
                let mut evict = H2EvictGuard::new(upstream, conn_id);
                let answer = send_doh_request(sender, &upstream.uri, bytes).await?;
                let reply = checked_wire_reply(&answer, id, query)?;
                evict.disarm();
                reply
            }
        }
        QueryTransport::Quic(upstream, config) => {
            doq_exchange(upstream, config, bytes, query, allow_udp).await?
        }
        QueryTransport::H3(upstream, config) => {
            let bytes = bytes::Bytes::copy_from_slice(bytes.wire());
            doh3_exchange(upstream, config, id, bytes, query, allow_udp).await?
        }
    };
    ensure!(
        reply.is_ok_noerror(),
        "DNS upstream did not return a successful answer"
    );
    Ok(reply)
}

/// Xray `localTLDsAndDotlessDomainsRules`: names the system resolver answers first.
fn is_local_name(name: &str) -> bool {
    const TLDS: [&str; 8] = [
        "local",
        "localdomain",
        "localhost",
        "lan",
        "home.arpa",
        "example",
        "invalid",
        "test",
    ];
    !name.contains('.')
        || TLDS.iter().any(|tld| {
            name.strip_suffix(tld)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
}

/// Short-lived cache for bootstrapping DoT/DoH/DoQ/DoH3 upstream hostnames.
static BOOTSTRAP_DNS_CACHE: std::sync::LazyLock<SystemCache> =
    std::sync::LazyLock::new(SystemCache::default);

/// Short-lived system DNS cache for `handle_dns_packet` when no `Resolver` is attached.
static DNS_PACKET_SYSTEM_CACHE: std::sync::OnceLock<SystemCache> = std::sync::OnceLock::new();

fn dns_packet_system_cache() -> &'static SystemCache {
    DNS_PACKET_SYSTEM_CACHE.get_or_init(SystemCache::default)
}

const UDP_SCRATCH_CAP: usize = 4096;
const UDP_SCRATCH_POOL_MAX: usize = 4;

thread_local! {
    static UDP_SCRATCH_POOL: std::cell::RefCell<Vec<Vec<u8>>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

struct PooledUdpBuf {
    buf: Vec<u8>,
}

impl PooledUdpBuf {
    fn take() -> Self {
        let mut buf = UDP_SCRATCH_POOL
            .try_with(|pool| pool.borrow_mut().pop())
            .ok()
            .flatten()
            .unwrap_or_else(|| vec![0u8; UDP_SCRATCH_CAP]);
        if buf.len() != UDP_SCRATCH_CAP {
            buf.resize(UDP_SCRATCH_CAP, 0);
        }
        Self { buf }
    }
}

impl std::ops::Deref for PooledUdpBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl std::ops::DerefMut for PooledUdpBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for PooledUdpBuf {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        if buf.capacity() >= UDP_SCRATCH_CAP && buf.capacity() <= UDP_SCRATCH_CAP * 2 {
            let _ = UDP_SCRATCH_POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < UDP_SCRATCH_POOL_MAX {
                    pool.push(buf);
                }
            });
        }
    }
}

async fn bootstrap_resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let ips = BOOTSTRAP_DNS_CACHE.resolve(host, QUERY_TIMEOUT).await?;
    Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
}

/// System (getaddrinfo) lookup bounded in time and in concurrent blocking threads.
async fn system_lookup(host: &str, port: u16, limit: Duration) -> Result<Vec<SocketAddr>> {
    timeout(limit, async {
        let _permit = SYSTEM_LOOKUPS.acquire().await?;
        Ok::<_, anyhow::Error>(lookup_host((host, port)).await?.collect::<Vec<_>>())
    })
    .await?
}

async fn bind_connected_udp(
    address: SocketAddr,
    options: &crate::address::Options,
) -> Result<tokio::net::UdpSocket> {
    let bind: SocketAddr = match options.bind {
        Some(source) if source.is_ipv4() != address.is_ipv4() => {
            bail!("UDP DNS destination does not match sendThrough address family");
        }
        Some(source) => SocketAddr::new(source, 0),
        None if address.is_ipv4() => (Ipv4Addr::UNSPECIFIED, 0).into(),
        None => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = crate::address::bind_udp_with(bind, options.mark, &options.device).await?;
    socket.connect(address).await?;
    Ok(socket)
}

#[cfg(test)]
async fn udp_exchange(
    address: SocketAddr,
    options: &crate::address::Options,
    bytes: &[u8],
    id: u16,
    query: &Query,
    allow_tcp: AllowAddr<'_>,
) -> Result<Message> {
    match udp_exchange_with_pool(
        None,
        address,
        options,
        QueryBytes::Raw(bytes),
        id,
        WireQuery::Slow(query),
        allow_tcp,
    )
    .await?
    {
        ExchangeReply::Slow(msg) => Ok(msg),
        ExchangeReply::Fast(_) => unreachable!("WireQuery::Slow always returns Slow"),
    }
}

async fn udp_exchange_with_pool(
    upstream: Option<&UdpUpstream>,
    address: SocketAddr,
    options: &crate::address::Options,
    bytes: QueryBytes<'_>,
    id: u16,
    query: WireQuery<'_>,
    allow_tcp: AllowAddr<'_>,
) -> Result<ExchangeReply> {
    let wire = bytes.wire();
    let (mut socket, mut uses) = match upstream.and_then(|u| u.take_pooled(options)) {
        Some(pooled) => pooled,
        None => (bind_connected_udp(address, options).await?, 0),
    };
    if let Err(err) = socket.send(wire).await {
        if uses > 0 {
            socket = bind_connected_udp(address, options).await?;
            uses = 0;
            socket.send(wire).await?;
        } else {
            return Err(err.into());
        }
    }
    // The socket is connected, but datagrams with a wrong id/question (spoof attempts
    // or late replies) are ignored; the caller's timeout bounds the wait.
    // Wait for readiness before borrowing PooledUdpBuf so the 4 KiB scratch buffer
    // is never held across `.await`.
    let reply = loop {
        socket.readable().await?;
        let matched = {
            let mut buffer = PooledUdpBuf::take();
            let mut found = None;
            loop {
                match socket.try_recv(&mut buffer) {
                    Ok(size) => {
                        if let Ok(reply) = checked_wire_reply(&buffer[..size], id, query) {
                            found = Some(reply);
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) => return Err(err.into()),
                }
            }
            found
        };
        if let Some(reply) = matched {
            break reply;
        }
    };
    if !reply.is_truncated() {
        if let Some(upstream) = upstream {
            let next_uses = uses.saturating_add(1);
            if next_uses < UDP_SOCKET_MAX_USES {
                upstream.put_pooled(options, socket, next_uses);
            }
        }
        return Ok(reply);
    }
    drop(socket);
    let tcp_options = if upstream.is_some_and(|u| u.local) {
        crate::address::Options::default()
    } else {
        allow_tcp(address).context("DNS TCP fallback is blocked by routing")?
    };
    let mut stream =
        crate::nodelay(crate::address::connect_tcp_with(address, &tcp_options).await?)?;
    tcp_exchange(&mut stream, bytes, id, query).await
}

async fn tcp_exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    bytes: QueryBytes<'_>,
    id: u16,
    query: WireQuery<'_>,
) -> Result<ExchangeReply> {
    match bytes {
        QueryBytes::Framed(framed) => {
            stream.write_all(framed).await?;
        }
        QueryBytes::Raw(raw) => {
            let len = u16::try_from(raw.len())?;
            let mut framed = Vec::with_capacity(2 + raw.len());
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(raw);
            stream.write_all(&framed).await?;
        }
    }
    stream.flush().await?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("unexpected EOF reading DNS TCP length")?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    ensure!(resp_len > 0, "empty DNS TCP response");
    if resp_len <= UDP_SCRATCH_CAP {
        let mut buf = PooledUdpBuf::take();
        stream.read_exact(&mut buf[..resp_len]).await?;
        return checked_wire_reply(&buf[..resp_len], id, query);
    }
    let mut response = vec![0u8; resp_len];
    stream.read_exact(&mut response).await?;
    checked_wire_reply(&response, id, query)
}

fn checked_reply(bytes: &[u8], id: u16, query: &Query) -> Result<Message> {
    // Fast-reject wrong ID, non-response (QR=0), or non-Query opcode before full wire parsing.
    ensure!(
        bytes.len() >= 12
            && u16::from_be_bytes([bytes[0], bytes[1]]) == id
            && (bytes[2] & 0xf8) == 0x80,
        "DNS reply does not match the query"
    );
    let reply = Message::from_vec(bytes)?;
    ensure!(
        reply.metadata.id == id
            && reply.metadata.message_type == MessageType::Response
            && reply.metadata.op_code == OpCode::Query
            && reply.queries.as_slice() == std::slice::from_ref(query),
        "DNS reply does not match the query"
    );
    Ok(reply)
}

fn rcode_from_u16(code: u16) -> ResponseCode {
    match code {
        0 => ResponseCode::NoError,
        1 => ResponseCode::FormErr,
        2 => ResponseCode::ServFail,
        3 => ResponseCode::NXDomain,
        4 => ResponseCode::NotImp,
        5 => ResponseCode::Refused,
        _ => ResponseCode::ServFail,
    }
}

#[inline]
fn rcode_u8(code: u16) -> u8 {
    match code {
        0..=5 => code as u8,
        _ => 2,
    }
}

const FORWARD_UDP_POOL_MAX_ADDRS: usize = 16;

struct ForwardUdpPool {
    pools: Mutex<HashMap<SocketAddr, Vec<(tokio::net::UdpSocket, Instant, u32)>>>,
}

impl ForwardUdpPool {
    fn take(&self, addr: SocketAddr) -> Option<(tokio::net::UdpSocket, u32)> {
        let mut pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let vec = pools.get_mut(&addr)?;
        vec.retain(|(_, used, uses)| {
            now.duration_since(*used) < POOL_IDLE_TTL && *uses < UDP_SOCKET_MAX_USES
        });
        let item = vec.pop().map(|(sock, _, uses)| (sock, uses));
        if vec.is_empty() {
            pools.remove(&addr);
        }
        item
    }

    fn put(&self, addr: SocketAddr, socket: tokio::net::UdpSocket, uses: u32) {
        if uses >= UDP_SOCKET_MAX_USES {
            return;
        }
        let mut pools = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if !pools.contains_key(&addr) && pools.len() >= FORWARD_UDP_POOL_MAX_ADDRS {
            pools.retain(|_, vec| {
                vec.retain(|(_, used, u)| {
                    now.duration_since(*used) < POOL_IDLE_TTL && *u < UDP_SOCKET_MAX_USES
                });
                !vec.is_empty()
            });
            if pools.len() >= FORWARD_UDP_POOL_MAX_ADDRS {
                return;
            }
        }
        let vec = pools.entry(addr).or_default();
        vec.retain(|(_, used, u)| {
            now.duration_since(*used) < POOL_IDLE_TTL && *u < UDP_SOCKET_MAX_USES
        });
        if vec.len() < UDP_POOL_MAX_IDLE {
            vec.push((socket, now, uses));
        }
    }

    fn clear(&self) {
        self.pools.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

static FORWARD_UDP_POOL: std::sync::LazyLock<ForwardUdpPool> =
    std::sync::LazyLock::new(|| ForwardUdpPool {
        pools: Mutex::new(HashMap::new()),
    });

async fn bind_forward_udp(addr: SocketAddr) -> Result<tokio::net::UdpSocket> {
    let bind: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = crate::address::bind_udp(bind).await?;
    sock.connect(addr).await?;
    Ok(sock)
}

async fn forward_dns_udp(addr: SocketAddr, raw: &[u8], expected_id: u16) -> Result<Vec<u8>> {
    let (mut sock, mut uses) = match FORWARD_UDP_POOL.take(addr) {
        Some((sock, uses)) => {
            // Drain any stale datagrams queued while idle; rebind on socket error.
            let mut healthy = true;
            let mut discard = [0u8; 1];
            for _ in 0..16 {
                match sock.try_recv(&mut discard) {
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        healthy = false;
                        break;
                    }
                }
            }
            if healthy {
                (sock, uses)
            } else {
                (bind_forward_udp(addr).await?, 0)
            }
        }
        None => (bind_forward_udp(addr).await?, 0),
    };
    if let Err(err) = sock.send(raw).await {
        if uses > 0 {
            sock = bind_forward_udp(addr).await?;
            uses = 0;
            sock.send(raw).await?;
        } else {
            return Err(err.into());
        }
    }
    let response = timeout(Duration::from_secs(3), async {
        loop {
            sock.readable().await?;
            let matched = {
                let mut buf = PooledUdpBuf::take();
                let mut found = None;
                loop {
                    match sock.try_recv(&mut buf) {
                        Ok(n) => {
                            if n >= 12
                                && u16::from_be_bytes([buf[0], buf[1]]) == expected_id
                                && (buf[2] & 0x80) != 0
                            {
                                found = Some(buf[..n].to_vec());
                                break;
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => return Err(anyhow::Error::from(err)),
                    }
                }
                found
            };
            if let Some(resp) = matched {
                return Ok::<_, anyhow::Error>(resp);
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("forwarded DNS query timed out"))??;
    FORWARD_UDP_POOL.put(addr, sock, uses.saturating_add(1));
    Ok(response)
}

struct FastQuery {
    id: u16,
    rd: bool,
    qtype: u16,
    q_end: usize,
    name_buf: [u8; 256],
    name_len: usize,
}

fn parse_fast_query(raw: &[u8]) -> Option<FastQuery> {
    if raw.len() < 17 {
        return None;
    }
    // Standard query: QR == 0, OPCODE == 0, TC == 0.
    if (raw[2] & 0xFA) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    let ancount = u16::from_be_bytes([raw[6], raw[7]]);
    let nscount = u16::from_be_bytes([raw[8], raw[9]]);
    let arcount = u16::from_be_bytes([raw[10], raw[11]]);
    if qdcount != 1 || ancount != 0 || nscount != 0 || arcount > 1 {
        return None;
    }

    let mut pos = 12usize;
    let mut name_buf = [0u8; 256];
    let mut name_len = 0usize;

    loop {
        let label_len = usize::from(*raw.get(pos)?);
        pos += 1;
        if label_len == 0 {
            break;
        }
        // Reject compression pointers (>= 0xC0) or reserved label types (> 63).
        if label_len > 63 {
            return None;
        }
        let label = raw.get(pos..pos + label_len)?;
        if name_len > 0 {
            if name_len >= name_buf.len() {
                return None;
            }
            name_buf[name_len] = b'.';
            name_len += 1;
        }
        if name_len + label_len > name_buf.len() {
            return None;
        }
        for &b in label {
            if b == b'.' || b < 0x21 || b > 0x7E {
                return None;
            }
            name_buf[name_len] = b.to_ascii_lowercase();
            name_len += 1;
        }
        pos += label_len;
    }

    if name_len == 0 || pos + 4 > raw.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
    let qclass = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]);
    if qclass != 1 {
        return None;
    }
    let q_end = pos + 4;

    if arcount == 0 {
        if q_end != raw.len() {
            return None;
        }
    } else {
        // Validate standard EDNS0 OPT record (root name 0x00, type 41).
        if q_end + 11 > raw.len()
            || raw[q_end] != 0
            || u16::from_be_bytes([raw[q_end + 1], raw[q_end + 2]]) != 41
        {
            return None;
        }
        let rdlen = usize::from(u16::from_be_bytes([raw[q_end + 9], raw[q_end + 10]]));
        if q_end + 11 + rdlen != raw.len() {
            return None;
        }
    }

    Some(FastQuery {
        id: u16::from_be_bytes([raw[0], raw[1]]),
        rd: (raw[2] & 0x01) != 0,
        qtype,
        q_end,
        name_buf,
        name_len,
    })
}

fn build_fast_empty_response(raw: &[u8], fq: &FastQuery, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(fq.q_end);
    out.extend_from_slice(&fq.id.to_be_bytes());
    out.push(0x80 | if fq.rd { 0x01 } else { 0x00 });
    out.push(0x80 | (rcode & 0x0F));
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&raw[12..fq.q_end]);
    out
}

/// Handles a single raw DNS wire query for Xray's `dns` outbound (`protocol: "dns"`).
pub async fn handle_dns_packet(
    raw: &[u8],
    outbound: &crate::egress::DnsOutbound,
    resolver: Option<&Arc<Resolver>>,
) -> Result<Option<Vec<u8>>> {
    if let Some(fq) = parse_fast_query(raw) {
        if outbound.blocks_type(fq.qtype) {
            return Ok(Some(build_fast_empty_response(raw, &fq, 5)));
        }
        if fq.qtype != 1 && fq.qtype != 28 {
            return match outbound.non_ip_query.as_str() {
                "drop" => Ok(None),
                "reject" => Ok(Some(build_fast_empty_response(raw, &fq, 5))),
                _ => {
                    if let Some(addr) = outbound.forward_addr() {
                        let id = fq.id;
                        drop(fq);
                        return Ok(Some(forward_dns_udp(addr, raw, id).await?));
                    }
                    Ok(Some(build_fast_empty_response(raw, &fq, 0)))
                }
            };
        }
        let domain = std::str::from_utf8(&fq.name_buf[..fq.name_len])
            .expect("fast DNS QNAME parser validates ASCII bytes");
        let family = if fq.qtype == 1 {
            QueryFamily::V4Only
        } else {
            QueryFamily::V6Only
        };
        let mut rcode: u8 = 0;
        let resolved: Arc<[IpAddr]> = if let Some(resolver) = resolver {
            match resolver
                .lookup_shared_family(
                    domain,
                    family,
                    true,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default()),
                )
                .await
            {
                Ok(ips) => ips,
                Err(error) => {
                    if let Some(DnsRcode(code)) = error.downcast_ref::<DnsRcode>() {
                        rcode = rcode_u8(*code);
                    }
                    empty_ips()
                }
            }
        } else {
            dns_packet_system_cache()
                .resolve(domain, SYSTEM_LOOKUP_TIMEOUT)
                .await
                .unwrap_or_else(|_| empty_ips())
        };
        let rr_size = if fq.qtype == 1 { 16 } else { 28 };
        let matched_count = resolved
            .iter()
            .filter(|ip| matches!((fq.qtype, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))))
            .count()
            .min(usize::from(u16::MAX));
        let mut out = Vec::with_capacity(fq.q_end + matched_count * rr_size);
        out.extend_from_slice(&fq.id.to_be_bytes());
        out.push(0x80 | if fq.rd { 0x01 } else { 0x00 });
        out.push(0x80 | (rcode & 0x0F));
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(matched_count as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&raw[12..fq.q_end]);
        let mut written = 0usize;
        for &ip in resolved.iter() {
            if written >= matched_count {
                break;
            }
            match (fq.qtype, ip) {
                (1, IpAddr::V4(v4)) => {
                    out.extend_from_slice(&[
                        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                    ]);
                    out.extend_from_slice(&v4.octets());
                    written += 1;
                }
                (28, IpAddr::V6(v6)) => {
                    out.extend_from_slice(&[
                        0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10,
                    ]);
                    out.extend_from_slice(&v6.octets());
                    written += 1;
                }
                _ => {}
            }
        }
        return Ok(Some(out));
    }

    let request = Message::from_vec(raw)?;
    let Some(query) = request.queries.first().cloned() else {
        return Ok(None);
    };
    let qtype = query.query_type();
    if outbound.blocks_type(u16::from(qtype)) {
        let mut resp = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
        resp.metadata.recursion_desired = request.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.response_code = ResponseCode::Refused;
        resp.add_query(query);
        return Ok(Some(resp.to_vec()?));
    }
    let is_ip_query = matches!(qtype, RecordType::A | RecordType::AAAA);
    if !is_ip_query {
        match outbound.non_ip_query.as_str() {
            "drop" => return Ok(None),
            "reject" => {
                let mut resp =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = request.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::Refused;
                resp.add_query(query);
                return Ok(Some(resp.to_vec()?));
            }
            _ => {
                if let Some(addr) = outbound.forward_addr() {
                    return Ok(Some(forward_dns_udp(addr, raw, request.metadata.id).await?));
                }
                let mut resp =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = request.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(query);
                return Ok(Some(resp.to_vec()?));
            }
        }
    }
    let domain = query.name().to_utf8();
    let domain = domain.trim_end_matches('.');
    let family = if qtype == RecordType::A {
        QueryFamily::V4Only
    } else {
        QueryFamily::V6Only
    };
    let mut rcode = ResponseCode::NoError;
    let resolved: Arc<[IpAddr]> = if let Some(resolver) = resolver {
        match resolver
            .lookup_shared_family(
                domain,
                family,
                true,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await
        {
            Ok(ips) => ips,
            Err(error) => {
                // Hosts `#<rcode>` rules answer with that RCODE; other failures stay an empty NOERROR.
                if let Some(DnsRcode(code)) = error.downcast_ref::<DnsRcode>() {
                    rcode = rcode_from_u16(*code);
                }
                empty_ips()
            }
        }
    } else {
        dns_packet_system_cache()
            .resolve(domain, SYSTEM_LOOKUP_TIMEOUT)
            .await
            .unwrap_or_else(|_| empty_ips())
    };
    let mut resp = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = request.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = rcode;
    resp.add_query(query.clone());
    let name = query.name().clone();
    for &ip in resolved.iter() {
        match (qtype, ip) {
            (RecordType::A, IpAddr::V4(v4)) => {
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    name.clone(),
                    60,
                    RData::A(hickory_proto::rr::rdata::A(v4)),
                ));
            }
            (RecordType::AAAA, IpAddr::V6(v6)) => {
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    name.clone(),
                    60,
                    RData::AAAA(hickory_proto::rr::rdata::AAAA(v6)),
                ));
            }
            _ => {}
        }
    }
    Ok(Some(resp.to_vec()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Arc<[IpAddr]> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn answer_cache_is_bounded_and_evicts_the_soonest_expiry() {
        let cache = AnswerCache::new(CACHE_SHARDS * 2, Some(Duration::ZERO));
        for n in 0..1000 {
            cache.insert(
                &format!("n{n}.test"),
                ips(&["192.0.2.1"]),
                Duration::from_secs(60 + n),
            );
        }
        assert!(cache.len() <= CACHE_SHARDS * 2);
        // The newest names (longest TTL) are the ones kept.
        assert!(cache.get("n999.test").is_some());
        assert!(cache.get("n0.test").is_none());
        // A refresh replaces the answer in place.
        cache.insert("n999.test", ips(&["192.0.2.2"]), Duration::from_secs(1));
        assert_eq!(&*cache.get("n999.test").unwrap().ips, &*ips(&["192.0.2.2"]));
        cache.clear();
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn answer_cache_insert_fresh_preserves_original_expiry() {
        let cache = AnswerCache::new(CACHE_SHARDS, Some(Duration::ZERO));
        let answer = ips(&["192.0.2.1"]);
        let received = Instant::now() - Duration::from_millis(1350);
        for ttl in [0, 1] {
            cache.insert_fresh("late.test", &answer, received + Duration::from_secs(ttl));
            assert!(cache.get("late.test").is_none());
        }
        let expires = received + Duration::from_secs(60);
        cache.insert_fresh("fresh.test", &answer, expires);
        assert_eq!(cache.get("fresh.test").unwrap().expires, expires);
    }

    #[test]
    fn answer_cache_drops_expired_answers_first() {
        let cache = AnswerCache::new(CACHE_SHARDS, Some(Duration::ZERO));
        // Fill one shard's slot with an expired answer, then a fresh name in the same shard.
        let mut names = (0..).map(|n| format!("e{n}.test"));
        let first = names.next().unwrap();
        cache.insert(&first, ips(&["192.0.2.1"]), Duration::ZERO);
        let shard = |name: &str| std::ptr::from_ref(cache.shard(name));
        let same = names.find(|name| shard(name) == shard(&first)).unwrap();
        cache.insert(&same, ips(&["192.0.2.3"]), Duration::from_secs(60));
        assert!(cache.get(&first).is_none());
        assert!(cache.get(&same).is_some());
    }

    #[test]
    fn system_cache_keeps_answers_briefly_and_failures_shorter() {
        let cache = SystemCache::default();
        assert!(cache.get("a.test").is_none());
        let answer: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(); 3];
        cache.insert("A.Test", Some(&answer));
        // Case-insensitive, deduplicated.
        assert_eq!(&*cache.get("a.test").unwrap(), &*ips(&["192.0.2.1"]));
        cache.insert("dead.test", None);
        assert!(cache.get("dead.test").unwrap().is_empty());
        assert!(SYSTEM_NEGATIVE_TTL < SYSTEM_POSITIVE_TTL);
        assert!(SYSTEM_POSITIVE_TTL <= Duration::from_secs(30));
        // `name.` is not `name` to the system resolver (search domains).
        assert!(cache.get("a.test.").is_none());
        cache.clear();
        assert!(cache.get("a.test").is_none());
    }

    #[test]
    fn system_cache_is_bounded() {
        let cache = SystemCache::default();
        let answer: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap()];
        for n in 0..(SYSTEM_CACHE_LIMIT * 3) {
            cache.insert(&format!("r{n}.test"), Some(&answer));
        }
        assert!(cache.cache.len() <= SYSTEM_CACHE_LIMIT + CACHE_SHARDS);
    }

    #[tokio::test]
    async fn system_cache_resolve_deduplicates_and_caches() {
        let cache = SystemCache::default();
        let (a, b) = tokio::join!(
            cache.resolve("localhost", SYSTEM_LOOKUP_TIMEOUT),
            cache.resolve("LOCALHOST", SYSTEM_LOOKUP_TIMEOUT),
        );
        let a = a.expect("localhost should resolve");
        let b = b.expect("LOCALHOST should resolve");
        assert!(!a.is_empty());
        assert_eq!(&*a, &*b);
        // Cached negative entry returns error without hitting system resolver.
        cache.insert("cached-dead.invalid", None);
        assert!(
            cache
                .resolve("cached-dead.invalid", SYSTEM_LOOKUP_TIMEOUT)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn handle_dns_packet_fast_path_handles_https_non_ip_queries() -> Result<()> {
        let mut msg = Message::new(0x1234, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(
            Name::from_ascii("example.com.")?,
            RecordType::HTTPS,
        ));
        let raw = msg.to_vec()?;
        assert!(parse_fast_query(&raw).is_some());

        let drop_out = crate::egress::DnsOutbound {
            non_ip_query: "drop".into(),
            ..Default::default()
        };
        assert!(handle_dns_packet(&raw, &drop_out, None).await?.is_none());

        let reject_out = crate::egress::DnsOutbound {
            non_ip_query: "reject".into(),
            ..Default::default()
        };
        let rejected = handle_dns_packet(&raw, &reject_out, None)
            .await?
            .expect("reject must return REFUSED");
        let parsed_reject = Message::from_vec(&rejected)?;
        assert_eq!(parsed_reject.metadata.id, 0x1234);
        assert_eq!(parsed_reject.metadata.response_code, ResponseCode::Refused);
        assert_eq!(parsed_reject.queries.len(), 1);
        assert_eq!(parsed_reject.queries[0].query_type(), RecordType::HTTPS);

        let skip_no_forward = crate::egress::DnsOutbound {
            non_ip_query: "skip".into(),
            ..Default::default()
        };
        let skipped = handle_dns_packet(&raw, &skip_no_forward, None)
            .await?
            .expect("skip without forward addr returns empty NOERROR");
        let parsed_skip = Message::from_vec(&skipped)?;
        assert_eq!(parsed_skip.metadata.response_code, ResponseCode::NoError);
        assert!(parsed_skip.answers.is_empty());

        // Forwarded non-IP query reuses pooled UDP socket across sequential queries.
        let upstream = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let server = tokio::spawn(async move {
            let mut ports = Vec::new();
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, peer) = upstream.recv_from(&mut buf).await?;
                ports.push(peer.port());
                let req = Message::from_vec(&buf[..n])?;
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.add_query(req.queries[0].clone());
                upstream.send_to(&resp.to_vec()?, peer).await?;
            }
            Ok::<_, anyhow::Error>(ports)
        });
        let forward_out = crate::egress::DnsOutbound {
            address: Some(upstream_addr.ip()),
            port: upstream_addr.port(),
            non_ip_query: "skip".into(),
            ..Default::default()
        };
        let r1 = handle_dns_packet(&raw, &forward_out, None).await?.unwrap();
        let r2 = handle_dns_packet(&raw, &forward_out, None).await?.unwrap();
        assert_eq!(Message::from_vec(&r1)?.metadata.id, 0x1234);
        assert_eq!(Message::from_vec(&r2)?.metadata.id, 0x1234);
        let ports = server.await??;
        assert_eq!(ports[0], ports[1], "forwarded UDP socket should be pooled");
        Ok(())
    }
    use hickory_proto::rr::{Record, rdata::A};
    use tokio::net::UdpSocket;

    #[test]
    fn parses_remnawave_doh_object_server() -> Result<()> {
        let config: Config = serde_json::from_str(
            r#"{"servers":[{"address":"https://dns.google/dns-query","skipFallback":false}],"queryStrategy":"UseIPv4"}"#,
        )?;
        assert_eq!(config.servers.len(), 1);
        let ServerConfig::WithDomains(server) = &config.servers[0] else {
            bail!("expected object DNS server");
        };
        assert_eq!(server.address, "https://dns.google/dns-query");
        assert!(!server.skip_fallback);
        assert!(matches!(config.query_strategy, Strategy::UseIPv4));
        Ok(())
    }

    #[test]
    fn parses_doh_url_without_downgrade() -> Result<()> {
        let upstream = HttpsUpstream::parse("https://dns.google/dns-query", None, false)?;
        assert_eq!(upstream.tls.host, "dns.google");
        assert_eq!(upstream.tls.port, 443);
        assert!(!upstream.local);
        assert_eq!(upstream.uri.path(), "/dns-query");
        assert!(HttpsUpstream::parse("http://dns.google/dns-query", None, false).is_err());
        assert!(
            HttpsUpstream::parse("https://dns.google/dns-query?secret=1", None, false).is_err()
        );
        Ok(())
    }
    use std::net::Ipv4Addr;

    #[test]
    fn dot_endpoint_preserves_identity_and_selects_the_port() -> Result<()> {
        let endpoint = TlsUpstream::parse("DNS.Quad9.Net.", None, false)?;
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port),
            ("dns.quad9.net", 853)
        );
        assert!(!endpoint.local);
        let endpoint = TlsUpstream::parse("[2620:fe::fe]:8853", None, false)?;
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port),
            ("2620:fe::fe", 8853)
        );
        assert!(TlsUpstream::parse("dns.quad9.net:853", Some(8853), false).is_err());
        assert!(TlsUpstream::parse("dns.quad9.net:0", None, false).is_err());
        assert!(TlsUpstream::parse("dns.quad9.net/dns-query", None, false).is_err());
        Ok(())
    }

    async fn reply_once(socket: UdpSocket, ip: Ipv4Addr) -> Result<()> {
        let mut bytes = [0; 512];
        let (size, peer) = socket.recv_from(&mut bytes).await?;
        let mut reply = Message::from_vec(&bytes[..size])?;
        let question = &reply.queries[0];
        assert_eq!(question.query_type(), RecordType::A);
        let answer = Record::from_rdata(question.name().clone(), 60, RData::A(A(ip)));
        reply.metadata.message_type = MessageType::Response;
        reply.add_answer(answer);
        socket.send_to(&reply.to_vec()?, peer).await?;
        Ok(())
    }

    #[tokio::test]
    async fn parallel_fakedns_only_allocates_when_fallback_wins() -> Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let mut resolver = Resolver::compile(
            serde_json::from_value(serde_json::json!({
                "queryStrategy":"UseIPv4", "enableParallelQuery":true,
                "servers":[{"address":"127.0.0.1", "port":socket.local_addr()?.port(), "tag":"real"}, "fakedns"]
            }))?,
            &mut Geodata::default(),
        )?;
        let pool = Arc::new(crate::fakedns::FakeDns::compile(vec![
            crate::fakedns::PoolConfig {
                ip_pool: "198.18.0.0/15".into(),
                pool_size: 1,
            },
        ])?);
        resolver.set_fakedns(pool.clone());
        let ip = pool.resolve("kept.test", true, false)[0];
        let real = Ipv4Addr::new(192, 0, 2, 1);
        let lookup = resolver.lookup_with(
            "real.test",
            false,
            true,
            |_, _| Some(Default::default()),
            |_, _| None,
        );
        let (answer, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(lookup, reply_once(socket, real))
        })
        .await??;
        assert_eq!(answer, [IpAddr::V4(real)]);
        assert_eq!(pool.lookup(ip).as_deref(), Some("kept.test"));
        assert!(
            resolver
                .lookup("internal.test", false, |_, _| None, |_, _| None)
                .await
                .is_err()
        );
        assert_eq!(pool.lookup(ip).as_deref(), Some("kept.test"));
        let fallback = resolver
            .lookup_with("fallback.test", false, true, |_, _| None, |_, _| None)
            .await?;
        assert_eq!(pool.lookup(fallback[0]).as_deref(), Some("fallback.test"));
        Ok(())
    }

    #[tokio::test]
    async fn buffered_real_answer_does_not_overtake_fake_in_same_fallback_group() -> Result<()> {
        let primary = UdpSocket::bind("127.0.0.1:0").await?;
        let real = UdpSocket::bind("127.0.0.1:0").await?;
        let resolver = Resolver::compile(
            serde_json::from_value(serde_json::json!({
                "queryStrategy":"UseIPv4", "enableParallelQuery":true,
                "servers":[
                    {"address":"127.0.0.1", "port":primary.local_addr()?.port(), "tag":"primary", "timeoutMs":250},
                    "fakedns", {"address":"127.0.0.1", "port":real.local_addr()?.port()}
                ]
            }))?,
            &mut Geodata::default(),
        )?;
        let lookup = resolver.lookup_with(
            "mixed.test",
            false,
            true,
            |_, _| Some(Default::default()),
            |_, _| None,
        );
        let (ips, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(lookup, reply_once(real, Ipv4Addr::new(192, 0, 2, 1)))
        })
        .await??;
        assert_eq!(
            resolver.fakedns().unwrap().lookup(ips[0]).as_deref(),
            Some("mixed.test")
        );
        Ok(())
    }

    #[tokio::test]
    async fn parallel_priority_waits_for_the_first_group_and_only_caches_the_winner() -> Result<()>
    {
        for fail_first in [false, true] {
            let mut servers = Vec::new();
            let mut sockets = Vec::new();
            for tag in ["A", "B", "a"] {
                let socket = UdpSocket::bind("127.0.0.1:0").await?;
                servers.push(
                    serde_json::json!({"address":"127.0.0.1", "port":socket.local_addr()?.port(),
                    "tag":tag, "timeoutMs":300}),
                );
                sockets.push(socket);
            }
            let resolver = Resolver::compile(
                serde_json::from_value(serde_json::json!({
                    "queryStrategy":"UseIPv4","enableParallelQuery":true,"servers":servers
                }))?,
                &mut Geodata::default(),
            )?;
            let a = sockets.remove(0);
            let b = sockets.remove(0);
            let last = sockets.remove(0);
            let first_ip = Ipv4Addr::new(192, 0, 2, 1);
            let second_ip = Ipv4Addr::new(192, 0, 2, 2);
            let serve = async {
                // All requests must already be in flight, not serial fallback.
                reply_once(last, Ipv4Addr::new(192, 0, 2, 3)).await?;
                reply_once(b, second_ip).await?;
                tokio::time::sleep(Duration::from_millis(40)).await;
                if !fail_first {
                    reply_once(a, first_ip).await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let lookup = || {
                resolver.lookup(
                    "priority.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default()),
                )
            };
            let (ips, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::try_join!(lookup(), serve)
            })
            .await??;
            let expected = [IpAddr::V4(if fail_first { second_ip } else { first_ip })];
            assert_eq!(ips, expected);
            assert_eq!(lookup().await?, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn matched_resolver_precedes_fallback_and_caches_ipv4() -> Result<()> {
        let fallback = UdpSocket::bind("127.0.0.1:0").await?;
        let matched = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream = |socket: &UdpSocket, domains| -> Result<ServerConfig> {
            Ok(ServerConfig::WithDomains(ServerObject {
                address: "127.0.0.1".into(),
                port: Some(socket.local_addr()?.port()),
                domains,
                ..Default::default()
            }))
        };
        let resolver = Resolver::compile(
            Config {
                servers: vec![
                    upstream(&fallback, vec![])?,
                    upstream(&matched, vec!["domain:ru".into()])?,
                ],
                tag: "dns_inbound".into(),
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        let fallback_ip = Ipv4Addr::new(1, 2, 3, 4);
        let matched_ip = Ipv4Addr::new(4, 3, 2, 1);
        let fallback = tokio::spawn(reply_once(fallback, fallback_ip));
        let matched = tokio::spawn(reply_once(matched, matched_ip));
        let lookup = |name| {
            resolver.lookup(
                name,
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
        };
        assert_eq!(lookup("example.ru").await?, [IpAddr::V4(matched_ip)]);
        assert_eq!(lookup("EXAMPLE.RU.").await?, [IpAddr::V4(matched_ip)]);
        assert_eq!(lookup("example.com").await?, [IpAddr::V4(fallback_ip)]);
        fallback.await??;
        matched.await??;
        Ok(())
    }

    #[test]
    fn answer_cache_l1_tls_isolates_instances_and_invalidates_on_update_evict_clear() {
        assert_eq!(std::mem::align_of::<CachePadded<u8>>(), 128);
        assert_eq!(std::mem::align_of::<CachePadded<AnswerShardSlot>>(), 128);
        assert_eq!(std::mem::align_of::<CachePadded<SingleflightShard>>(), 128);

        let c1 = AnswerCache::new(CACHE_SHARDS * 2, Some(Duration::ZERO));
        let c2 = AnswerCache::new(CACHE_SHARDS * 2, Some(Duration::ZERO));
        c1.insert("same.test", ips(&["192.0.2.1"]), Duration::from_secs(60));
        c2.insert("same.test", ips(&["192.0.2.2"]), Duration::from_secs(60));

        // Repeated lookups hit TLS and never cross-contaminate across cache instances.
        for _ in 0..4 {
            assert_eq!(&*c1.get("same.test").unwrap().ips, &*ips(&["192.0.2.1"]));
            assert_eq!(&*c2.get("same.test").unwrap().ips, &*ips(&["192.0.2.2"]));
        }

        // Overwrite must bump generation and invalidate warm TLS entries immediately.
        c1.insert("same.test", ips(&["192.0.2.3"]), Duration::from_secs(60));
        assert_eq!(&*c1.get("same.test").unwrap().ips, &*ips(&["192.0.2.3"]));
        assert_eq!(&*c2.get("same.test").unwrap().ips, &*ips(&["192.0.2.2"]));

        // Clear must invalidate `c1` TLS entries while leaving `c2` intact.
        c1.clear();
        assert!(c1.get("same.test").is_none());
        assert_eq!(&*c2.get("same.test").unwrap().ips, &*ips(&["192.0.2.2"]));

        // Eviction in a 1-entry-per-shard cache must invalidate a warm TLS hit.
        let tiny = AnswerCache::new(CACHE_SHARDS, Some(Duration::ZERO));
        let mut names = (0..).map(|n| format!("ev{n}.test"));
        let k1 = names.next().unwrap();
        tiny.insert(&k1, ips(&["198.51.100.1"]), Duration::from_secs(60));
        assert_eq!(&*tiny.get(&k1).unwrap().ips, &*ips(&["198.51.100.1"]));
        let target_shard = fast_shard_index(&k1);
        let k2 = names.find(|n| fast_shard_index(n) == target_shard).unwrap();
        tiny.insert(&k2, ips(&["198.51.100.2"]), Duration::from_secs(120));
        assert!(tiny.get(&k1).is_none());
        assert_eq!(&*tiny.get(&k2).unwrap().ips, &*ips(&["198.51.100.2"]));

        // Expired entries remain observable via shard fallback for serve-stale (`grace = None`).
        let stale = AnswerCache::new(CACHE_SHARDS * 2, None);
        stale.insert("stale.test", ips(&["203.0.113.1"]), Duration::ZERO);
        assert_eq!(
            &*stale.get("stale.test").unwrap().ips,
            &*ips(&["203.0.113.1"])
        );
    }

    #[test]
    fn fast_wire_encoder_matches_hickory_proto() -> Result<()> {
        let cases = [
            (0x1234u16, "example.com", DNS_TYPE_A, RecordType::A),
            (
                0x0000u16,
                "ipv6.example.org",
                DNS_TYPE_AAAA,
                RecordType::AAAA,
            ),
            (0xabcd, "sub.domain-1.test_2.org", DNS_TYPE_A, RecordType::A),
            (0x4242, "localhost", DNS_TYPE_A, RecordType::A),
            (0x7777, "Example.COM", DNS_TYPE_AAAA, RecordType::AAAA),
            (0x9999, "trailing.dot.test.", DNS_TYPE_A, RecordType::A),
        ];
        for (id, domain, qtype_u16, rtype) in cases {
            let (buf, len) = encode_fast_query_wire(id, domain, qtype_u16)
                .unwrap_or_else(|| panic!("expected fast encode for {domain}"));
            let fqdn = if domain.ends_with('.') {
                domain.to_string()
            } else {
                format!("{domain}.")
            };
            let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
            msg.metadata.recursion_desired = true;
            msg.add_query(Query::query(Name::from_ascii(&fqdn)?, rtype));
            assert_eq!(&buf[..len], msg.to_vec()?.as_slice(), "domain={domain}");
        }

        // Invalid names / non-A/AAAA types cleanly decline fast encoding.
        assert!(encode_fast_query_wire(1, "", DNS_TYPE_A).is_none());
        assert!(encode_fast_query_wire(1, ".", DNS_TYPE_A).is_none());
        assert!(encode_fast_query_wire(1, "a..b.test", DNS_TYPE_A).is_none());
        assert!(encode_fast_query_wire(1, ".leading.test", DNS_TYPE_A).is_none());
        assert!(
            encode_fast_query_wire(1, &format!("{}.test", "a".repeat(64)), DNS_TYPE_A).is_none()
        );
        assert!(encode_fast_query_wire(1, "example.com", DNS_TYPE_CNAME).is_none());
        assert!(encode_fast_query_wire(1, "example.com", 65).is_none());
        assert!(encode_fast_query_wire(1, "bad space.test", DNS_TYPE_A).is_none());
        assert!(encode_fast_query_wire(1, "esc\\032ape.test", DNS_TYPE_A).is_none());
        Ok(())
    }

    #[test]
    fn fast_wire_parser_matches_hickory_proto_across_cases() -> Result<()> {
        use hickory_proto::rr::rdata::{AAAA, CNAME};

        let make_qname_lower = |domain: &str, qtype: u16| -> Vec<u8> {
            let (buf, len) =
                encode_fast_query_wire(0, &domain.to_ascii_lowercase(), qtype).unwrap();
            buf[12..len - 4].to_vec()
        };

        // 1. Multiple A records with distinct TTLs.
        {
            let id = 0x1111;
            let qname = Name::from_ascii("a.example.com.")?;
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            msg.metadata.recursion_desired = true;
            msg.metadata.recursion_available = true;
            msg.add_query(Query::query(qname.clone(), RecordType::A));
            msg.add_answer(Record::from_rdata(
                qname.clone(),
                120,
                RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
            ));
            msg.add_answer(Record::from_rdata(
                qname,
                45,
                RData::A(A(Ipv4Addr::new(93, 184, 216, 35))),
            ));
            let raw = msg.to_vec()?;
            let expected_msg = Message::from_vec(&raw)?;
            assert_eq!(expected_msg.answers.len(), 2);
            let qwire = make_qname_lower("a.example.com", DNS_TYPE_A);
            assert_eq!(
                parse_fast_reply(&raw, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Parsed(FastReply::Answer {
                    ips: vec![
                        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)),
                    ],
                    ttl: 45,
                    next_cname: None,
                })
            );
        }

        // 2. AAAA records.
        {
            let id = 0x2222;
            let qname = Name::from_ascii("v6.example.com.")?;
            let ip6: Ipv6Addr = "2001:db8::1".parse()?;
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            msg.add_query(Query::query(qname.clone(), RecordType::AAAA));
            msg.add_answer(Record::from_rdata(qname, 300, RData::AAAA(AAAA(ip6))));
            let raw = msg.to_vec()?;
            let qwire = make_qname_lower("v6.example.com", DNS_TYPE_AAAA);
            assert_eq!(
                parse_fast_reply(&raw, id, &qwire, DNS_TYPE_AAAA),
                FastParseStatus::Parsed(FastReply::Answer {
                    ips: vec![IpAddr::V6(ip6)],
                    ttl: 300,
                    next_cname: None,
                })
            );
        }

        // 3. Out-of-order multi-hop CNAME + A chain with min TTL across CNAME and A.
        {
            let id = 0x3333;
            let qname = Name::from_ascii("www.example.com.")?;
            let hop1 = Name::from_ascii("edge.cdn.example.")?;
            let hop2 = Name::from_ascii("origin.cdn.example.")?;
            let ip = Ipv4Addr::new(203, 0, 113, 9);
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            msg.add_query(Query::query(qname.clone(), RecordType::A));
            // Intentionally put final A before CNAMEs to verify out-of-order resolution.
            msg.add_answer(Record::from_rdata(hop2.clone(), 90, RData::A(A(ip))));
            msg.add_answer(Record::from_rdata(
                hop1.clone(),
                25,
                RData::CNAME(CNAME(hop2)),
            ));
            msg.add_answer(Record::from_rdata(qname, 60, RData::CNAME(CNAME(hop1))));
            let raw = msg.to_vec()?;
            let qwire = make_qname_lower("www.example.com", DNS_TYPE_A);
            assert_eq!(
                parse_fast_reply(&raw, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Parsed(FastReply::Answer {
                    ips: vec![IpAddr::V4(ip)],
                    ttl: 25,
                    next_cname: None,
                })
            );
        }

        // 4. Unresolved CNAME-only answer returns `next_cname` and preserves min TTL.
        {
            let id = 0x3334;
            let qname = Name::from_ascii("alias.example.com.")?;
            let target = Name::from_ascii("Target.Other.Test.")?;
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            msg.add_query(Query::query(qname.clone(), RecordType::A));
            msg.add_answer(Record::from_rdata(qname, 37, RData::CNAME(CNAME(target))));
            let raw = msg.to_vec()?;
            let qwire = make_qname_lower("alias.example.com", DNS_TYPE_A);
            assert_eq!(
                parse_fast_reply(&raw, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Parsed(FastReply::Answer {
                    ips: Vec::new(),
                    ttl: 37,
                    next_cname: Some("target.other.test".into()),
                })
            );
        }

        // 5. Hand-crafted RFC 1035 compression pointers (CNAME target + A owner pointer).
        {
            let id = 0x4444u16;
            let mut pkt = Vec::new();
            // Header: ID, QR=1 RD=1 RA=1, QD=1, AN=2, NS=0, AR=0
            pkt.extend_from_slice(&id.to_be_bytes());
            pkt.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
            // Offset 12: Question `app.example.com.` (A, IN)
            // `app` at offset 12 (len 4), `example.com.` starts at offset 16 (0x10).
            pkt.extend_from_slice(b"\x03app\x07example\x03com\x00");
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            // Answer 1: owner = ptr(12) `app.example.com.`, CNAME, TTL=50,
            // target = `cdn` + ptr(16) -> `cdn.example.com.` (starts at rdata offset)
            pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01]);
            pkt.extend_from_slice(&50u32.to_be_bytes());
            pkt.extend_from_slice(&6u16.to_be_bytes()); // RDLEN = 4 (`\x03cdn`) + 2 (`0xC0 0x10`)
            let cname_target_offset = pkt.len() as u16;
            pkt.extend_from_slice(b"\x03cdn\xC0\x10");
            // Answer 2: owner = ptr(cname_target_offset), A, TTL=80, IP=198.51.100.77
            pkt.extend_from_slice(&(0xC000u16 | cname_target_offset).to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            pkt.extend_from_slice(&80u32.to_be_bytes());
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&[198, 51, 100, 77]);

            let hickory = Message::from_vec(&pkt)?;
            assert_eq!(hickory.answers.len(), 2);
            let qwire = make_qname_lower("app.example.com", DNS_TYPE_A);
            assert_eq!(
                parse_fast_reply(&pkt, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Parsed(FastReply::Answer {
                    ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))],
                    ttl: 50,
                    next_cname: None,
                })
            );
        }

        // 6. NXDOMAIN, SERVFAIL, NODATA, and Truncated (TC=1).
        for (rcode_enum, expected) in [
            (ResponseCode::NXDomain, FastReply::ErrorRcode(3)),
            (ResponseCode::ServFail, FastReply::ErrorRcode(2)),
            (
                ResponseCode::NoError,
                FastReply::Answer {
                    ips: Vec::new(),
                    ttl: 0,
                    next_cname: None,
                },
            ),
        ] {
            let id = 0x5555;
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            msg.metadata.response_code = rcode_enum;
            msg.add_query(Query::query(
                Name::from_ascii("status.example.")?,
                RecordType::A,
            ));
            let raw = msg.to_vec()?;
            let qwire = make_qname_lower("status.example", DNS_TYPE_A);
            assert_eq!(
                parse_fast_reply(&raw, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Parsed(expected)
            );
        }

        {
            let id = 0x6666;
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            msg.metadata.truncation = true;
            msg.add_query(Query::query(
                Name::from_ascii("big.example.")?,
                RecordType::A,
            ));
            let raw = msg.to_vec()?;
            let qwire = make_qname_lower("big.example", DNS_TYPE_A);
            assert_eq!(
                parse_fast_reply(&raw, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Parsed(FastReply::Truncated)
            );
        }

        // 7. Mismatch cases (wrong ID, QR=0, wrong QNAME, wrong QTYPE).
        {
            let id = 0x7777;
            let mut msg = Message::new(id, MessageType::Response, OpCode::Query);
            msg.add_query(Query::query(
                Name::from_ascii("right.example.")?,
                RecordType::A,
            ));
            let raw = msg.to_vec()?;
            let qwire = make_qname_lower("right.example", DNS_TYPE_A);
            let wrong_qwire = make_qname_lower("other.example", DNS_TYPE_A);
            assert_eq!(
                parse_fast_reply(&raw, id + 1, &qwire, DNS_TYPE_A),
                FastParseStatus::Mismatch
            );
            assert_eq!(
                parse_fast_reply(&raw, id, &wrong_qwire, DNS_TYPE_A),
                FastParseStatus::Mismatch
            );
            assert_eq!(
                parse_fast_reply(&raw, id, &qwire, DNS_TYPE_AAAA),
                FastParseStatus::Mismatch
            );
            // QR=0 (query packet instead of response).
            let mut qr0 = raw.clone();
            qr0[2] &= 0x7f;
            assert_eq!(
                parse_fast_reply(&qr0, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Mismatch
            );
            // Short packet (<12 bytes).
            assert_eq!(
                parse_fast_reply(&raw[..8], id, &qwire, DNS_TYPE_A),
                FastParseStatus::Mismatch
            );
        }

        // 8. Malformed packets (compression pointer cycles, truncated RDATA, bad RDLEN, bogus ANCOUNT).
        {
            let id = 0x8888u16;
            let qwire = make_qname_lower("mal.example", DNS_TYPE_A);

            // Self-referential pointer in Question at offset 12.
            let mut q_loop = vec![0x88, 0x88, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            q_loop.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
            assert_eq!(
                parse_fast_reply(&q_loop, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Fallback
            );
            assert!(Message::from_vec(&q_loop).is_err());

            // Valid question + 2-node pointer cycle in Answer section.
            let mut base = vec![0x88, 0x88, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
            base.extend_from_slice(&qwire);
            base.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            let ans_off = base.len() as u16;
            let mut a_cycle = base.clone();
            a_cycle.extend_from_slice(&(0xC000u16 | (ans_off + 2)).to_be_bytes());
            a_cycle.extend_from_slice(&(0xC000u16 | ans_off).to_be_bytes());
            a_cycle.extend_from_slice(&[0u8; 16]);
            assert_eq!(
                parse_fast_reply(&a_cycle, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Fallback
            );
            assert!(Message::from_vec(&a_cycle).is_err());

            // Truncated A RDATA (claims rdlen=4, only 2 bytes follow).
            let mut trunc_rr = base.clone();
            trunc_rr.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
            trunc_rr.extend_from_slice(&[1, 2]);
            assert_eq!(
                parse_fast_reply(&trunc_rr, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Fallback
            );
            assert!(Message::from_vec(&trunc_rr).is_err());

            // Bad A RDLEN (= 2 instead of 4).
            let mut bad_rdlen = base.clone();
            bad_rdlen.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 2]);
            bad_rdlen.extend_from_slice(&[1, 2]);
            assert_eq!(
                parse_fast_reply(&bad_rdlen, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Fallback
            );

            // Inflated ANCOUNT (= 50 in a tiny packet).
            let mut bogus_count = base;
            bogus_count[7] = 50;
            assert_eq!(
                parse_fast_reply(&bogus_count, id, &qwire, DNS_TYPE_A),
                FastParseStatus::Fallback
            );
            assert!(Message::from_vec(&bogus_count).is_err());
        }

        Ok(())
    }

    #[test]
    fn udp_scratch_pool_reuses_buffer_across_drops() {
        let first = PooledUdpBuf::take();
        assert_eq!(first.len(), UDP_SCRATCH_CAP);
        let first_ptr = first.as_ptr() as usize;
        drop(first);

        let second = PooledUdpBuf::take();
        assert_eq!(second.len(), UDP_SCRATCH_CAP);
        assert_eq!(second.as_ptr() as usize, first_ptr);
    }

    #[tokio::test]
    async fn handle_dns_packet_fallback_uses_system_cache() -> Result<()> {
        let (buf, len) = encode_fast_query_wire(0x4321, "localhost", DNS_TYPE_A).unwrap();
        let outbound = crate::egress::DnsOutbound::default();
        let raw_resp = handle_dns_packet(&buf[..len], &outbound, None)
            .await?
            .expect("expected DNS response for localhost");
        let parsed = Message::from_vec(&raw_resp)?;
        assert_eq!(parsed.metadata.id, 0x4321);
        assert_eq!(parsed.metadata.response_code, ResponseCode::NoError);
        assert!(
            dns_packet_system_cache().get("localhost").is_some(),
            "fallback lookup must populate DNS_PACKET_SYSTEM_CACHE"
        );
        Ok(())
    }

    #[test]
    fn answer_cache_generation_is_shard_local_and_skips_expired_overwrites() {
        let cache = AnswerCache::new(CACHE_SHARDS * 4, Some(Duration::ZERO));
        let mut names = (0..).map(|n| format!("sh{n}.test"));
        let a = names.next().unwrap();
        let shard_a = fast_shard_index(&a);
        let b = names.find(|n| fast_shard_index(n) != shard_a).unwrap();
        let shard_b = fast_shard_index(&b);

        cache.insert(&a, ips(&["192.0.2.1"]), Duration::from_secs(60));
        cache.insert(&b, ips(&["192.0.2.2"]), Duration::from_secs(60));
        let gen_a0 = cache.shards[shard_a].generation.load(Ordering::Acquire);
        let gen_b0 = cache.shards[shard_b].generation.load(Ordering::Acquire);

        // Overwriting a live entry in shard B bumps only shard B's generation.
        cache.insert(&b, ips(&["192.0.2.3"]), Duration::from_secs(60));
        assert_eq!(
            cache.shards[shard_a].generation.load(Ordering::Acquire),
            gen_a0
        );
        assert_eq!(
            cache.shards[shard_b].generation.load(Ordering::Acquire),
            gen_b0 + 1
        );

        // Overwriting an already-expired entry does not bump its shard's generation.
        let exp = names.find(|n| fast_shard_index(n) == shard_a).unwrap();
        cache.insert(&exp, ips(&["192.0.2.4"]), Duration::ZERO);
        let gen_a1 = cache.shards[shard_a].generation.load(Ordering::Acquire);
        cache.insert(&exp, ips(&["192.0.2.5"]), Duration::from_secs(60));
        assert_eq!(
            cache.shards[shard_a].generation.load(Ordering::Acquire),
            gen_a1
        );
        assert_eq!(&*cache.get_fresh(&exp).unwrap(), &*ips(&["192.0.2.5"]));
    }

    #[test]
    fn fast_wire_encoder_with_edns_client_subnet_matches_hickory_proto() -> Result<()> {
        let cases = [
            (
                "ecs-v4-24.example",
                DNS_TYPE_A,
                RecordType::A,
                ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24, 0),
            ),
            (
                "ecs-v4-32.example",
                DNS_TYPE_A,
                RecordType::A,
                ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 32, 0),
            ),
            (
                "ecs-v4-0.example",
                DNS_TYPE_A,
                RecordType::A,
                ClientSubnet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, 0),
            ),
            (
                "ecs-v6-56.example",
                DNS_TYPE_AAAA,
                RecordType::AAAA,
                ClientSubnet::new(IpAddr::V6("2001:db8:abcd:ef00::".parse()?), 56, 0),
            ),
            (
                "ecs-v6-128.example",
                DNS_TYPE_AAAA,
                RecordType::AAAA,
                ClientSubnet::new(IpAddr::V6("2001:db8::42".parse()?), 128, 0),
            ),
        ];
        for (domain, qtype_u16, rtype, subnet) in cases {
            let mut buf = [0u8; DNS_FAST_QUERY_BUF_LEN];
            let (len, qname_len) =
                encode_fast_query_into(&mut buf, 0x2468, domain, qtype_u16, Some(subnet))
                    .expect("expected fast ECS encoding");
            assert_eq!(qname_len, domain.len() + 2);
            let mut msg = Message::new(0x2468, MessageType::Query, OpCode::Query);
            msg.metadata.recursion_desired = true;
            msg.add_query(Query::query(Name::from_ascii(format!("{domain}."))?, rtype));
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
            msg.set_edns(edns);
            assert_eq!(&buf[..len], msg.to_vec()?.as_slice(), "domain={domain}");
        }

        // Non-byte-aligned prefix (/20) must zero trailing host bits per RFC 7871 §6.
        let unmasked = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 0xAB, 0xCD)), 20, 0);
        let mut buf = [0u8; DNS_FAST_QUERY_BUF_LEN];
        let (len, _) =
            encode_fast_query_into(&mut buf, 0x1111, "mask.test", DNS_TYPE_A, Some(unmasked))
                .expect("expected fast ECS encoding for /20");
        let parsed = Message::from_vec(&buf[..len])?;
        let parsed_subnet = parsed.edns.as_ref().and_then(|edns| {
            edns.options().as_ref().iter().find_map(|(_, opt)| {
                if let EdnsOption::Subnet(s) = opt {
                    Some(*s)
                } else {
                    None
                }
            })
        });
        assert_eq!(
            parsed_subnet,
            Some(ClientSubnet::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 0xA0, 0)),
                20,
                0,
            ))
        );
        Ok(())
    }

    #[tokio::test]
    async fn query_family_v6_only_skips_v4_and_preserves_host_rcode() -> Result<()> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let port = sock.local_addr()?.port();
        let seen_qtypes = Arc::new(Mutex::new(Vec::<RecordType>::new()));
        let seen_srv = Arc::clone(&seen_qtypes);
        let ip6: Ipv6Addr = "2001:db8::99".parse()?;
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = sock.recv_from(&mut buf).await?;
            let mut msg = Message::from_vec(&buf[..n])?;
            let q = msg.queries[0].clone();
            seen_srv.lock().unwrap().push(q.query_type());
            msg.metadata.message_type = MessageType::Response;
            if q.query_type() == RecordType::AAAA {
                msg.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::AAAA(hickory_proto::rr::rdata::AAAA(ip6)),
                ));
            }
            sock.send_to(&msg.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let resolver = Arc::new(Resolver::compile(
            serde_json::from_value(serde_json::json!({
                "queryStrategy": "UseIP",
                "hosts": {
                    "blocked.test": "#3"
                },
                "servers": [
                    { "address": "127.0.0.1", "port": port }
                ]
            }))?,
            &mut Geodata::default(),
        )?);

        // AAAA DNS packet sends ONLY an AAAA upstream query, never an A query.
        let (qbuf, qlen) = encode_fast_query_wire(0x9001, "v6only.test", DNS_TYPE_AAAA).unwrap();
        let outbound = crate::egress::DnsOutbound::default();
        let resp = handle_dns_packet(&qbuf[..qlen], &outbound, Some(&resolver))
            .await?
            .expect("expected AAAA response");
        let parsed = Message::from_vec(&resp)?;
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(*seen_qtypes.lock().unwrap(), vec![RecordType::AAAA]);
        srv.await??;

        // Cached V6Only answer is directly visible via lookup_cached_normalized.
        assert_eq!(
            resolver
                .lookup_cached_normalized("v6only.test", QueryFamily::V6Only)
                .as_deref(),
            Some(&[IpAddr::V6(ip6)][..])
        );
        // Host rule still returns None from lookup_cached_normalized so full path runs.
        assert!(
            resolver
                .lookup_cached_normalized("blocked.test", QueryFamily::V6Only)
                .is_none()
        );

        // Under Strategy::UseIPv4, AAAA query preserves `#3` host RCODE and short-circuits
        // non-host names without touching upstream.
        let v4_only_resolver = Arc::new(Resolver::compile(
            serde_json::from_value(serde_json::json!({
                "queryStrategy": "UseIPv4",
                "hosts": { "blocked.test": "#3" },
                "servers": [{ "address": "127.0.0.1", "port": 1, "timeoutMs": 50 }]
            }))?,
            &mut Geodata::default(),
        )?);
        let (b_buf, b_len) = encode_fast_query_wire(0x9002, "blocked.test", DNS_TYPE_AAAA).unwrap();
        let b_resp = handle_dns_packet(&b_buf[..b_len], &outbound, Some(&v4_only_resolver))
            .await?
            .expect("expected NXDOMAIN response");
        assert_eq!(
            Message::from_vec(&b_resp)?.metadata.response_code,
            ResponseCode::NXDomain
        );
        let (m_buf, m_len) = encode_fast_query_wire(0x9003, "miss.test", DNS_TYPE_AAAA).unwrap();
        let m_resp = handle_dns_packet(&m_buf[..m_len], &outbound, Some(&v4_only_resolver))
            .await?
            .expect("expected empty NOERROR response");
        let parsed_m = Message::from_vec(&m_resp)?;
        assert_eq!(parsed_m.metadata.response_code, ResponseCode::NoError);
        assert!(parsed_m.answers.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn trie_and_fallback_pattern_hosts_preserve_config_order() -> Result<()> {
        // Parse from raw JSON string so `HostMap` preserves key insertion order
        // (`serde_json::json!` sorts object keys in a `BTreeMap`).
        let resolver = Resolver::compile(
            serde_json::from_str(
                r#"{
                    "hosts": {
                        "domain:example.com": "1.1.1.1",
                        "keyword:sub": "2.2.2.2",
                        "full:a.sub.example.com": "3.3.3.3",
                        "domain:sub.example.com": ["4.4.4.4", "2001:db8::4"]
                    }
                }"#,
            )?,
            &mut Geodata::default(),
        )?;
        let ips = resolver
            .lookup(
                "a.sub.example.com",
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(
            ips,
            vec![
                "1.1.1.1".parse::<IpAddr>()?,
                "2.2.2.2".parse::<IpAddr>()?,
                "3.3.3.3".parse::<IpAddr>()?,
                "4.4.4.4".parse::<IpAddr>()?,
                "2001:db8::4".parse::<IpAddr>()?,
            ]
        );
        // Single-rule trie hit returns precomputed family slice with zero mismatch.
        let v6 = resolver
            .lookup_shared_family(
                "other.sub.example.com",
                QueryFamily::V6Only,
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(&*v6, &["2001:db8::4".parse::<IpAddr>()?]);
        Ok(())
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;

    fn asked(extra: serde_json::Value, name: &str) -> Vec<u16> {
        let mut config = serde_json::json!({"servers": [
            {"address": "192.0.2.1", "port": 1},
            {"address": "192.0.2.2", "port": 2, "domains": ["domain:ru"], "tag": "ru-dns"},
            {"address": "192.0.2.3", "port": 3, "skipFallback": true}]});
        config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let config = serde_json::from_value(config).unwrap();
        let resolver = Resolver::compile(config, &mut Geodata::default()).unwrap();
        resolver
            .order(|server| server.domains.matches(name))
            .iter()
            .map(|server| match &server.address {
                ServerAddress::Udp(upstream) => upstream.address.port(),
                _ => 0,
            })
            .collect()
    }

    #[test]
    fn fallback_switches_follow_xray() {
        let none = serde_json::json!({});
        assert_eq!(asked(none.clone(), "a.ru"), [2, 1]);
        assert_eq!(asked(none, "a.com"), [1, 2]);
        let matched = serde_json::json!({"disableFallbackIfMatch": true});
        assert_eq!(asked(matched.clone(), "a.ru"), [2]);
        assert_eq!(asked(matched, "a.com"), [1, 2]);
        assert_eq!(
            asked(serde_json::json!({"disableFallback": true}), "a.com"),
            [1]
        );
    }
}

#[cfg(test)]
mod pool_tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::rr::{RData, Record, rdata::A};
    use rustls::ServerConfig as RustlsServerConfig;
    use rustls::crypto::Identity;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;

    use super::*;

    fn test_tls_configs(
        alpn: Vec<&'static [u8]>,
    ) -> Result<(Arc<RustlsServerConfig>, Arc<ClientConfig>)> {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        let identity = Arc::new(Identity::from_cert_chain(vec![cert_der.clone()])?);
        let mut server = RustlsServerConfig::builder(provider.clone())
            .with_no_client_auth()
            .with_single_cert(identity, key_der)?;
        server.alpn_protocols = alpn.iter().copied().map(Into::into).collect();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der)?;
        let mut client = ClientConfig::builder(provider)
            .with_root_certificates(roots)
            .with_no_client_auth()?;
        client.alpn_protocols = alpn.iter().copied().map(Into::into).collect();
        Ok((Arc::new(server), Arc::new(client)))
    }

    fn dns_reply(request: &[u8], ip: Ipv4Addr) -> Result<Vec<u8>> {
        let mut message = Message::from_vec(request)?;
        let query = &message.queries[0];
        let answer = Record::from_rdata(query.name().clone(), 60, RData::A(A(ip)));
        message.metadata.message_type = MessageType::Response;
        message.add_answer(answer);
        Ok(message.to_vec()?)
    }

    #[tokio::test]
    async fn dot_reuses_pooled_tls_connection_across_queries() -> Result<()> {
        let (server_tls, client_tls) = test_tls_configs(Vec::new())?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let ip = Ipv4Addr::new(10, 20, 30, 40);

        let server_task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await?;
                accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = server_tls.clone();
                tokio::spawn(async move {
                    let mut stream =
                        TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    loop {
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        let mut req = vec![0u8; len];
                        stream.read_exact(&mut req).await?;
                        let resp = dns_reply(&req, ip)?;
                        stream.write_all(&(resp.len() as u16).to_be_bytes()).await?;
                        stream.write_all(&resp).await?;
                        stream.flush().await?;
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let config = Config {
            servers: vec![ServerConfig::Address(format!("tls://127.0.0.1:{port}"))],
            tag: "dns".into(),
            disable_cache: true,
            query_strategy: Strategy::UseIPv4,
            ..Default::default()
        };
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.tls = Some(client_tls);

        for name in ["a.test", "b.test", "c.test"] {
            assert_eq!(
                resolver
                    .lookup(
                        name,
                        false,
                        |_, _| Some(Default::default()),
                        |_, _| Some(Default::default())
                    )
                    .await?,
                [IpAddr::V4(ip)]
            );
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn doh_reuses_pooled_h2_connection_across_queries() -> Result<()> {
        let (server_tls, client_tls) = test_tls_configs(vec![b"h2"])?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let ip = Ipv4Addr::new(10, 20, 30, 41);

        let server_task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await?;
                accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = server_tls.clone();
                tokio::spawn(async move {
                    let stream = TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    let mut conn = h2::server::handshake(stream).await?;
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let mut body = req.into_body();
                        let mut data = Vec::new();
                        while let Some(chunk) = body.data().await {
                            data.extend_from_slice(&chunk?);
                        }
                        let reply = dns_reply(&data, ip)?;
                        let resp = http::Response::builder().status(200).body(())?;
                        let mut send = respond.send_response(resp, false)?;
                        send.send_data(reply.into(), true)?;
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let config = Config {
            servers: vec![ServerConfig::Address(format!(
                "https://127.0.0.1:{port}/dns-query"
            ))],
            tag: "dns".into(),
            disable_cache: true,
            query_strategy: Strategy::UseIPv4,
            ..Default::default()
        };
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.doh_tls = Some(client_tls);

        for name in ["a.test", "b.test", "c.test"] {
            assert_eq!(
                resolver
                    .lookup(
                        name,
                        false,
                        |_, _| Some(Default::default()),
                        |_, _| Some(Default::default())
                    )
                    .await?,
                [IpAddr::V4(ip)]
            );
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn dot_and_doh_reconnect_after_server_closes_idle_connection() -> Result<()> {
        let (dot_srv_tls, dot_cli_tls) = test_tls_configs(Vec::new())?;
        let dot_listener = TcpListener::bind("127.0.0.1:0").await?;
        let dot_port = dot_listener.local_addr()?.port();
        let dot_accepts = Arc::new(AtomicUsize::new(0));
        let dot_accepts_srv = dot_accepts.clone();
        let dot_ip = Ipv4Addr::new(10, 20, 30, 42);
        let dot_task = tokio::spawn(async move {
            loop {
                let (socket, _) = dot_listener.accept().await?;
                dot_accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = dot_srv_tls.clone();
                tokio::spawn(async move {
                    let mut stream =
                        TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    let mut len_buf = [0u8; 2];
                    stream.read_exact(&mut len_buf).await?;
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut req = vec![0u8; len];
                    stream.read_exact(&mut req).await?;
                    let resp = dns_reply(&req, dot_ip)?;
                    stream.write_all(&(resp.len() as u16).to_be_bytes()).await?;
                    stream.write_all(&resp).await?;
                    stream.shutdown().await?;
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let mut dot_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!("tls://127.0.0.1:{dot_port}"))],
                tag: "dns".into(),
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        dot_resolver.tls = Some(dot_cli_tls);
        assert_eq!(
            dot_resolver
                .lookup(
                    "one.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            [IpAddr::V4(dot_ip)]
        );
        // Yield briefly so the server FIN reaches the socket before the second query.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            dot_resolver
                .lookup(
                    "two.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            [IpAddr::V4(dot_ip)]
        );
        assert_eq!(dot_accepts.load(Ordering::Relaxed), 2);
        dot_task.abort();

        let (doh_srv_tls, doh_cli_tls) = test_tls_configs(vec![b"h2"])?;
        let doh_listener = TcpListener::bind("127.0.0.1:0").await?;
        let doh_port = doh_listener.local_addr()?.port();
        let doh_accepts = Arc::new(AtomicUsize::new(0));
        let doh_accepts_srv = doh_accepts.clone();
        let doh_ip = Ipv4Addr::new(10, 20, 30, 43);
        let doh_task = tokio::spawn(async move {
            loop {
                let (socket, _) = doh_listener.accept().await?;
                doh_accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = doh_srv_tls.clone();
                tokio::spawn(async move {
                    let stream = TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    let mut conn = h2::server::handshake(stream).await?;
                    if let Some(Ok((req, mut respond))) = conn.accept().await {
                        let mut body = req.into_body();
                        let mut data = Vec::new();
                        while let Some(chunk) = body.data().await {
                            data.extend_from_slice(&chunk?);
                        }
                        let reply = dns_reply(&data, doh_ip)?;
                        let resp = http::Response::builder().status(200).body(())?;
                        let mut send = respond.send_response(resp, false)?;
                        send.send_data(reply.into(), true)?;
                        conn.graceful_shutdown();
                        while conn.accept().await.is_some() {}
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let mut doh_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "https://127.0.0.1:{doh_port}/dns-query"
                ))],
                tag: "dns".into(),
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        doh_resolver.doh_tls = Some(doh_cli_tls);
        assert_eq!(
            doh_resolver
                .lookup(
                    "one.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            [IpAddr::V4(doh_ip)]
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            doh_resolver
                .lookup(
                    "two.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            [IpAddr::V4(doh_ip)]
        );
        assert_eq!(doh_accepts.load(Ordering::Relaxed), 2);
        doh_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn static_hosts_resolve_ips_and_aliases() -> Result<()> {
        let config: Config = serde_json::from_value(serde_json::json!({
            "hosts": {
                "dns.google": ["8.8.8.8", "2001:4860:4860::8888"],
                "domain:alias.test": "dns.google",
                "single.test": "1.1.1.1"
            }
        }))?;
        let resolver = Resolver::compile(config, &mut Geodata::default())?;
        assert_eq!(
            resolver
                .lookup(
                    "dns.google",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![
                "8.8.8.8".parse::<IpAddr>()?,
                "2001:4860:4860::8888".parse::<IpAddr>()?,
            ]
        );
        assert_eq!(
            resolver
                .lookup(
                    "dns.google",
                    true,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec!["8.8.8.8".parse::<IpAddr>()?]
        );
        assert_eq!(
            resolver
                .lookup(
                    "sub.alias.test",
                    true,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec!["8.8.8.8".parse::<IpAddr>()?]
        );
        assert_eq!(
            resolver
                .lookup(
                    "single.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec!["1.1.1.1".parse::<IpAddr>()?]
        );
        Ok(())
    }
}

#[cfg(test)]
mod doq_tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::rr::{
        RData, Record,
        rdata::{A, AAAA},
    };
    use quinn::crypto::rustls::QuicServerConfig;
    use quinn::rustls as quic_tls;
    use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::*;

    fn test_doq_configs(
        allow_early_data: bool,
    ) -> Result<(
        quinn::ServerConfig,
        quinn::ClientConfig,
        rcgen::CertifiedKey<rcgen::KeyPair>,
    )> {
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".into(),
            "::1".into(),
            "localhost".into(),
        ])?;
        let server = build_server_config_from_cert(&certified, allow_early_data)?;
        let mut roots = quic_tls::RootCertStore::empty();
        roots.add(certified.cert.der().clone())?;
        let client = build_doq_client_config(roots)?;
        Ok((server, client, certified))
    }

    fn build_server_config_from_cert(
        certified: &rcgen::CertifiedKey<rcgen::KeyPair>,
        allow_early_data: bool,
    ) -> Result<quinn::ServerConfig> {
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(quic_tls::crypto::aws_lc_rs::default_provider());
        let mut server_tls = quic_tls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&quic_tls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_tls.alpn_protocols = vec![b"doq".to_vec()];
        server_tls.max_early_data_size = if allow_early_data { u32::MAX } else { 0 };
        let quic_server = QuicServerConfig::try_from(server_tls)?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            .max_concurrent_bidi_streams(100u32.into());
        server.transport_config(Arc::new(transport));
        Ok(server)
    }

    struct DoqServerState {
        accepts: AtomicUsize,
        streams: AtomicUsize,
        alpns: Mutex<Vec<Option<Vec<u8>>>>,
        query_ids: Mutex<Vec<u16>>,
        subnets: Mutex<Vec<Option<ClientSubnet>>>,
    }

    impl DoqServerState {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                accepts: AtomicUsize::new(0),
                streams: AtomicUsize::new(0),
                alpns: Mutex::default(),
                query_ids: Mutex::default(),
                subnets: Mutex::default(),
            })
        }
    }

    struct TestDoqServer {
        addr: SocketAddr,
        endpoint: quinn::Endpoint,
        state: Arc<DoqServerState>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestDoqServer {
        fn drop(&mut self) {
            self.task.abort();
            self.endpoint.close(DOQ_NO_ERROR.into(), b"shutdown");
        }
    }

    fn spawn_doq_server<F>(
        bind: SocketAddr,
        server_config: quinn::ServerConfig,
        close_after_streams: Option<usize>,
        responder: F,
    ) -> Result<TestDoqServer>
    where
        F: Fn(&str, RecordType) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) + Send + Sync + 'static,
    {
        let endpoint = quinn::Endpoint::server(server_config, bind)?;
        let addr = endpoint.local_addr()?;
        let state = DoqServerState::new();
        let state_srv = state.clone();
        let endpoint_srv = endpoint.clone();
        let responder = Arc::new(responder);

        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint_srv.accept().await {
                let state = state_srv.clone();
                let responder = responder.clone();
                tokio::spawn(async move {
                    let Ok(connecting) = incoming.accept() else {
                        return;
                    };
                    let conn = match connecting.into_0rtt() {
                        Ok((conn, _established)) => conn,
                        Err(connecting) => match connecting.await {
                            Ok(conn) => conn,
                            Err(_) => return,
                        },
                    };
                    state.accepts.fetch_add(1, Ordering::Relaxed);
                    let alpn = conn
                        .handshake_data()
                        .and_then(|data| {
                            data.downcast::<quinn::crypto::rustls::HandshakeData>().ok()
                        })
                        .and_then(|hd| hd.protocol);
                    state.alpns.lock().unwrap().push(alpn);

                    let mut handled_on_conn = 0usize;
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut len_buf = [0u8; 2];
                        if recv.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut req = vec![0u8; len];
                        if recv.read_exact(&mut req).await.is_err() {
                            break;
                        }
                        let Ok(mut msg) = Message::from_vec(&req) else {
                            break;
                        };
                        state.streams.fetch_add(1, Ordering::Relaxed);
                        state.query_ids.lock().unwrap().push(msg.metadata.id);
                        let subnet = msg.edns.as_ref().and_then(|edns| {
                            edns.options().as_ref().iter().find_map(|(_, opt)| {
                                if let EdnsOption::Subnet(subnet) = opt {
                                    Some(*subnet)
                                } else {
                                    None
                                }
                            })
                        });
                        state.subnets.lock().unwrap().push(subnet);

                        let Some(question) = msg.queries.first().cloned() else {
                            break;
                        };
                        let qname = question.name().to_utf8();
                        let qname_trimmed = qname.trim_end_matches('.');
                        let qtype = question.query_type();
                        let (v4, v6) = responder(qname_trimmed, qtype);
                        msg.metadata.message_type = MessageType::Response;
                        msg.metadata.recursion_available = true;
                        msg.metadata.response_code = ResponseCode::NoError;
                        match qtype {
                            RecordType::A => {
                                if let Some(ip) = v4 {
                                    msg.add_answer(Record::from_rdata(
                                        question.name().clone(),
                                        60,
                                        RData::A(A(ip)),
                                    ));
                                }
                            }
                            RecordType::AAAA => {
                                if let Some(ip) = v6 {
                                    msg.add_answer(Record::from_rdata(
                                        question.name().clone(),
                                        60,
                                        RData::AAAA(AAAA(ip)),
                                    ));
                                }
                            }
                            _ => {}
                        }
                        let Ok(resp) = msg.to_vec() else {
                            break;
                        };
                        let mut framed = Vec::with_capacity(2 + resp.len());
                        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&resp);
                        if send.write_all(&framed).await.is_err() {
                            break;
                        }
                        let _ = send.finish();

                        handled_on_conn += 1;
                        if close_after_streams.is_some_and(|limit| handled_on_conn >= limit) {
                            // Wait briefly so the response stream flushes before CONNECTION_CLOSE.
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            conn.close(DOQ_NO_ERROR.into(), b"test-close");
                            break;
                        }
                    }
                });
            }
        });

        Ok(TestDoqServer {
            addr,
            endpoint,
            state,
            task,
        })
    }

    #[test]
    fn parses_doq_urls_and_object_servers() -> Result<()> {
        let host = QuicUpstream::parse("DNS.AdGuard-DNS.com.", None, false)?;
        assert_eq!(
            (host.host.as_str(), host.port, host.local),
            ("dns.adguard-dns.com", 853, false)
        );

        let with_path = QuicUpstream::parse("dns.nextdns.io:8853/dns-query", None, true)?;
        assert_eq!(
            (with_path.host.as_str(), with_path.port, with_path.local),
            ("dns.nextdns.io", 8853, true)
        );

        let trailing_slash = QuicUpstream::parse("94.140.14.14/", None, false)?;
        assert_eq!(
            (trailing_slash.host.as_str(), trailing_slash.port),
            ("94.140.14.14", 853)
        );

        let v4_port = QuicUpstream::parse("127.0.0.1", Some(8853), true)?;
        assert_eq!((v4_port.host.as_str(), v4_port.port), ("127.0.0.1", 8853));

        let v4_same_port = QuicUpstream::parse("127.0.0.1:8853", Some(8853), false)?;
        assert_eq!(
            (v4_same_port.host.as_str(), v4_same_port.port),
            ("127.0.0.1", 8853)
        );

        let v6_default = QuicUpstream::parse("[::1]", None, true)?;
        assert_eq!((v6_default.host.as_str(), v6_default.port), ("::1", 853));

        let v6_port = QuicUpstream::parse("[2620:fe::fe]:8853/dns-query", None, false)?;
        assert_eq!((v6_port.host.as_str(), v6_port.port), ("2620:fe::fe", 8853));

        let v6_bare = QuicUpstream::parse("2620:fe::fe", None, false)?;
        assert_eq!((v6_bare.host.as_str(), v6_bare.port), ("2620:fe::fe", 853));

        // Invalid DoQ endpoints
        assert!(QuicUpstream::parse("dns.adguard-dns.com:853", Some(8853), false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com:0", None, false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com", Some(0), false).is_err());
        assert!(QuicUpstream::parse("", None, false).is_err());
        assert!(QuicUpstream::parse("/dns-query", None, false).is_err());
        assert!(QuicUpstream::parse("[::1", None, false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com?foo=bar", None, false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com/path#frag", None, false).is_err());

        // Full object config parsing with all DNS options
        let config: Config = serde_json::from_str(
            r#"{
                "servers": [
                    "quic://dns.adguard-dns.com",
                    {
                        "address": "quic+local://[::1]",
                        "port": 8853,
                        "domains": ["domain:example.org"],
                        "expectIPs": ["10.0.0.0/8"],
                        "skipFallback": true,
                        "clientIp": "203.0.113.5",
                        "disableCache": true,
                        "tag": "doq-local"
                    }
                ],
                "queryStrategy": "UseIP"
            }"#,
        )?;
        let resolver = Resolver::compile(config, &mut Geodata::default())?;
        assert_eq!(resolver.servers.len(), 2);
        assert!(resolver.doq.is_some());
        match &resolver.servers[0].address {
            ServerAddress::Quic(u) => {
                assert_eq!(u.host, "dns.adguard-dns.com");
                assert_eq!(u.port, 853);
                assert!(!u.local);
            }
            _ => bail!("expected Quic upstream for first server"),
        }
        match &resolver.servers[1].address {
            ServerAddress::Quic(u) => {
                assert_eq!(u.host, "::1");
                assert_eq!(u.port, 8853);
                assert!(u.local);
            }
            _ => bail!("expected Quic upstream for second server"),
        }
        assert!(resolver.servers[1].skip_fallback);
        assert!(resolver.servers[1].disable_cache);
        assert_eq!(resolver.servers[1].tag, "doq-local");
        assert!(resolver.servers[1].client_subnet.is_some());
        assert!(!resolver.servers[1].expect_ips.is_empty());
        Ok(())
    }

    #[test]
    fn doh3_only_reconnects_on_connection_failure() -> Result<()> {
        let limited = check_doh3_status(http::StatusCode::TOO_MANY_REQUESTS).unwrap_err();
        assert!(!doh3_connection_failed(&limited));
        let query = Query::query(Name::from_ascii("invalid.test.")?, RecordType::A);
        let invalid = checked_reply(&[0; 3], 42, &query).unwrap_err();
        assert!(!doh3_connection_failed(&invalid));
        assert!(doh3_connection_failed(
            &quinn::ConnectionError::TimedOut.into()
        ));
        Ok(())
    }

    #[test]
    fn doh3_upstream_parsing() -> Result<()> {
        let default_port = H3Upstream::parse("dns.google/dns-query", None, false)?;
        assert_eq!(default_port.host, "dns.google");
        assert_eq!(default_port.port, 443);
        assert!(!default_port.local);
        assert_eq!(default_port.uri.path(), "/dns-query");

        let explicit_port = H3Upstream::parse("1.1.1.1:8443/dns-query", None, true)?;
        assert_eq!(explicit_port.host, "1.1.1.1");
        assert_eq!(explicit_port.port, 8443);
        assert!(explicit_port.local);

        let v6_port = H3Upstream::parse("[2606:4700:4700::1111]:8443/dns-query", None, false)?;
        assert_eq!(v6_port.host, "2606:4700:4700::1111");
        assert_eq!(v6_port.port, 8443);

        // Invalid DoH3 endpoints
        assert!(H3Upstream::parse("dns.google:443/dns-query", Some(8443), false).is_err());
        assert!(H3Upstream::parse("dns.google:0/dns-query", None, false).is_err());
        assert!(H3Upstream::parse("dns.google/dns-query", Some(0), false).is_err());
        assert!(H3Upstream::parse("", None, false).is_err());
        assert!(H3Upstream::parse("/dns-query", None, false).is_err());
        assert!(H3Upstream::parse("dns.google/dns-query?dns=abc", None, false).is_err());

        let config: Config = serde_json::from_str(
            r#"{
                "servers": [
                    "h3://dns.google/dns-query",
                    {
                        "address": "h3+local://[::1]/dns-query",
                        "port": 8443,
                        "tag": "doh3-local"
                    }
                ],
                "queryStrategy": "UseIP"
            }"#,
        )?;
        let resolver = Resolver::compile(config, &mut Geodata::default())?;
        assert_eq!(resolver.servers.len(), 2);
        assert!(resolver.doh3.is_some());
        match &resolver.servers[0].address {
            ServerAddress::H3(u) => {
                assert_eq!(u.host, "dns.google");
                assert_eq!(u.port, 443);
                assert!(!u.local);
                assert_eq!(u.uri.path(), "/dns-query");
            }
            _ => bail!("expected H3 upstream for first server"),
        }
        match &resolver.servers[1].address {
            ServerAddress::H3(u) => {
                assert_eq!(u.host, "::1");
                assert_eq!(u.port, 8443);
                assert!(u.local);
                assert_eq!(u.uri.path(), "/dns-query");
            }
            _ => bail!("expected H3 upstream for second server"),
        }
        assert_eq!(resolver.servers[1].tag, "doh3-local");
        Ok(())
    }

    #[tokio::test]
    async fn doq_a_and_aaaa_wire_protocol_alpn_and_local_routing() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip4 = Ipv4Addr::new(10, 42, 0, 1);
        let ip6 = "2001:db8:42::1".parse::<Ipv6Addr>()?;
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip4), Some(ip6))
        })?;

        // 1. quic+local:// resolves both A and AAAA and bypasses allow_udp = false.
        let mut local_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIP,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        local_resolver.doq = Some(client_cfg.clone());

        let ips = local_resolver
            .lookup("dual.test", false, |_, _| None, |_, _| None)
            .await?;
        assert_eq!(ips, vec![IpAddr::V4(ip4), IpAddr::V6(ip6)]);

        // Verify ALPN "doq" and RFC 9250 §4.2.1 Message ID == 0.
        let alpns = srv.state.alpns.lock().unwrap().clone();
        assert!(!alpns.is_empty());
        assert!(
            alpns
                .iter()
                .all(|a| a.as_deref() == Some(b"doq".as_slice()))
        );
        let ids = srv.state.query_ids.lock().unwrap().clone();
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().all(|&id| id == 0));

        // 2. quic:// respects allow_udp routing policy.
        let mut routed_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        routed_resolver.doq = Some(client_cfg);

        assert!(
            routed_resolver
                .lookup(
                    "blocked.test",
                    false,
                    |_, _| None,
                    |_, _| Some(Default::default())
                )
                .await
                .is_err()
        );
        assert_eq!(
            routed_resolver
                .lookup(
                    "allowed.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| None
                )
                .await?,
            vec![IpAddr::V4(ip4)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn doq_reuses_connection_across_sequential_and_concurrent_queries() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip4 = Ipv4Addr::new(10, 42, 1, 1);
        let ip6 = "2001:db8:42::2".parse::<Ipv6Addr>()?;
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip4), Some(ip6))
        })?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIP,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        // Concurrent cold-start queries (each issuing A + AAAA = 6 streams total) must coalesce onto 1 QUIC connection.
        let (r1, r2, r3) = tokio::join!(
            resolver.lookup(
                "c1.test",
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default())
            ),
            resolver.lookup(
                "c2.test",
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default())
            ),
            resolver.lookup(
                "c3.test",
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default())
            ),
        );
        for res in [r1, r2, r3] {
            assert_eq!(res?, vec![IpAddr::V4(ip4), IpAddr::V6(ip6)]);
        }

        // Sequential queries reuse the same connection.
        for name in ["s1.test", "s2.test"] {
            assert_eq!(
                resolver
                    .lookup(
                        name,
                        true,
                        |_, _| Some(Default::default()),
                        |_, _| Some(Default::default())
                    )
                    .await?,
                vec![IpAddr::V4(ip4)]
            );
        }

        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 1);
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 8);
        Ok(())
    }

    #[tokio::test]
    async fn doq_reconnects_after_server_closes_connection() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 2, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, Some(1), move |_, _| {
            (Some(ip), None)
        })?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        assert_eq!(
            resolver
                .lookup(
                    "first.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        // Wait for server CONNECTION_CLOSE to reach client.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            resolver
                .lookup(
                    "second.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );

        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 2);
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn doq_zero_rtt_resumption_and_rejection_fallback() -> Result<()> {
        let (server_cfg_0rtt, client_cfg, certified) = test_doq_configs(true)?;
        let ip = Ipv4Addr::new(10, 42, 3, 1);
        let srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            server_cfg_0rtt,
            Some(1),
            move |_, _| (Some(ip), None),
        )?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        // Connection #1: full 1-RTT handshake; server issues a 0-RTT-capable NewSessionTicket and then closes.
        assert_eq!(
            resolver
                .lookup(
                    "ticket.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Connection #2: resumes via 0-RTT and server accepts early data.
        assert_eq!(
            resolver
                .lookup(
                    "zero-rtt-ok.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let upstream = match &resolver.servers[0].address {
            ServerAddress::Quic(u) => u,
            _ => bail!("expected Quic upstream"),
        };
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 2);
        assert!(
            upstream.zero_rtt_accepted.load(Ordering::Relaxed) >= 1,
            "expected 0-RTT resumption to be accepted on reconnect"
        );

        // Swap server config to a fresh config with max_early_data_size = 0 (rejects 0-RTT).
        let reject_cfg = build_server_config_from_cert(&certified, false)?;
        srv.endpoint.set_server_config(Some(reject_cfg));

        // Connection #3: client attempts 0-RTT with cached ticket, server rejects 0-RTT,
        // client cleanly retries over the established 1-RTT connection.
        assert_eq!(
            resolver
                .lookup(
                    "zero-rtt-reject.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 3);
        assert!(
            upstream.zero_rtt_rejected.load(Ordering::Relaxed) >= 1,
            "expected 0-RTT rejection fallback to be exercised"
        );
        Ok(())
    }

    #[tokio::test]
    async fn doq_sends_client_ip_edns_subnet() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 4, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip), None)
        })?;

        let config: Config = serde_json::from_value(serde_json::json!({
            "clientIp": "198.51.100.7",
            "disableCache": true,
            "queryStrategy": "UseIPv4",
            "servers": [
                {
                    "address": format!("quic+local://127.0.0.1:{}", srv.addr.port())
                },
                {
                    "address": format!("quic+local://127.0.0.1:{}", srv.addr.port()),
                    "domains": ["domain:override.test"],
                    "clientIp": "203.0.113.42"
                }
            ]
        }))?;
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.doq = Some(client_cfg);

        assert_eq!(
            resolver
                .lookup(
                    "sub.override.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(
            resolver
                .lookup(
                    "default.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );

        let subnets = srv.state.subnets.lock().unwrap().clone();
        assert_eq!(subnets.len(), 2);
        let s0 = subnets[0].expect("expected server-level ECS option");
        // RFC 7871 §6 masks host bits beyond source_prefix (/24) on the wire.
        assert_eq!(s0.addr(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)));
        assert_eq!(s0.source_prefix(), 24);
        let s1 = subnets[1].expect("expected global clientIp ECS option");
        assert_eq!(s1.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)));
        assert_eq!(s1.source_prefix(), 24);
        Ok(())
    }

    #[tokio::test]
    async fn doq_domains_expect_ips_and_skip_fallback() -> Result<()> {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let mut roots = quic_tls::RootCertStore::empty();
        roots.add(certified.cert.der().clone())?;
        let client_cfg = build_doq_client_config(roots)?;

        let fallback_ip = Ipv4Addr::new(198, 51, 100, 10);
        let special_ok_ip = Ipv4Addr::new(10, 99, 1, 1);
        let special_bad_ip = Ipv4Addr::new(192, 0, 2, 99);
        let skip_ip = Ipv4Addr::new(10, 88, 1, 1);

        let fallback_srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |_, _| (Some(fallback_ip), None),
        )?;
        let special_srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |name, _| {
                if name.starts_with("ok.") {
                    (Some(special_ok_ip), None)
                } else {
                    (Some(special_bad_ip), None)
                }
            },
        )?;
        let skip_srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |_, _| (Some(skip_ip), None),
        )?;

        let config: Config = serde_json::from_value(serde_json::json!({
            "disableCache": true,
            "queryStrategy": "UseIPv4",
            "servers": [
                {
                    "address": format!("quic+local://127.0.0.1:{}", fallback_srv.addr.port())
                },
                {
                    "address": format!("quic+local://127.0.0.1:{}", special_srv.addr.port()),
                    "domains": ["domain:special.test"],
                    "expectIPs": ["10.99.0.0/16"]
                },
                {
                    "address": format!("quic+local://127.0.0.1:{}", skip_srv.addr.port()),
                    "domains": ["domain:only.test"],
                    "skipFallback": true
                }
            ]
        }))?;
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.doq = Some(client_cfg);

        // Matches special_srv and satisfies expectIPs.
        assert_eq!(
            resolver
                .lookup(
                    "ok.special.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(special_ok_ip)]
        );
        // Matches special_srv, fails expectIPs -> falls back to fallback_srv (skipping skip_srv).
        assert_eq!(
            resolver
                .lookup(
                    "mismatch.special.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(fallback_ip)]
        );
        // Unmatched domain uses fallback_srv and never queries skip_srv.
        assert_eq!(
            resolver
                .lookup(
                    "general.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(fallback_ip)]
        );
        assert_eq!(skip_srv.state.streams.load(Ordering::Relaxed), 0);

        // Domain explicitly matching skip_srv still queries it.
        assert_eq!(
            resolver
                .lookup(
                    "a.only.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(skip_ip)]
        );
        assert_eq!(skip_srv.state.streams.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn doq_hostname_bootstrap_ipv6_and_reset_pools() -> Result<()> {
        let (server_cfg, client_cfg, certified) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 5, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip), None)
        })?;

        // Hostname bootstrap ("localhost") resolves via system DNS without recursing into Resolver.
        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://localhost:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg.clone());

        assert_eq!(
            resolver
                .lookup(
                    "boot1.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 1);

        // reset_pools() closes the pooled QUIC connection so the next query establishes a new one.
        resolver.reset_pools();
        assert_eq!(
            resolver
                .lookup(
                    "boot2.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 2);

        // IPv6 loopback test when IPv6 is enabled on the host.
        if let Ok(srv6) = spawn_doq_server(
            "[::1]:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |_, _| (Some(ip), None),
        ) {
            let mut resolver6 = Resolver::compile(
                Config {
                    servers: vec![ServerConfig::Address(format!(
                        "quic+local://[::1]:{}",
                        srv6.addr.port()
                    ))],
                    disable_cache: true,
                    query_strategy: Strategy::UseIPv4,
                    ..Default::default()
                },
                &mut Geodata::default(),
            )?;
            resolver6.doq = Some(client_cfg);
            assert_eq!(
                resolver6
                    .lookup(
                        "v6.test",
                        false,
                        |_, _| Some(Default::default()),
                        |_, _| Some(Default::default())
                    )
                    .await?,
                vec![IpAddr::V4(ip)]
            );
            assert_eq!(srv6.state.accepts.load(Ordering::Relaxed), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn doq_on_network_changed_rebinds_and_flushes_cache_fast() -> Result<()> {
        let (server_cfg, client_cfg, _certified) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 9, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip), None)
        })?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: false,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        // First query establishes DoQ connection and populates cache.
        assert_eq!(
            resolver
                .lookup(
                    "fastrebind.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 1);

        // Cached lookup hits cache (no extra stream).
        assert_eq!(
            resolver
                .lookup(
                    "fastrebind.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 1);

        // Network change flushes DNS cache and rebinds DoQ UDP socket live.
        let start = Instant::now();
        resolver.on_network_changed();
        assert_eq!(
            resolver
                .lookup(
                    "fastrebind.test",
                    false,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default())
                )
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(
            srv.state.streams.load(Ordering::Relaxed),
            2,
            "cache must be flushed so query hits DoQ upstream again"
        );
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "DoQ recovery after network change must complete in milliseconds"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires external internet access to public DoQ server"]
    async fn doq_live_public_adguard_smoke() -> Result<()> {
        let resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(
                    "quic+local://dns.adguard-dns.com".into(),
                )],
                disable_cache: true,
                query_strategy: Strategy::UseIP,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        let ips = resolver
            .lookup(
                "example.com",
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert!(!ips.is_empty(), "expected at least one IP from public DoQ");
        Ok(())
    }

    #[tokio::test]
    async fn doq_concurrent_dual_stack_zero_rtt_rejection_succeeds() -> Result<()> {
        let (server_cfg_0rtt, client_cfg, certified) = test_doq_configs(true)?;
        let ip4 = Ipv4Addr::new(10, 42, 9, 1);
        let ip6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
        let srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            server_cfg_0rtt,
            None,
            move |_, _| (Some(ip4), Some(ip6)),
        )?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIP,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        // Connection #1: establish 1-RTT connection and receive a 0-RTT NewSessionTicket.
        assert_eq!(
            resolver
                .lookup(
                    "ticket-dual.test",
                    true,
                    |_, _| Some(Default::default()),
                    |_, _| Some(Default::default()),
                )
                .await?,
            vec![IpAddr::V4(ip4)]
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let upstream = match &resolver.servers[0].address {
            ServerAddress::Quic(u) => u,
            _ => bail!("expected Quic upstream"),
        };
        if let Some(pooled) = upstream.pool.lock().unwrap().take() {
            pooled.conn.close(DOQ_NO_ERROR.into(), b"");
        }

        // Swap server config to reject 0-RTT, then issue a concurrent dual-stack (A + AAAA) lookup.
        let reject_cfg = build_server_config_from_cert(&certified, false)?;
        srv.endpoint.set_server_config(Some(reject_cfg));

        let ips = resolver
            .lookup(
                "dual-0rtt-reject.test",
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(ips, vec![IpAddr::V4(ip4), IpAddr::V6(ip6)]);
        assert!(
            upstream.zero_rtt_rejected.load(Ordering::Relaxed) >= 1,
            "expected 0-RTT rejection fallback to run"
        );
        assert_eq!(
            srv.state.accepts.load(Ordering::Relaxed),
            2,
            "concurrent A/AAAA must share the verified connection without tearing it down"
        );
        Ok(())
    }

    #[tokio::test]
    async fn evict_quic_conn_does_not_close_in_flight_connection() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 9, 2);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip), None)
        })?;
        let upstream = QuicUpstream::parse(&format!("127.0.0.1:{}", srv.addr.port()), None, true)?;
        let conn = match dial_doq_conn(&upstream, &client_cfg, srv.addr).await? {
            DoqDialed::OneRtt(c) => c,
            DoqDialed::ZeroRtt(c, _) => c,
        };
        let in_flight = conn.clone();
        *upstream.pool.lock().unwrap() = Some(PooledQuic {
            id: 1,
            generation: 0,
            peer: srv.addr,
            conn,
            last_used: Instant::now(),
        });

        evict_quic_conn(&upstream, 1);
        assert!(upstream.pool.lock().unwrap().is_none());
        assert!(
            in_flight.close_reason().is_none(),
            "single-query eviction must not close an in-flight cloned QUIC connection"
        );
        in_flight.close(DOQ_NO_ERROR.into(), b"");
        Ok(())
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn compile(value: serde_json::Value) -> Result<Resolver> {
        let config: Config = serde_json::from_value(value)?;
        Resolver::compile(config, &mut Geodata::default())
    }

    async fn look(resolver: &Resolver, name: &str) -> Result<Vec<IpAddr>> {
        resolver
            .lookup(
                name,
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await
    }

    #[test]
    fn query_timeout_matches_xray() {
        assert_eq!(QUERY_TIMEOUT, Duration::from_millis(4000));
    }

    #[test]
    fn query_strategy_is_case_insensitive_with_aliases() -> Result<()> {
        for (text, v4_only) in [
            ("useip", false),
            ("UseIP", false),
            ("use_ip", false),
            ("useipv4", true),
            ("use-ip4", true),
            ("UseIPv4", true),
        ] {
            let config: Config =
                serde_json::from_value(serde_json::json!({ "queryStrategy": text }))?;
            assert_eq!(
                matches!(config.query_strategy, Strategy::UseIPv4),
                v4_only,
                "{text}"
            );
        }
        let config: Config =
            serde_json::from_value(serde_json::json!({"queryStrategy": "useip6"}))?;
        assert!(matches!(config.query_strategy, Strategy::UseIPv6));
        assert!(
            serde_json::from_value::<Config>(serde_json::json!({"queryStrategy": "bogus"}))
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn hosts_rcode_rule_blocks_domain() -> Result<()> {
        let resolver = compile(serde_json::json!({"hosts": {"blocked.test": "#3"}}))?;
        let error = look(&resolver, "blocked.test").await.unwrap_err();
        assert_eq!(error.downcast_ref::<DnsRcode>(), Some(&DnsRcode(3)));
        Ok(())
    }

    #[tokio::test]
    async fn hosts_merge_all_matching_rules_in_written_order() -> Result<()> {
        let resolver = compile(serde_json::json!({"hosts": {
            "domain:example.com": "1.1.1.1",
            "full:a.example.com": "2.2.2.2"
        }}))?;
        let ips = look(&resolver, "a.example.com").await?;
        assert_eq!(
            ips,
            vec!["1.1.1.1".parse::<IpAddr>()?, "2.2.2.2".parse::<IpAddr>()?]
        );
        Ok(())
    }

    #[test]
    fn local_names_follow_xray_list() {
        for name in [
            "printer",
            "x.lan",
            "lan",
            "a.local",
            "a.home.arpa",
            "a.test",
            "b.invalid",
            "c.example",
            "d.localdomain",
        ] {
            assert!(is_local_name(name), "{name}");
        }
        // Go: regex `^[^.]+$` makes every dotless name local (so "mylan" is),
        // the TLD rules are suffix matches on label boundaries.
        assert!(is_local_name("mylan"));
        for name in ["example.com", "notlan.com", "a.testing", "my.lan.com"] {
            assert!(!is_local_name(name), "{name}");
        }
    }

    #[tokio::test]
    async fn fakedns_server_is_skipped_for_internal_lookups() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": ["fakedns"], "hosts": {}}))?;
        assert!(look(&resolver, "fake.test").await.is_err());
        let ips = resolver
            .lookup_with(
                "fake.test",
                true,
                true,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(ips.len(), 1);
        assert!(resolver.fakedns().unwrap().lookup(ips[0]).is_some());
        Ok(())
    }

    #[tokio::test]
    async fn empty_name_is_rejected() -> Result<()> {
        let resolver = compile(serde_json::json!({}))?;
        assert!(look(&resolver, ".").await.is_err());
        Ok(())
    }

    #[test]
    fn expect_ips_star_is_priority_mode() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": [
            {"address": "192.0.2.1", "port": 1, "expectIPs": ["*", "10.0.0.0/8"], "unexpectedIPs": ["*"]}
        ]}))?;
        let server = &resolver.servers[0];
        assert!(server.expect_prior && server.unexpected_prior);
        assert!(!server.expect_ips.is_empty());
        Ok(())
    }

    #[test]
    fn final_query_truncates_order() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": [
            {"address": "192.0.2.1", "port": 1, "finalQuery": true},
            {"address": "192.0.2.2", "port": 2}
        ]}))?;
        assert_eq!(resolver.order(|_| true).len(), 1);
        Ok(())
    }

    #[test]
    fn localhost_server_is_case_insensitive() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": ["LocalHost"]}))?;
        assert!(matches!(resolver.servers[0].address, ServerAddress::System));
        Ok(())
    }

    #[tokio::test]
    async fn udp_exchange_ignores_mismatched_datagrams() -> Result<()> {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let address = server.local_addr()?;
        let query = Query::query(Name::from_ascii("spoof.test.")?, RecordType::A);
        let mut message = Message::new(7, MessageType::Query, OpCode::Query);
        message.add_query(query.clone());
        let bytes = message.to_vec()?;
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, peer) = server.recv_from(&mut buf).await?;
            let mut bad = Message::new(99, MessageType::Response, OpCode::Query);
            bad.add_query(query.clone());
            server.send_to(&bad.to_vec()?, peer).await?;
            let mut good = Message::new(7, MessageType::Response, OpCode::Query);
            good.add_query(query);
            server.send_to(&good.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });
        let query = Query::query(Name::from_ascii("spoof.test.")?, RecordType::A);
        let reply = timeout(
            Duration::from_secs(3),
            udp_exchange(address, &Default::default(), &bytes, 7, &query, &|_| None),
        )
        .await??;
        assert_eq!(reply.metadata.id, 7);
        task.await??;
        Ok(())
    }

    #[test]
    fn udp_and_udp_local_schemes_parse_with_default_port_53() -> Result<()> {
        let resolver = compile(serde_json::json!({
            "servers": [
                "udp://1.1.1.1",
                "udp+local://8.8.8.8",
                "udp://9.9.9.9:5353",
                { "address": "udp+local://1.0.0.1", "port": 5300 }
            ]
        }))?;
        assert!(matches!(
            &resolver.servers[0].address,
            ServerAddress::Udp(upstream) if upstream.address == "1.1.1.1:53".parse::<SocketAddr>().unwrap()
        ));
        assert!(matches!(
            &resolver.servers[1].address,
            ServerAddress::Udp(upstream) if upstream.address == "8.8.8.8:53".parse::<SocketAddr>().unwrap()
        ));
        assert!(matches!(
            &resolver.servers[2].address,
            ServerAddress::Udp(upstream) if upstream.address == "9.9.9.9:5353".parse::<SocketAddr>().unwrap()
        ));
        assert!(matches!(
            &resolver.servers[3].address,
            ServerAddress::Udp(upstream) if upstream.address == "1.0.0.1:5300".parse::<SocketAddr>().unwrap()
        ));
        Ok(())
    }

    #[tokio::test]
    async fn enable_parallel_query_returns_fast_when_first_server_is_unresponsive() -> Result<()> {
        let slow_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let slow_port = slow_server.local_addr()?.port();
        let fast_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let fast_port = fast_server.local_addr()?.port();

        let fast_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = fast_server.recv_from(&mut buf).await?;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 42))),
            ));
            fast_server.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let resolver = compile(serde_json::json!({
            "enableParallelQuery": true,
            "queryStrategy": "UseIPv4",
            "servers": [
                { "address": "127.0.0.1", "port": slow_port, "timeoutMs": 2000 },
                { "address": "127.0.0.1", "port": fast_port, "timeoutMs": 2000 }
            ]
        }))?;

        let started = Instant::now();
        let ips = look(&resolver, "parallel.test").await?;
        let elapsed = started.elapsed();

        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);
        assert!(
            elapsed < Duration::from_millis(1000),
            "parallel query waited on slow server: {elapsed:?}"
        );
        fast_task.await??;
        drop(slow_server);
        Ok(())
    }

    #[tokio::test]
    async fn enable_parallel_query_prefers_slow_high_priority_over_fast_fallback() -> Result<()> {
        let high_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let high_port = high_server.local_addr()?.port();
        let fallback_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let fallback_port = fallback_server.local_addr()?.port();

        let high_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = high_server.recv_from(&mut buf).await?;
            tokio::time::sleep(Duration::from_millis(150)).await;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(198, 51, 100, 10))),
            ));
            high_server.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let fallback_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = fallback_server.recv_from(&mut buf).await?;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 20))),
            ));
            fallback_server.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let resolver = compile(serde_json::json!({
            "enableParallelQuery": true,
            "queryStrategy": "UseIPv4",
            "servers": [
                {
                    "address": "127.0.0.1",
                    "port": high_port,
                    "domains": ["priority.test"],
                    "timeoutMs": 2000
                },
                {
                    "address": "127.0.0.1",
                    "port": fallback_port,
                    "timeoutMs": 2000
                }
            ]
        }))?;

        let ips = look(&resolver, "priority.test").await?;
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
        high_task.await??;
        fallback_task.await??;

        // Cached answer must also be the high-priority result, not the fast fallback.
        let cached = look(&resolver, "priority.test").await?;
        assert_eq!(cached, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
        Ok(())
    }

    #[tokio::test]
    async fn enable_parallel_query_returns_ready_fallback_immediately_when_high_priority_fails()
    -> Result<()> {
        let high_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let high_port = high_server.local_addr()?.port();
        let fallback_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let fallback_port = fallback_server.local_addr()?.port();

        let high_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = high_server.recv_from(&mut buf).await?;
            tokio::time::sleep(Duration::from_millis(120)).await;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain;
            resp.add_query(query);
            high_server.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let fallback_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = fallback_server.recv_from(&mut buf).await?;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 99))),
            ));
            fallback_server.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let resolver = compile(serde_json::json!({
            "enableParallelQuery": true,
            "queryStrategy": "UseIPv4",
            "servers": [
                {
                    "address": "127.0.0.1",
                    "port": high_port,
                    "domains": ["fallback.test"],
                    "timeoutMs": 2000
                },
                {
                    "address": "127.0.0.1",
                    "port": fallback_port,
                    "timeoutMs": 2000
                }
            ]
        }))?;

        let started = Instant::now();
        let ips = look(&resolver, "fallback.test").await?;
        let elapsed = started.elapsed();

        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))]);
        assert!(
            elapsed < Duration::from_millis(500),
            "fallback response was not returned promptly: {elapsed:?}"
        );
        high_task.await??;
        fallback_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn doh_evict_guard_evicts_on_drop_and_keeps_when_disarmed() -> Result<()> {
        let upstream = HttpsUpstream::parse("https://127.0.0.1:443/dns-query", None, false)?;
        let (client_io, _server_io) = tokio::io::duplex(1024);
        let (sender, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client_io)
            .await?;

        *upstream.pool.lock().unwrap() = Some(PooledH2 {
            id: 7,
            generation: 0,
            peer: SocketAddr::from(([127, 0, 0, 1], 443)),
            options: Arc::new(crate::address::Options::default()),
            sender,
            driver: Arc::new(AbortOnDrop(tokio::spawn(conn))),
            last_used: Instant::now(),
        });

        // Disarmed guard keeps the pooled connection.
        {
            let mut guard = H2EvictGuard::new(&upstream, 7);
            guard.disarm();
        }
        assert!(upstream.pool.lock().unwrap().is_some());

        // Armed guard (simulating timeout cancellation or error) evicts the connection.
        {
            let _guard = H2EvictGuard::new(&upstream, 7);
        }
        assert!(upstream.pool.lock().unwrap().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn doh_evict_guard_keeps_driver_alive_for_in_flight_sibling_until_drop() -> Result<()> {
        use std::sync::atomic::AtomicBool;

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let upstream = HttpsUpstream::parse("https://127.0.0.1:443/dns-query", None, false)?;
        let (client_io, _server_io) = tokio::io::duplex(1024);
        let (sender, _conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client_io)
            .await?;
        let aborted = Arc::new(AtomicBool::new(false));
        let aborted_task = Arc::clone(&aborted);
        let driver = Arc::new(AbortOnDrop(tokio::spawn(async move {
            let _flag = DropFlag(aborted_task);
            std::future::pending::<Result<(), h2::Error>>().await
        })));
        let sibling_driver = Arc::clone(&driver);

        *upstream.pool.lock().unwrap() = Some(PooledH2 {
            id: 11,
            generation: 0,
            peer: SocketAddr::from(([127, 0, 0, 1], 443)),
            options: Arc::new(crate::address::Options::default()),
            sender,
            driver,
            last_used: Instant::now(),
        });

        // Evicting from the pool must not abort the driver while a sibling holds an Arc clone.
        {
            let _guard = H2EvictGuard::new(&upstream, 11);
        }
        tokio::task::yield_now().await;
        assert!(upstream.pool.lock().unwrap().is_none());
        assert!(
            !aborted.load(Ordering::SeqCst),
            "eviction must not abort H2 driver while sibling borrowers are in flight"
        );

        // Once the last sibling drops its Arc, the driver is aborted cleanly.
        drop(sibling_driver);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            aborted.load(Ordering::SeqCst),
            "H2 driver should abort once all borrowers drop"
        );
        Ok(())
    }

    #[tokio::test]
    async fn fakedns_lookup_bypasses_shared_cache_populated_by_internal_lookup() -> Result<()> {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let port = udp.local_addr()?.port();
        let real_ip = Ipv4Addr::new(93, 184, 216, 34);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp.recv_from(&mut buf).await?;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_available = true;
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                300,
                RData::A(hickory_proto::rr::rdata::A(real_ip)),
            ));
            udp.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let resolver = compile(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [
                "fakedns",
                {"address": "127.0.0.1", "port": port}
            ]
        }))?;

        // 1. Internal (`fake = false`) lookup hits real server and populates AnswerCache.
        let real = resolver
            .lookup_with(
                "cached-fake.test",
                false,
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(real, vec![IpAddr::V4(real_ip)]);
        server_task.await??;

        // 2. Client (`fake = true`) lookup must bypass cached real IP and return a FakeIP.
        let fake_ips = resolver
            .lookup_with(
                "cached-fake.test",
                false,
                true,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(fake_ips.len(), 1);
        assert_ne!(fake_ips[0], IpAddr::V4(real_ip));
        assert_eq!(
            resolver.fakedns().unwrap().lookup(fake_ips[0]).as_deref(),
            Some("cached-fake.test")
        );

        // 3. Subsequent internal (`fake = false`) lookup still gets the cached real IP
        //    (FakeDNS did not overwrite AnswerCache).
        let cached_real = resolver
            .lookup_with(
                "cached-fake.test",
                false,
                false,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(cached_real, vec![IpAddr::V4(real_ip)]);
        Ok(())
    }

    #[test]
    fn local_scheme_flag_parsed_for_all_transports() -> Result<()> {
        let resolver = compile(serde_json::json!({
            "servers": [
                "tls+local://dns.quad9.net",
                "tls://dns.quad9.net",
                "https+local://dns.google/dns-query",
                "https://dns.google/dns-query",
                "tcp+local://1.1.1.1",
                "tcp://1.1.1.1",
                "udp+local://1.1.1.1",
                "udp://1.1.1.1",
                "1.1.1.1"
            ]
        }))?;
        let flags: Vec<bool> = resolver
            .servers
            .iter()
            .map(|s| match &s.address {
                ServerAddress::Tls(u) => u.local,
                ServerAddress::Https(u) => {
                    assert_eq!(u.local, u.tls.local);
                    u.local
                }
                ServerAddress::Tcp(u) => u.local,
                ServerAddress::Udp(u) => u.local,
                _ => panic!("unexpected server address variant"),
            })
            .collect();
        assert_eq!(
            flags,
            vec![true, false, true, false, true, false, true, false, false]
        );
        Ok(())
    }

    #[tokio::test]
    async fn local_udp_and_tcp_bypass_routing_checks() -> Result<()> {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let udp_port = udp.local_addr()?.port();
        let udp_ip = Ipv4Addr::new(198, 51, 100, 11);
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp.recv_from(&mut buf).await?;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_available = true;
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(udp_ip)),
            ));
            udp.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp.local_addr()?.port();
        let tcp_ip = Ipv4Addr::new(198, 51, 100, 22);
        let tcp_task = tokio::spawn(async move {
            let (mut sock, _) = tcp.accept().await?;
            let mut len_buf = [0u8; 2];
            sock.read_exact(&mut len_buf).await?;
            let mut req_buf = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
            sock.read_exact(&mut req_buf).await?;
            let req = Message::from_vec(&req_buf)?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_available = true;
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(tcp_ip)),
            ));
            let wire = resp.to_vec()?;
            let mut framed = Vec::with_capacity(2 + wire.len());
            framed.extend_from_slice(&(wire.len() as u16).to_be_bytes());
            framed.extend_from_slice(&wire);
            sock.write_all(&framed).await?;
            Ok::<_, anyhow::Error>(())
        });

        // Routing denies every address (simulating default outbound = proxy).
        let udp_local = compile(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "servers": [format!("udp+local://127.0.0.1:{udp_port}")]
        }))?;
        assert_eq!(
            udp_local
                .lookup("udp-local.test", true, |_, _| None, |_, _| None)
                .await?,
            vec![IpAddr::V4(udp_ip)]
        );
        udp_task.await??;

        let udp_routed = compile(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "servers": [format!("udp://127.0.0.1:{udp_port}")]
        }))?;
        assert!(
            udp_routed
                .lookup("udp-routed.test", true, |_, _| None, |_, _| None)
                .await
                .is_err()
        );

        let tcp_local = compile(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "servers": [format!("tcp+local://127.0.0.1:{tcp_port}")]
        }))?;
        assert_eq!(
            tcp_local
                .lookup("tcp-local.test", true, |_, _| None, |_, _| None)
                .await?,
            vec![IpAddr::V4(tcp_ip)]
        );
        tcp_task.await??;

        let tcp_routed = compile(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "servers": [format!("tcp://127.0.0.1:{tcp_port}")]
        }))?;
        assert!(
            tcp_routed
                .lookup("tcp-routed.test", true, |_, _| None, |_, _| None)
                .await
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn parse_client_subnet_masks_host_bits_per_rfc7871() -> Result<()> {
        let v4_cidr = parse_client_subnet("198.51.171.205/20")?.unwrap();
        assert_eq!(v4_cidr.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 160, 0)));
        assert_eq!(v4_cidr.source_prefix(), 20);

        let v6_cidr = parse_client_subnet("2001:db8:abcd:ef12::1/52")?.unwrap();
        assert_eq!(
            v6_cidr.addr(),
            IpAddr::V6("2001:db8:abcd:e000::".parse::<Ipv6Addr>()?)
        );
        assert_eq!(v6_cidr.source_prefix(), 52);

        let v4_bare = parse_client_subnet("198.51.171.205")?.unwrap();
        assert_eq!(v4_bare.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 171, 0)));
        assert_eq!(v4_bare.source_prefix(), 24);

        let v6_bare = parse_client_subnet("2001:db8:abcd:ef12::1")?.unwrap();
        assert_eq!(
            v6_bare.addr(),
            IpAddr::V6("2001:db8:abcd:ef00::".parse::<Ipv6Addr>()?)
        );
        assert_eq!(v6_bare.source_prefix(), 56);

        // Verify slow-path hickory-proto serialization emits zeroed trailing host bits.
        let mut msg = Message::new(1, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_ascii("ecs.test.")?, RecordType::A));
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Subnet(v4_cidr));
        msg.set_edns(edns);
        let parsed = Message::from_vec(&msg.to_vec()?)?;
        let emitted = parsed
            .edns
            .as_ref()
            .and_then(|e| {
                e.options().as_ref().iter().find_map(|(_, opt)| {
                    if let EdnsOption::Subnet(s) = opt {
                        Some(*s)
                    } else {
                        None
                    }
                })
            })
            .unwrap();
        assert_eq!(emitted.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 160, 0)));
        Ok(())
    }

    #[tokio::test]
    async fn fakedns_has_distinct_policy_from_real_servers_under_parallel_query() -> Result<()> {
        let resolver = compile(serde_json::json!({
            "enableParallelQuery": true,
            "servers": ["1.1.1.1", "fakedns"]
        }))?;
        assert_ne!(
            resolver.servers[0].policy, resolver.servers[1].policy,
            "FakeDns must not share a parallel-query policy group with real upstream servers"
        );

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let port = udp.local_addr()?.port();
        let real_ip = Ipv4Addr::new(203, 0, 113, 55);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp.recv_from(&mut buf).await?;
            tokio::time::sleep(Duration::from_millis(30)).await;
            let req = Message::from_vec(&buf[..len])?;
            let query = req.queries[0].clone();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_available = true;
            resp.add_query(query.clone());
            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(hickory_proto::rr::rdata::A(real_ip)),
            ));
            udp.send_to(&resp.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });

        let live = compile(serde_json::json!({
            "enableParallelQuery": true,
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "servers": [
                {"address": "127.0.0.1", "port": port},
                "fakedns"
            ]
        }))?;
        let ips = live
            .lookup_with(
                "real-wins.test",
                false,
                true,
                |_, _| Some(Default::default()),
                |_, _| Some(Default::default()),
            )
            .await?;
        assert_eq!(ips, vec![IpAddr::V4(real_ip)]);
        server_task.await??;
        Ok(())
    }

    #[test]
    fn parse_fast_reply_detects_edns_extended_rcode_badvers() -> Result<()> {
        let qname: &[u8] = b"\x07example\x04test\x00";
        let mut pkt = Vec::new();
        // Header: id=0x1234, QR=1 RD=1 RA=1 RCODE=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=1
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&[0x81, 0x80]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Question
        pkt.extend_from_slice(qname);
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        // Additional OPT RR: root(0), TYPE=41, CLASS=1232, TTL=[ext_rcode=1, ver=0, flags=0, 0], RDLEN=0
        let opt_ttl_offset = pkt.len() + 5;
        pkt.push(0x00);
        pkt.extend_from_slice(&41u16.to_be_bytes());
        pkt.extend_from_slice(&1232u16.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&0u16.to_be_bytes());

        assert_eq!(
            parse_fast_reply(&pkt, 0x1234, qname, DNS_TYPE_A),
            FastParseStatus::Fallback,
            "BADVERS (extended RCODE 16) must not be classified as empty NOERROR"
        );
        let reply = checked_wire_reply(
            &pkt,
            0x1234,
            WireQuery::Fast {
                qname_wire: qname,
                domain: "example.test",
                qtype: DNS_TYPE_A,
            },
        )?;
        assert!(!reply.is_ok_noerror());
        match reply {
            ExchangeReply::Slow(msg) => assert_eq!(u16::from(msg.metadata.response_code), 16),
            ExchangeReply::Fast(_) => bail!("expected slow fallback for extended RCODE"),
        }

        // Clearing the upper extended RCODE byte restores fast-path NOERROR parsing.
        pkt[opt_ttl_offset] = 0x00;
        assert_eq!(
            parse_fast_reply(&pkt, 0x1234, qname, DNS_TYPE_A),
            FastParseStatus::Parsed(FastReply::Answer {
                ips: Vec::new(),
                ttl: 0,
                next_cname: None,
            })
        );
        Ok(())
    }

    #[test]
    fn https_and_h3_parse_preserves_non_default_object_port_in_authority() -> Result<()> {
        let doh = HttpsUpstream::parse("https://dns.example/dns-query", Some(8443), false)?;
        assert_eq!(doh.tls.port, 8443);
        assert_eq!(doh.uri.authority().unwrap().as_str(), "dns.example:8443");
        assert_eq!(doh.uri.path(), "/dns-query");

        let doh_v6 =
            HttpsUpstream::parse("https://[2606:4700:4700::1111]/dns-query", Some(8443), true)?;
        assert_eq!(
            doh_v6.uri.authority().unwrap().as_str(),
            "[2606:4700:4700::1111]:8443"
        );
        assert!(doh_v6.local);

        let doh_default = HttpsUpstream::parse("https://dns.example/dns-query", Some(443), false)?;
        assert_eq!(doh_default.uri.authority().unwrap().as_str(), "dns.example");

        let h3 = H3Upstream::parse("dns.example/dns-query", Some(8443), false)?;
        assert_eq!(h3.port, 8443);
        assert_eq!(h3.uri.authority().unwrap().as_str(), "dns.example:8443");
        assert_eq!(h3.uri.path(), "/dns-query");

        let h3_v6 = H3Upstream::parse("[2606:4700:4700::1111]/dns-query", Some(8443), true)?;
        assert_eq!(
            h3_v6.uri.authority().unwrap().as_str(),
            "[2606:4700:4700::1111]:8443"
        );

        let h3_default = H3Upstream::parse("dns.example/dns-query", Some(443), false)?;
        assert_eq!(h3_default.uri.authority().unwrap().as_str(), "dns.example");
        Ok(())
    }

    #[tokio::test]
    async fn tcp_exchange_does_not_overread_coalesced_responses() -> Result<()> {
        let (mut client, mut server) = tokio::io::duplex(4096);

        let make_query_and_framed_reply =
            |id: u16, domain: &str, ip: Ipv4Addr| -> Result<(Vec<u8>, Vec<u8>)> {
                let name = Name::from_ascii(format!("{domain}."))?;
                let q = Query::query(name.clone(), RecordType::A);
                let mut req = Message::new(id, MessageType::Query, OpCode::Query);
                req.metadata.recursion_desired = true;
                req.add_query(q.clone());

                let mut resp = Message::new(id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_available = true;
                resp.add_query(q);
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    name,
                    60,
                    RData::A(hickory_proto::rr::rdata::A(ip)),
                ));
                let resp_wire = resp.to_vec()?;
                let mut framed = Vec::with_capacity(2 + resp_wire.len());
                framed.extend_from_slice(&(resp_wire.len() as u16).to_be_bytes());
                framed.extend_from_slice(&resp_wire);
                Ok((req.to_vec()?, framed))
            };

        let (req1, framed1) =
            make_query_and_framed_reply(0x1111, "first.test", Ipv4Addr::new(192, 0, 2, 1))?;
        let (req2, framed2) =
            make_query_and_framed_reply(0x2222, "second.test", Ipv4Addr::new(192, 0, 2, 2))?;

        // Deliver both framed replies coalesced in a single write.
        let mut combined = Vec::with_capacity(framed1.len() + framed2.len());
        combined.extend_from_slice(&framed1);
        combined.extend_from_slice(&framed2);
        server.write_all(&combined).await?;

        let q1 = Query::query(Name::from_ascii("first.test.")?, RecordType::A);
        let q2 = Query::query(Name::from_ascii("second.test.")?, RecordType::A);

        let reply1 = tcp_exchange(
            &mut client,
            QueryBytes::Raw(&req1),
            0x1111,
            WireQuery::Slow(&q1),
        )
        .await?;
        let reply2 = tcp_exchange(
            &mut client,
            QueryBytes::Raw(&req2),
            0x2222,
            WireQuery::Slow(&q2),
        )
        .await?;

        match reply1 {
            ExchangeReply::Slow(msg) => {
                assert_eq!(msg.answers.len(), 1);
                assert_eq!(
                    msg.answers[0].data,
                    RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 1)))
                );
            }
            ExchangeReply::Fast(_) => bail!("expected Slow reply"),
        }
        match reply2 {
            ExchangeReply::Slow(msg) => {
                assert_eq!(msg.answers.len(), 1);
                assert_eq!(
                    msg.answers[0].data,
                    RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 2)))
                );
            }
            ExchangeReply::Fast(_) => bail!("expected Slow reply"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn system_cache_normalizes_case_while_preserving_fqdn_trailing_dot() -> Result<()> {
        let cache = SystemCache::default();
        let expected_fqdn = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))];
        cache.insert("Example.COM.", Some(&expected_fqdn));

        assert_eq!(
            cache.get_fresh("example.com.").as_deref(),
            Some(&expected_fqdn[..])
        );
        // Trailing dot stays distinct for OS search-domain semantics.
        assert!(cache.get_fresh("example.com").is_none());
        assert_eq!(
            cache
                .resolve("Example.Com.", Duration::from_secs(1))
                .await?
                .as_ref(),
            &expected_fqdn
        );
        Ok(())
    }
}
