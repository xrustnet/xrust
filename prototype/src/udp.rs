use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicU64, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, timeout};
use uuid::Uuid;

const UDP_SLAB_CAP: usize = 256 * 1024;

thread_local! {
    static UDP_SLAB: std::cell::RefCell<BytesMut> = std::cell::RefCell::new(BytesMut::new());
}

struct RouteEntry {
    sender: Sender,
    meter: Meter,
    active: Arc<AtomicBool>,
    abort: Option<tokio::task::AbortHandle>,
    published: bool,
    published_epoch: u64,
}

/// Policy-based rejection (e.g. `xudpProxyUDP443: "reject"`) that must not be
/// counted as an outbound dial/transport failure by the balancer.
#[derive(Debug)]
struct PolicyRejected(&'static str);

impl std::fmt::Display for PolicyRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for PolicyRejected {}

use crate::backend::{Backend, Flow, Tunnel, vision_cascade};
use crate::egress::{Egress, VlessStream, put_socks_target};
use crate::go_router::read_response_hint;
use crate::routing::Target;
use crate::sniff::{Detected, QuicProbe, Sniffing};
use crate::state::{Meter, Traffic};
use crate::vless::{put_target, read_target, vision_first};

const UDP_IDLE: Duration = Duration::from_secs(120);
const MAX_DATAGRAM: usize = 65_507;
const DEFAULT_MAX_DESTINATIONS: usize = 256;

fn parse_max_destinations(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_DESTINATIONS)
}

fn max_destinations() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        parse_max_destinations(std::env::var("XRUST_UDP_MAX_DESTINATIONS").ok().as_deref())
    })
}

tokio::task_local! {
    /// Policy level of the session's user. Scoped by an inbound around
    /// [`relay`]/[`relay_packets`] (the routes are opened inside that task);
    /// unset means level 0.
    pub(crate) static USER_LEVEL: u32;
}

fn user_level() -> u32 {
    USER_LEVEL.try_with(|level| *level).unwrap_or(0)
}

pub struct ContextInfo<'a> {
    pub backend: &'a Backend,
    pub traffic: Arc<Traffic>,
    pub flow: Flow<'a>,
    pub sniffing: &'a Sniffing,
}

enum Sender {
    Datagram(Arc<UdpSocket>, SocketAddr),
    Socks(Arc<UdpSocket>, Target),
    Shadowsocks(Arc<UdpSocket>, crate::shadowsocks::Remote, Target),
    Stream(
        Box<dyn AsyncWrite + Send + Unpin>,
        Option<(Target, bool)>,
        bool,
    ),
    Smux(tokio::io::WriteHalf<Box<dyn Tunnel>>, Target),
    Mux(crate::mux::MuxUdpSender, Target),
    ReverseMux(crate::reverse::ReverseUdpSender, Target),
    Hysteria(crate::hysteria_out::Session, Target),
    WireGuard(crate::wireguard::UdpSender),
    Dns(mpsc::Sender<Vec<u8>>),
    Masque(mpsc::Sender<Bytes>),
}

impl Sender {
    /// Sends one datagram without flushing `Sender::Stream`; callers batching
    /// bursts call [`Sender::flush_if_dirty`] once per burst.
    async fn send_buffered(&mut self, payload: &[u8], scratch: &mut Vec<u8>) -> Result<usize> {
        match self {
            Self::Dns(tx) => {
                tx.send(payload.to_vec())
                    .await
                    .map_err(|_| anyhow::anyhow!("DNS outbound closed"))?;
                Ok(payload.len())
            }
            Self::Masque(tx) => {
                tx.send(Bytes::copy_from_slice(payload))
                    .await
                    .map_err(|_| anyhow::anyhow!("MASQUE UDP tunnel closed"))?;
                Ok(payload.len())
            }
            Self::Smux(sender, target) => {
                crate::smux::datagram_into(Some(target), payload, scratch)?;
                sender.write_all(scratch).await?;
                if scratch.capacity() > 2 * MAX_DATAGRAM {
                    *scratch = Vec::new();
                }
                Ok(payload.len())
            }
            Self::Mux(sender, target) => {
                sender.send(target, payload).await?;
                Ok(payload.len())
            }
            Self::ReverseMux(sender, target) => {
                sender.send(target, payload).await?;
                Ok(payload.len())
            }
            Self::Hysteria(session, target) => {
                session.send(target, payload).await?;
                Ok(payload.len())
            }
            Self::WireGuard(sender) => {
                sender.send(payload).await?;
                Ok(payload.len())
            }
            Self::Datagram(socket, dest) => Ok(socket.send_to(payload, *dest).await?),
            Self::Socks(socket, target) => {
                scratch.clear();
                scratch.reserve(3 + 260 + payload.len());
                scratch.extend_from_slice(&[0, 0, 0]);
                put_socks_target(scratch, target)?;
                scratch.extend_from_slice(payload);
                socket.send(scratch).await?;
                if scratch.capacity() > 2 * MAX_DATAGRAM {
                    *scratch = Vec::new();
                }
                Ok(payload.len())
            }
            Self::Shadowsocks(socket, remote, target) => {
                remote.seal_datagram_into(target, payload, scratch)?;
                socket.send(scratch).await?;
                if scratch.capacity() > 2 * MAX_DATAGRAM {
                    *scratch = Vec::new();
                }
                Ok(payload.len())
            }
            Self::Stream(socket, xudp, dirty) => {
                ensure!(payload.len() <= MAX_DATAGRAM, "oversized UDP packet");
                scratch.clear();
                scratch.reserve(payload.len() + 32);
                if let Some((target, first)) = xudp {
                    scratch.extend_from_slice(&[0, 0, 0, 0, if *first { 1 } else { 2 }, 1]);
                    if *first {
                        scratch.push(2);
                        put_target(scratch, target);
                        *first = false;
                    }
                    let metadata_len = (scratch.len() - 2) as u16;
                    scratch[..2].copy_from_slice(&metadata_len.to_be_bytes());
                }
                scratch.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                scratch.extend_from_slice(payload);
                socket.write_all(scratch).await?;
                *dirty = true;
                if scratch.capacity() > 2 * MAX_DATAGRAM {
                    *scratch = Vec::new();
                }
                Ok(payload.len())
            }
        }
    }

    fn is_dirty_stream(&self) -> bool {
        matches!(self, Self::Stream(_, _, true))
    }

    async fn flush_if_dirty(&mut self) -> Result<()> {
        if let Self::Stream(socket, _, dirty) = self
            && *dirty
        {
            *dirty = false;
            socket.flush().await?;
        }
        Ok(())
    }

    #[cfg(test)]
    async fn send(&mut self, payload: &[u8]) -> Result<usize> {
        let mut scratch = Vec::new();
        let n = self.send_buffered(payload, &mut scratch).await?;
        self.flush_if_dirty().await?;
        Ok(n)
    }
}

pub(crate) struct Packet {
    pub target: Target,
    pub data: Bytes,
}

/// Where the replies of [`relay_packets`] go.
#[derive(Clone)]
pub(crate) enum Replies {
    Packets(mpsc::Sender<Packet>),
    /// Straight into a Mux connection's writer queue as sub-stream `id`'s
    /// reply: no hop through the sub-stream's task.
    Mux(mpsc::Sender<crate::mux::Reply>, u16),
    /// Sealed and sent on the inbound's socket right away.
    Datagram(Arc<DatagramSink>),
    /// Encoded into a Hysteria session's QUIC datagrams right away.
    Hysteria(Arc<crate::hysteria::Replies>),
    /// Encoded into a TUIC v5 session's QUIC datagrams/streams right away.
    Tuic(Arc<crate::tuic::Replies>),
    /// Encoded into a ShadowQUIC session's QUIC datagrams/streams right away.
    ShadowQuic(Arc<crate::shadowquic::Replies>),
    /// Straight into a WireGuard inbound actor's reply queue: no intermediate forwarding task.
    WireGuard(
        mpsc::Sender<crate::wireguard::InboundUdpReply>,
        usize,
        SocketAddr,
    ),
    /// Straight into a TUN inbound actor's reply queue: no intermediate forwarding task.
    Tun(mpsc::Sender<crate::tun::TunUdpReply>, SocketAddr),
}

impl Replies {
    async fn send(&self, packet: Packet) -> Result<(), ()> {
        match self {
            Self::Packets(sender) => sender.send(packet).await.map_err(drop),
            Self::Mux(sender, id) => sender
                .send(crate::mux::Reply::Udp(*id, packet))
                .await
                .map_err(drop),
            Self::Datagram(sink) => {
                sink.send(&packet).await;
                Ok(())
            }
            Self::Hysteria(replies) => replies.send(packet).await,
            Self::Tuic(replies) => replies.send(packet).await,
            Self::ShadowQuic(replies) => replies.send(packet).await,
            Self::WireGuard(sender, peer_idx, dst) => {
                if let crate::routing::Host::Ip(reply_ip) = packet.target.host {
                    sender
                        .send(crate::wireguard::InboundUdpReply {
                            peer_idx: *peer_idx,
                            src: SocketAddr::new(reply_ip, packet.target.port),
                            dst: *dst,
                            data: packet.data,
                        })
                        .await
                        .map_err(drop)?;
                }
                Ok(())
            }
            Self::Tun(sender, dst) => {
                if let crate::routing::Host::Ip(reply_ip) = packet.target.host {
                    sender
                        .send(crate::tun::TunUdpReply {
                            src: SocketAddr::new(reply_ip, packet.target.port),
                            dst: *dst,
                            data: packet.data,
                        })
                        .await
                        .map_err(drop)?;
                }
                Ok(())
            }
        }
    }
}

/// Seals a reply into the buffer and names its destination; None drops it.
pub(crate) type Seal = dyn Fn(&Packet, &mut Vec<u8>) -> Option<SocketAddr> + Send + Sync;

/// Replies sealed and sent on a datagram socket by whichever task has them
/// (the route's receiver), without a hop through the session's task.
pub(crate) struct DatagramSink {
    socket: Arc<UdpSocket>,
    seal: Box<Seal>,
}

impl DatagramSink {
    pub(crate) fn new(socket: Arc<UdpSocket>, seal: Box<Seal>) -> Self {
        Self { socket, seal }
    }

    /// One unsendable reply is lost, as any datagram may be; the session goes on.
    async fn send(&self, packet: &Packet) {
        thread_local! {
            static WIRE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        // Sealed into a per-thread buffer and sent at once; only a full socket
        // buffer makes the reply wait, in a buffer of its own.
        let waiting = WIRE.with_borrow_mut(|wire| {
            let peer = (self.seal)(packet, wire)?;
            let waiting = match self.socket.try_send_to(wire, peer) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => Some((wire.clone(), peer)),
                _ => None,
            };
            if wire.capacity() > 2 * MAX_DATAGRAM {
                *wire = Vec::new();
            }
            waiting
        });
        if let Some((wire, peer)) = waiting {
            let _ = self.socket.send_to(&wire, peer).await;
        }
    }
}

impl From<mpsc::Sender<Packet>> for Replies {
    fn from(sender: mpsc::Sender<Packet>) -> Self {
        Self::Packets(sender)
    }
}

const DIRECT_SLOTS: usize = 4;

/// A shortcut from a Mux connection's reader to up to `DIRECT_SLOTS` direct UDP
/// routes of a sub-stream: the reader sends there itself instead of waking the
/// sub-stream's task, but only while nothing it queued for that task is still
/// unsent, so datagrams keep their order.
#[derive(Default)]
pub(crate) struct Direct {
    routes: std::sync::RwLock<[Option<DirectRoute>; DIRECT_SLOTS]>,
    count: AtomicUsize,
    /// Monotonically incremented whenever a slot is removed so cached
    /// `RouteEntry::published` flags detect transient withdrawals without
    /// taking `routes.read()` on every burst-queued packet.
    epoch: AtomicU64,
    /// Packets handed to the sub-stream's relay and not yet done with.
    queued: AtomicUsize,
    /// A route whose send failed here, for the relay to drop as it drops
    /// routes that fail in its own hands.
    broken: std::sync::Mutex<Option<Target>>,
    has_broken: AtomicBool,
}

struct DirectRoute {
    target: Target,
    socket: Arc<UdpSocket>,
    dest: SocketAddr,
    meter: Meter,
    active: Arc<AtomicBool>,
}

impl Direct {
    /// Sends `data` to `target` on a published route; false when the
    /// packet must go through the relay instead.
    pub(crate) fn try_send(&self, target: &Target, data: &[u8]) -> bool {
        if self.count.load(Acquire) == 0 || self.queued.load(Acquire) != 0 {
            return false;
        }
        let failed_idx = {
            let slots = self.routes.read().unwrap();
            let Some((idx, route)) = slots.iter().enumerate().find_map(|(i, slot)| {
                slot.as_ref()
                    .filter(|r| r.target == *target)
                    .map(|r| (i, r))
            }) else {
                return false;
            };
            // Shaped traffic waits in the relay; the reader never sleeps.
            if route.meter.shape_chunk_limit(true).is_some() {
                return false;
            }
            match route.socket.try_send_to(data, route.dest) {
                Ok(sent) => {
                    route.active.store(true, Relaxed);
                    route.meter.add(sent, true);
                    return true;
                }
                // A full buffer: the relay waits for room.
                Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
                // As in the relay, the packet is lost and the route goes.
                Err(_) => idx,
            }
        };
        let mut slots = self.routes.write().unwrap();
        let broken = if slots[failed_idx]
            .as_ref()
            .is_some_and(|r| r.target == *target)
        {
            self.count.fetch_sub(1, Release);
            self.epoch.fetch_add(1, Release);
            slots[failed_idx].take().map(|r| r.target)
        } else {
            None
        };
        drop(slots);
        if broken.is_some() {
            *self.broken.lock().unwrap() = broken;
            self.has_broken.store(true, Release);
        }
        true
    }

    /// The route that failed in [`Direct::try_send`], once.
    fn take_broken(&self) -> Option<Target> {
        if !self.has_broken.swap(false, Acquire) {
            return None;
        }
        self.broken.lock().unwrap().take()
    }

    /// Counts a packet handed to the relay.
    pub(crate) fn queue(&self) {
        self.queued.fetch_add(1, AcqRel);
    }

    /// Takes back [`Direct::queue`] for a packet that was not queued after all.
    pub(crate) fn unqueue(&self) {
        self.done(1);
    }

    fn done(&self, packets: usize) {
        if packets != 0 {
            self.queued.fetch_sub(packets, AcqRel);
        }
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Acquire)
    }

    /// Publishes the route of `target` if a slot is free and it is not already cached.
    fn publish(&self, target: &Target, entry: &mut RouteEntry) {
        let Sender::Datagram(socket, dest) = &entry.sender else {
            return;
        };
        if self.count.load(Relaxed) >= DIRECT_SLOTS {
            return;
        }
        let mut slots = self.routes.write().unwrap();
        if slots
            .iter()
            .any(|s| s.as_ref().is_some_and(|r| r.target == *target))
        {
            entry.published = true;
            entry.published_epoch = self.epoch.load(Acquire);
            return;
        }
        if let Some(empty) = slots.iter_mut().find(|s| s.is_none()) {
            *empty = Some(DirectRoute {
                target: target.clone(),
                socket: socket.clone(),
                dest: *dest,
                meter: entry.meter.clone(),
                active: entry.active.clone(),
            });
            self.count.fetch_add(1, Release);
            entry.published = true;
            entry.published_epoch = self.epoch.load(Acquire);
        }
    }

    /// Withdraws the route of `target` (all routes when None).
    fn forget(&self, target: Option<&Target>) {
        if self.count.load(Acquire) == 0 {
            return;
        }
        let mut slots = self.routes.write().unwrap();
        let mut removed = 0usize;
        for slot in slots.iter_mut() {
            if slot
                .as_ref()
                .is_some_and(|route| target.is_none_or(|t| route.target == *t))
            {
                *slot = None;
                removed += 1;
            }
        }
        if removed != 0 {
            self.count.fetch_sub(removed, Release);
            self.epoch.fetch_add(1, Release);
        }
    }
}

/// Withdraws the shortcut when the relay ends, even if it is aborted.
struct Withdraw<'a>(&'a Direct);

impl Drop for Withdraw<'_> {
    fn drop(&mut self) {
        self.0.forget(None);
    }
}

/// Last-activity clock of one UDP session, shared by the uplink and downlink halves.
pub(crate) struct Activity {
    start: tokio::time::Instant,
    last_ms: std::sync::atomic::AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            last_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        self.touch_at(tokio::time::Instant::now());
    }

    pub(crate) fn touch_at(&self, now: tokio::time::Instant) {
        let ms = u64::try_from(now.saturating_duration_since(self.start).as_millis())
            .unwrap_or(u64::MAX);
        // Avoid dirtying the shared cache line when multiple chunks/packets
        // arrive within the same millisecond across uplink/downlink threads.
        if self.last_ms.load(std::sync::atomic::Ordering::Relaxed) != ms {
            self.last_ms.store(ms, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(crate) fn deadline(&self, idle: Duration) -> tokio::time::Instant {
        let last = self.last_ms.load(std::sync::atomic::Ordering::Relaxed);
        self.start + Duration::from_millis(last) + idle
    }
}

/// Resolves once no traffic moved for `idle`. One timer, re-armed only when it fires.
pub(crate) async fn until_idle(activity: &Activity, idle: Duration) {
    let sleep = tokio::time::sleep_until(activity.deadline(idle));
    tokio::pin!(sleep);
    loop {
        (&mut sleep).await;
        let deadline = activity.deadline(idle);
        if deadline <= tokio::time::Instant::now() {
            return;
        }
        sleep.as_mut().reset(deadline);
    }
}

struct PendingQuic {
    probe: QuicProbe,
    packets: Vec<Bytes>,
    deadline: Instant,
}

pub async fn relay(
    reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut target: Option<Target>,
    ctx: ContextInfo<'_>,
    vision: Option<Uuid>,
) -> Result<()> {
    let mut reader = BufReader::with_capacity(8 * 1024, reader);
    let xudp = target.is_none();
    let udp_idle = ctx.traffic.policy.conn_idle_timeout().min(UDP_IDLE);
    let (sender, mut replies) = mpsc::channel::<Packet>(64);
    let (input, packets) = mpsc::channel::<Packet>(64);
    // Downlink traffic keeps the session alive too (Go ActivityTimer).
    let downlink = Arc::new(AtomicBool::new(false));
    let uplink_downlink = downlink.clone();
    let read = async move {
        // One idle timer for the session: packets only move `last`, and the
        // timer is re-armed when it fires early.
        let mut last = Instant::now();
        let idle = tokio::time::sleep(udp_idle);
        tokio::pin!(idle);
        loop {
            let packet = {
                let next = read_packet(&mut reader, xudp, &mut target);
                tokio::pin!(next);
                loop {
                    tokio::select! {
                        result = next.as_mut() => break result?,
                        () = &mut idle => {
                            if last.elapsed() < udp_idle {
                                idle.as_mut().reset(last + udp_idle);
                            } else if uplink_downlink.swap(false, Relaxed) {
                                last = Instant::now();
                                idle.as_mut().reset(last + udp_idle);
                            } else {
                                bail!("UDP session idle");
                            }
                        }
                    }
                }
            };
            last = Instant::now();
            let Some(packet) = packet else { break };
            if input.send(packet).await.is_err() {
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut first = vision;
        let mut batch = Vec::new();
        while let Some(packet) = replies.recv().await {
            downlink.store(true, Relaxed);
            if let Some(user) = first.take() {
                let mut frame = Vec::new();
                put_reply_frame(&mut frame, xudp, packet);
                vision_first(&mut writer, user, &frame).await?;
            } else {
                // Replies already queued go out with one write and one flush.
                crate::mux::write_queued(
                    &mut writer,
                    packet,
                    &mut replies,
                    &mut batch,
                    |_| None,
                    |packet, out| put_reply_frame(out, xudp, packet),
                )
                .await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = async { tokio::try_join!(read, relay_packets(packets, sender, &ctx)).map(|_| ()) } => result,
        result = receive => result,
    }
}

/// Appends a reply as a VLESS UDP frame: XUDP (metadata with the source
/// address) or plain (length and payload). Oversized datagrams are dropped
/// rather than emitted with a truncated 16-bit length prefix.
fn put_reply_frame(out: &mut Vec<u8>, xudp: bool, packet: Packet) {
    if packet.data.len() > MAX_DATAGRAM {
        return;
    }
    if xudp {
        let start = out.len();
        out.extend_from_slice(&[0, 0, 0, 0, 2, 1, 2]);
        put_target(out, &packet.target);
        let metadata_len = (out.len() - start - 2) as u16;
        out[start..start + 2].copy_from_slice(&metadata_len.to_be_bytes());
    }
    out.extend_from_slice(&(packet.data.len() as u16).to_be_bytes());
    out.extend_from_slice(&packet.data);
}

pub(crate) async fn relay_packets(
    packets: mpsc::Receiver<Packet>,
    sender: impl Into<Replies>,
    ctx: &ContextInfo<'_>,
) -> Result<()> {
    relay_packets_with(packets, sender.into(), ctx, None).await
}

/// [`relay_packets`] that publishes a direct route in `direct` for the
/// caller's shortcut.
pub(crate) async fn relay_packets_with(
    mut packets: mpsc::Receiver<Packet>,
    sender: Replies,
    ctx: &ContextInfo<'_>,
    direct: Option<&Direct>,
) -> Result<()> {
    let _withdraw = direct.map(Withdraw);
    let result = relay_packets_inner(&mut packets, sender, ctx, direct).await;
    // Close explicitly so a caller holding the matching `Sender` sees
    // `is_closed()` as soon as the relay ends, even on error or idle exit.
    packets.close();
    drop(packets);
    result
}

async fn relay_packets_inner(
    packets: &mut mpsc::Receiver<Packet>,
    sender: Replies,
    ctx: &ContextInfo<'_>,
    direct: Option<&Direct>,
) -> Result<()> {
    let mut sockets = HashMap::<Target, RouteEntry>::new();
    let mut torrent_sockets = HashMap::<Target, RouteEntry>::new();
    let mut mux_sessions =
        HashMap::<Arc<str>, (crate::mux::MuxUdpSender, tokio::task::AbortHandle)>::new();
    let mut pending = HashMap::<Target, PendingQuic>::new();
    let mut receivers = JoinSet::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(60));
    cleanup.set_missed_tick_behavior(MissedTickBehavior::Skip);
    cleanup.tick().await;
    let mut scratch = Vec::new();
    // Packets taken from the queue in the last turn, done with now.
    let mut taken = 0;
    loop {
        if let Some(direct) = direct {
            direct.done(std::mem::take(&mut taken));
            if let Some(target) = direct.take_broken() {
                // The direct shortcut carries a BitTorrent route just like any
                // other one; withdraw the owning entry from whichever table
                // holds it, not only from `sockets`.
                withdraw_route(&target, &mut sockets, &mut torrent_sockets, Some(direct));
            }
        }
        let route_count = sockets.len() + torrent_sockets.len();
        let deadline = pending
            .iter()
            .min_by_key(|(_, entry)| entry.deadline)
            .map(|(target, entry)| (target.clone(), entry.deadline));
        let (target, frames, detected) = tokio::select! {
            _ = receivers.join_next(), if !receivers.is_empty() => continue,
            _ = cleanup.tick(), if !sockets.is_empty() || !torrent_sockets.is_empty() => {
                let sweep = |routes: &mut HashMap<Target, RouteEntry>| {
                    routes.retain(|target, entry| {
                        if entry.active.swap(false, Relaxed) {
                            true
                        } else {
                            if let Some(abort) = &entry.abort {
                                abort.abort();
                            }
                            if let Some(direct) = direct {
                                direct.forget(Some(target));
                            }
                            false
                        }
                    });
                };
                sweep(&mut sockets);
                sweep(&mut torrent_sockets);
                continue;
            }
            _ = async {
                if let Some((_, deadline)) = deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if deadline.is_some() => {
                let (target, _) = deadline.expect("pending QUIC deadline");
                let frames = pending
                    .remove(&target)
                    .expect("pending QUIC target")
                    .packets;
                (
                    target,
                    frames,
                    Detected {
                        protocol: "quic",
                        domain: None,
                    },
                )
            }
            packet = packets.recv() => match packet {
                Some(packet) => {
                    // The common case first: destinations with a route, for
                    // this packet and whatever is already queued behind it.
                    let mut next = Some(packet);
                    let mut unrouted = None;
                    let mut stream_dirty = false;
                    while let Some(packet) = next.take() {
                        taken += 1;
                        match send_routed(
                            packet,
                            ctx,
                            &mut sockets,
                            &mut torrent_sockets,
                            direct,
                            &mut scratch,
                        )
                        .await
                        {
                            Ok(dirty) => {
                                stream_dirty |= dirty;
                            }
                            Err(packet) => {
                                unrouted = Some(packet);
                                break;
                            }
                        }
                        if taken < DRAIN_LIMIT {
                            next = packets.try_recv().ok();
                        }
                    }
                    if stream_dirty {
                        flush_dirty_streams(&mut sockets, &mut torrent_sockets, direct).await;
                    }
                    let Some(packet) = unrouted else { continue };
                    classify(
                        packet,
                        ctx,
                        &mut sockets,
                        &mut torrent_sockets,
                        &mut pending,
                        route_count,
                        &mut scratch,
                    )
                    .await?
                }
                None => return Ok(()),
            }
        };
        if frames.is_empty() {
            continue;
        }
        let routes = if detected.protocol == "bittorrent" {
            &mut torrent_sockets
        } else {
            &mut sockets
        };
        if !routes.contains_key(&target) {
            // A refused destination or a full table drops this packet only;
            // the other destinations of the session keep working.
            let limit = max_destinations();
            if route_count + pending.len() >= limit {
                crate::log::warn_with("proxy/udp", || {
                    format!(
                        "UDP session destination limit ({limit}) reached; dropping packet to {}",
                        target.authority()
                    )
                });
                continue;
            }
            let route = match timeout(
                Duration::from_secs(5),
                open(
                    ctx,
                    &target,
                    &detected,
                    &mut receivers,
                    &mut mux_sessions,
                    sender.clone(),
                ),
            )
            .await
            {
                Ok(Ok(route)) => route,
                Ok(Err(_)) | Err(_) => continue,
            };
            routes.insert(target.clone(), route);
        }
        let entry = routes.get_mut(&target).expect("UDP route exists");
        entry.active.store(true, Relaxed);
        let mut failed = false;
        for data in frames {
            match entry.sender.send_buffered(&data, &mut scratch).await {
                Ok(sent) => {
                    entry.meter.add(sent, true);
                    entry.meter.shape(sent, true).await;
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed && entry.sender.flush_if_dirty().await.is_err() {
            failed = true;
        }
        if failed {
            if let Some(mut removed) = routes.remove(&target) {
                removed.published = false;
                if let Some(abort) = removed.abort {
                    abort.abort();
                }
            }
            if let Some(direct) = direct {
                direct.forget(Some(&target));
            }
        } else if let Some(direct) = direct
            && let Some(entry) = routes.get_mut(&target)
        {
            // Only now: the frames held back while the route opened must
            // not be overtaken.
            direct.publish(&target, entry);
        }
    }
}

/// Packets taken from the queue in one turn of [`relay_packets_inner`].
const DRAIN_LIMIT: usize = 32;

/// Stops a route's receiver task and removes it from whichever destination
/// table owns it. The direct shortcut, when present, must never survive its
/// backing route.
fn withdraw_route(
    target: &Target,
    sockets: &mut HashMap<Target, RouteEntry>,
    torrent_sockets: &mut HashMap<Target, RouteEntry>,
    direct: Option<&Direct>,
) -> bool {
    let mut removed = false;
    for routes in [sockets, torrent_sockets] {
        if let Some(mut entry) = routes.remove(target) {
            entry.published = false;
            if let Some(abort) = entry.abort {
                abort.abort();
            }
            removed = true;
        }
    }
    if let Some(direct) = direct {
        direct.forget(Some(target));
    }
    removed
}

/// Flushes any `Sender::Stream` routes written during a burst drain, dropping
/// any whose flush fails.
async fn flush_dirty_streams(
    sockets: &mut HashMap<Target, RouteEntry>,
    torrent_sockets: &mut HashMap<Target, RouteEntry>,
    direct: Option<&Direct>,
) {
    let mut failed = Vec::new();
    for (target, entry) in sockets.iter_mut() {
        if entry.sender.is_dirty_stream() && entry.sender.flush_if_dirty().await.is_err() {
            failed.push(target.clone());
        }
    }
    for (target, entry) in torrent_sockets.iter_mut() {
        if entry.sender.is_dirty_stream() && entry.sender.flush_if_dirty().await.is_err() {
            failed.push(target.clone());
        }
    }
    for target in failed {
        withdraw_route(&target, sockets, torrent_sockets, direct);
    }
}

/// Sends `packet` on its destination's route, if it has one (one lookup);
/// gives the packet back otherwise. A failed send drops the route, as in
/// [`classify`]. Returns `Ok(true)` if a `Sender::Stream` needs flushing.
async fn send_routed(
    packet: Packet,
    ctx: &ContextInfo<'_>,
    sockets: &mut HashMap<Target, RouteEntry>,
    torrent_sockets: &mut HashMap<Target, RouteEntry>,
    direct: Option<&Direct>,
    scratch: &mut Vec<u8>,
) -> Result<bool, Packet> {
    if let Some(entry) = sockets.get_mut(&packet.target) {
        // Do not let an established non-BT route permanently exempt subsequent
        // BitTorrent/DHT/uTP packets sent to the same target.
        if matches!(ctx.backend, Backend::Native(_)) && ctx.sniffing.udp_bittorrent(&packet.data) {
            return Err(packet);
        }
        let (sent, dirty) = send_on(entry, &packet.data, scratch).await;
        if !sent {
            withdraw_route(&packet.target, sockets, torrent_sockets, direct);
            return Ok(false);
        }
        if let Some(direct) = direct
            && (!entry.published || entry.published_epoch != direct.epoch())
        {
            // A shortcut may have been withdrawn after a transient direct
            // failure while the relay route stayed healthy. A successful send
            // through that route makes it eligible again.
            direct.publish(&packet.target, entry);
        }
        return Ok(dirty);
    }
    if let Some(entry) = torrent_sockets.get_mut(&packet.target) {
        let (sent, dirty) = send_on(entry, &packet.data, scratch).await;
        if !sent {
            withdraw_route(&packet.target, sockets, torrent_sockets, direct);
            return Ok(false);
        }
        if let Some(direct) = direct
            && (!entry.published || entry.published_epoch != direct.epoch())
        {
            direct.publish(&packet.target, entry);
        }
        return Ok(dirty);
    }
    Err(packet)
}

/// Sends one datagram on a route; returns `(succeeded, needs_stream_flush)`.
async fn send_on(entry: &mut RouteEntry, data: &[u8], scratch: &mut Vec<u8>) -> (bool, bool) {
    entry.active.store(true, Relaxed);
    match entry.sender.send_buffered(data, scratch).await {
        Ok(sent) => {
            let dirty = entry.sender.is_dirty_stream();
            entry.meter.add(sent, true);
            entry.meter.shape(sent, true).await;
            (true, dirty)
        }
        Err(_) => (false, false),
    }
}

async fn classify(
    packet: Packet,
    ctx: &ContextInfo<'_>,
    sockets: &mut HashMap<Target, RouteEntry>,
    torrent_sockets: &mut HashMap<Target, RouteEntry>,
    pending: &mut HashMap<Target, PendingQuic>,
    route_count: usize,
    scratch: &mut Vec<u8>,
) -> Result<(Target, Vec<Bytes>, Detected)> {
    let Packet { target, data } = packet;
    let native = matches!(ctx.backend, Backend::Native(_));
    if !torrent_sockets.contains_key(&target) && native && ctx.sniffing.udp_bittorrent(&data) {
        return Ok((
            target,
            vec![data],
            Detected {
                protocol: "bittorrent",
                domain: None,
            },
        ));
    }
    // A target that already has a socket keeps it: a second outbound socket
    // would break a µTP stream whose first packets were not classified.
    let routes = if sockets.contains_key(&target) {
        Some(&mut *sockets)
    } else if torrent_sockets.contains_key(&target) {
        Some(&mut *torrent_sockets)
    } else {
        None
    };
    if let Some(routes) = routes {
        if let Some(entry) = routes.get_mut(&target) {
            entry.active.store(true, Relaxed);
            let mut failed = false;
            match entry.sender.send_buffered(&data, scratch).await {
                Ok(sent) => {
                    entry.meter.add(sent, true);
                    entry.meter.shape(sent, true).await;
                    if entry.sender.flush_if_dirty().await.is_err() {
                        failed = true;
                    }
                }
                Err(_) => {
                    failed = true;
                }
            }
            if failed {
                if let Some(removed) = routes.remove(&target) {
                    if let Some(abort) = removed.abort {
                        abort.abort();
                    }
                }
            }
        }
        return Ok((target, Vec::new(), Detected::default()));
    }
    if let Some(entry) = pending.get_mut(&target) {
        let result = entry.probe.push(&data).unwrap_or(Detected {
            protocol: "quic",
            domain: None,
        });
        entry.packets.push(data);
        if result.domain.is_some() || entry.packets.len() >= 4 {
            let frames = pending
                .remove(&target)
                .expect("pending QUIC target")
                .packets;
            return Ok((target, frames, result));
        }
        return Ok((target, Vec::new(), result));
    }
    let (detected, probe) = if native {
        ctx.sniffing.udp_quic(&data)
    } else {
        (Detected::default(), None)
    };
    if let Some(probe) = probe {
        let limit = max_destinations();
        if route_count + pending.len() >= limit {
            crate::log::warn_with("proxy/udp", || {
                format!(
                    "UDP session destination limit ({limit}) reached; dropping pending QUIC packet to {}",
                    target.authority()
                )
            });
            return Ok((target, Vec::new(), detected));
        }
        pending.insert(
            target.clone(),
            PendingQuic {
                probe,
                packets: vec![data],
                deadline: Instant::now() + Duration::from_millis(200),
            },
        );
        return Ok((target, Vec::new(), detected));
    }
    // Only sniff a new destination, never a reused socket or a pending QUIC flight.
    let detected = if native && detected.protocol.is_empty() {
        ctx.sniffing.udp_protocol(&data).unwrap_or_default()
    } else {
        detected
    };
    Ok((target, vec![data], detected))
}

async fn open(
    ctx: &ContextInfo<'_>,
    target: &Target,
    detected: &Detected,
    tasks: &mut JoinSet<()>,
    mux_sessions: &mut HashMap<Arc<str>, (crate::mux::MuxUdpSender, tokio::task::AbortHandle)>,
    replies: Replies,
) -> Result<RouteEntry> {
    let flow = ctx.flow;
    let target = target.clone();
    let active = Arc::new(AtomicBool::new(true));
    match ctx.backend {
        Backend::Native(router) => {
            let route = router
                .route(&target, "udp", flow, ctx.sniffing, detected)
                .await?;
            let meter = Meter::new_with_id_level(
                ctx.traffic.clone(),
                flow.inbound,
                Some(route.tag.as_ref()),
                flow.email,
                flow.id,
                flow.peer.ip(),
                user_level(),
            );
            let dial_started = tokio::time::Instant::now();
            let opened: Result<(Sender, Option<tokio::task::AbortHandle>)> = async {
                Ok(match route.egress.as_ref() {
                    Egress::Direct(direct) => {
                        let addr = *route.addresses.first().context("no UDP destination")?;
                        let socket = Arc::new(direct.udp_socket(addr).await?);
                        let abort = tasks.spawn(receive_udp(
                            socket.clone(),
                            None,
                            target,
                            true,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (Sender::Datagram(socket, addr), Some(abort))
                    }
                    Egress::Socks(proxy) => {
                        let (control, bound) = proxy.socks_udp_associate().await?;
                        let addr = *bound
                            .addresses()
                            .await?
                            .first()
                            .context("no SOCKS UDP relay")?;
                        let socket = proxy.udp_socket(addr).await?;
                        let abort = tasks.spawn(receive_udp(
                            socket.clone(),
                            Some(control),
                            target,
                            false,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (Sender::Socks(socket, route.target), Some(abort))
                    }
                    Egress::Vless(proxy) => {
                        let mut use_xudp_mux = false;
                        if let Some(mux) = proxy.mux() {
                            if route.target.port == 443 {
                                match mux.udp443() {
                                    crate::mux::Udp443Policy::Reject => {
                                        return Err(anyhow::Error::new(PolicyRejected(
                                            "XUDP rejected UDP/443 traffic",
                                        )));
                                    }
                                    crate::mux::Udp443Policy::Skip => {}
                                    crate::mux::Udp443Policy::Allow => {
                                        use_xudp_mux = mux.xudp_enabled();
                                    }
                                }
                            } else {
                                use_xudp_mux = mux.xudp_enabled();
                            }
                        }
                        if let Some(client) = proxy.smux.as_ref().filter(|c| !c.only_tcp) {
                            let stream = client
                                .open(&route.target, true, || {
                                    proxy.open_smux_transport(router, Some(flow.peer))
                                })
                                .await?;
                            let (mut reader, writer) = tokio::io::split(stream);
                            let meter = meter.clone();
                            let active = active.clone();
                            let abort = tasks.spawn(async move {
                                while let Ok(mut packet) =
                                    crate::smux::packet(&mut reader, None).await
                                {
                                    meter.add(packet.data.len(), false);
                                    active.store(true, Relaxed);
                                    packet.target = target.clone();
                                    if replies.send(packet).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            (Sender::Smux(writer, route.target), Some(abort))
                        } else if use_xudp_mux {
                            // Multiplex all destinations of this UDP session over a single
                            // XUDP mux subsession per outbound tag (matching Xray), so
                            // multiple destinations share one GlobalID without detaching
                            // each other and replies keep their true source address from
                            // the received mux frame.
                            let mux_sender = if let Some((existing, _)) =
                                mux_sessions.get(&route.tag)
                                && !existing.is_closed()
                            {
                                existing.clone()
                            } else {
                                let mux = proxy.mux().unwrap();
                                let global_id =
                                    crate::mux::xudp_global_id(&format!("udp:{}", flow.peer));
                                let (mux_sender, mut mux_receiver) = mux
                                    .open_udp(&route.target, global_id, || {
                                        proxy
                                            .open_mux_transport_with_source(router, Some(flow.peer))
                                    })
                                    .await?;
                                let meter = meter.clone();
                                let active = active.clone();
                                let abort = tasks.spawn(async move {
                                    while let Some(packet) = mux_receiver.recv().await {
                                        meter.add(packet.data.len(), false);
                                        active.store(true, Relaxed);
                                        if replies.send(packet).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                if let Some((_, old_abort)) = mux_sessions
                                    .insert(Arc::clone(&route.tag), (mux_sender.clone(), abort))
                                {
                                    old_abort.abort();
                                }
                                mux_sender
                            };
                            (Sender::Mux(mux_sender, route.target), None)
                        } else {
                            let hint_sink = router.hint_sink(&proxy.tag);
                            let (stream, header) = proxy
                                .open_with_source(
                                    router,
                                    &route.target,
                                    if proxy.vision { 3 } else { 2 },
                                    Some(flow.peer),
                                )
                                .await?;
                            let stream: Box<dyn Tunnel> = match stream {
                                VlessStream::Plain(stream) => Box::new(stream),
                                VlessStream::Tls(stream) if proxy.vision => Box::new(
                                    vision_cascade(stream, proxy.id, header, hint_sink.clone()),
                                ),
                                VlessStream::TlsBoxed(stream) if proxy.vision => Box::new(
                                    vision_cascade(stream, proxy.id, header, hint_sink.clone()),
                                ),
                                VlessStream::Wrapped(stream) => stream,
                                VlessStream::Tls(stream) => Box::new(stream),
                                VlessStream::TlsBoxed(stream) => Box::new(stream),
                            };
                            let (reader, writer) = tokio::io::split(stream);
                            let abort = tasks.spawn(receive_stream(
                                reader,
                                !proxy.vision,
                                proxy.vision,
                                target,
                                meter.clone(),
                                active.clone(),
                                replies,
                                if proxy.vision { None } else { hint_sink },
                            ));
                            (
                                Sender::Stream(
                                    Box::new(writer),
                                    proxy.vision.then_some((route.target, true)),
                                    false,
                                ),
                                Some(abort),
                            )
                        }
                    }
                    Egress::Shadowsocks(remote) => {
                        let remote = remote.flow();
                        let socket = Arc::new(remote.udp_socket(router).await?);
                        let abort = tasks.spawn(receive_shadowsocks(
                            socket.clone(),
                            remote.clone(),
                            target,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (
                            Sender::Shadowsocks(socket, remote, route.target),
                            Some(abort),
                        )
                    }
                    Egress::Dns(dns_out) => {
                        let dns_out = dns_out.clone();
                        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                        let resolver = router.dns_resolver();
                        let meter = meter.clone();
                        let active = active.clone();
                        let abort = tasks.spawn(async move {
                            while let Some(raw) = rx.recv().await {
                                if let Ok(Some(reply)) =
                                    crate::dns::handle_dns_packet(&raw, &dns_out, resolver.as_ref())
                                        .await
                                {
                                    active.store(true, Relaxed);
                                    meter.add(reply.len(), false);
                                    if replies
                                        .send(Packet {
                                            target: target.clone(),
                                            data: Bytes::from(reply),
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        });
                        (Sender::Dns(tx), Some(abort))
                    }
                    Egress::Hysteria(server) => {
                        let (session, packets) = server.udp(router).await?;
                        let abort = tasks.spawn(receive_hysteria(
                            packets,
                            target,
                            meter.clone(),
                            active.clone(),
                            replies,
                        ));
                        (Sender::Hysteria(session, route.target), Some(abort))
                    }
                    Egress::WireGuard(wg) => {
                        let (sender, mut packets) = wg.open_udp(router, &route.target).await?;
                        let meter = meter.clone();
                        let active = active.clone();
                        let abort = tasks.spawn(async move {
                            while let Some((_src, data)) = packets.recv().await {
                                active.store(true, Relaxed);
                                meter.add(data.len(), false);
                                if replies
                                    .send(Packet {
                                        target: target.clone(),
                                        data: Bytes::from(data),
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });
                        (Sender::WireGuard(sender), Some(abort))
                    }
                    Egress::ReversePortal(portal) => {
                        let (mux_sender, mut mux_receiver) = portal.open_udp(&route.target).await?;
                        let meter = meter.clone();
                        let active = active.clone();
                        let abort = tasks.spawn(async move {
                            while let Some(mut packet) = mux_receiver.recv().await {
                                meter.add(packet.data.len(), false);
                                active.store(true, Relaxed);
                                packet.target = target.clone();
                                if replies.send(packet).await.is_err() {
                                    break;
                                }
                            }
                        });
                        (Sender::ReverseMux(mux_sender, route.target), Some(abort))
                    }
                    Egress::Masque(proxy) => {
                        let mut tunnel = proxy.connect_udp(&route.target).await?;
                        let (tx, mut rx) = mpsc::channel::<Bytes>(64);
                        let meter = meter.clone();
                        let active = active.clone();
                        let abort = tasks.spawn(async move {
                            loop {
                                tokio::select! {
                                    pkt = rx.recv() => match pkt {
                                        Some(data) => {
                                            if tunnel.send(&data).await.is_err() {
                                                break;
                                            }
                                        }
                                        None => break,
                                    },
                                    res = tunnel.recv() => match res {
                                        Ok(Some(data)) => {
                                            active.store(true, Relaxed);
                                            meter.add(data.len(), false);
                                            meter.shape(data.len(), false).await;
                                            if replies
                                                .send(Packet {
                                                    target: target.clone(),
                                                    data,
                                                })
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        _ => break,
                                    },
                                }
                            }
                        });
                        (Sender::Masque(tx), Some(abort))
                    }
                    _ => bail!("outbound does not support UDP"),
                })
            }
            .await;
            let (sender, abort) = match opened {
                Ok(ok) => {
                    router.report_dial_success(&route.tag, &route.egress, dial_started.elapsed());
                    ok
                }
                Err(err) => {
                    if err.downcast_ref::<PolicyRejected>().is_none() {
                        router.report_dial_failure(&route.tag, &route.egress);
                    }
                    return Err(err);
                }
            };
            Ok(RouteEntry {
                sender,
                meter,
                active,
                abort,
                published: false,
                published_epoch: 0,
            })
        }
        Backend::Go(router) => {
            let stream = router
                .open(flow.inbound, flow.id, flow.peer, flow.listener, &target, 2)
                .await?;
            let (reader, writer) = tokio::io::split(stream);
            let meter = Meter::new_with_id_level(
                ctx.traffic.clone(),
                flow.inbound,
                None,
                flow.email,
                flow.id,
                flow.peer.ip(),
                user_level(),
            );
            let abort = tasks.spawn(receive_stream(
                reader,
                true,
                false,
                target,
                meter.clone(),
                active.clone(),
                replies,
                None,
            ));
            Ok(RouteEntry {
                sender: Sender::Stream(Box::new(writer), None, false),
                meter,
                active,
                abort: Some(abort),
                published: false,
                published_epoch: 0,
            })
        }
    }
}

/// ICMP errors on a connected UDP socket surface as one-shot recv errors;
/// they must not end the downlink of the route.
fn transient_recv_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
    )
}

fn ensure_udp_slab(slab: &mut BytesMut) {
    slab.clear();
    if slab.capacity() < MAX_DATAGRAM {
        slab.reserve(UDP_SLAB_CAP);
    }
}

fn try_recv_scratch(socket: &UdpSocket) -> std::io::Result<Option<BytesMut>> {
    UDP_SLAB.with(|cell| {
        let mut slab = cell.borrow_mut();
        ensure_udp_slab(&mut slab);
        match socket.try_recv_buf(&mut *slab) {
            Ok(_) => Ok(Some(slab.split())),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    })
}

fn try_recv_from_scratch(socket: &UdpSocket) -> std::io::Result<Option<(Bytes, SocketAddr)>> {
    UDP_SLAB.with(|cell| {
        let mut slab = cell.borrow_mut();
        ensure_udp_slab(&mut slab);
        match socket.try_recv_buf_from(&mut *slab) {
            Ok((_, peer)) => Ok(Some((slab.split().freeze(), peer))),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    })
}

const RECV_BURST: usize = 32;

/// Validates a SOCKS5 UDP header (`[0, 0, 0, atyp, addr, port]`) and returns
/// its byte length so the caller can advance a `BytesMut` slab zero-copy.
fn socks_udp_header_len(datagram: &[u8]) -> Option<usize> {
    let rest = datagram.strip_prefix(&[0, 0, 0])?;
    let &atyp = rest.first()?;
    let offset = match atyp {
        1 => 1 + 4 + 2,
        4 => 1 + 16 + 2,
        3 => {
            let len = usize::from(*rest.get(1)?);
            let name = std::str::from_utf8(rest.get(2..2 + len)?).ok()?;
            crate::routing::validate_domain(name).ok()?;
            2 + len + 2
        }
        _ => return None,
    };
    (offset <= rest.len()).then_some(3 + offset)
}

fn try_recv_socks_scratch(socket: &UdpSocket) -> std::io::Result<Option<Option<Bytes>>> {
    UDP_SLAB.with(|cell| {
        let mut slab = cell.borrow_mut();
        ensure_udp_slab(&mut slab);
        match socket.try_recv_buf(&mut *slab) {
            Ok(_) => {
                let mut chunk = slab.split();
                let Some(header_len) = socks_udp_header_len(&chunk) else {
                    return Ok(Some(None));
                };
                chunk.advance(header_len);
                Ok(Some(Some(chunk.freeze())))
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    })
}

async fn receive_udp(
    socket: Arc<UdpSocket>,
    mut control: Option<Box<dyn crate::backend::Tunnel>>,
    target: Target,
    full_cone: bool,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
) {
    loop {
        let ready = if let Some(control) = &mut control {
            tokio::select! {
                result = socket.readable() => result,
                _ = control.read_u8() => return,
            }
        } else {
            socket.readable().await
        };
        if ready.is_err() {
            break;
        }
        for _ in 0..RECV_BURST {
            let (data, reply_target) = if full_cone && control.is_none() {
                match try_recv_from_scratch(&socket) {
                    Ok(Some((bytes, peer))) => (
                        bytes,
                        Target {
                            host: crate::routing::Host::Ip(peer.ip().to_canonical()),
                            port: peer.port(),
                        },
                    ),
                    Ok(None) => break,
                    Err(err) if transient_recv_error(&err) => continue,
                    Err(_) => return,
                }
            } else if control.is_some() {
                match try_recv_socks_scratch(&socket) {
                    Ok(Some(Some(payload))) => (payload, target.clone()),
                    Ok(Some(None)) => continue,
                    Ok(None) => break,
                    Err(err) if transient_recv_error(&err) => continue,
                    Err(_) => return,
                }
            } else {
                match try_recv_scratch(&socket) {
                    Ok(Some(bytes)) => (bytes.freeze(), target.clone()),
                    Ok(None) => break,
                    Err(err) if transient_recv_error(&err) => continue,
                    Err(_) => return,
                }
            };
            active.store(true, Relaxed);
            meter.add(data.len(), false);
            meter.shape(data.len(), false).await;
            if replies
                .send(Packet {
                    target: reply_target,
                    data,
                })
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

async fn receive_hysteria(
    mut packets: mpsc::Receiver<Bytes>,
    target: Target,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
) {
    while let Some(data) = packets.recv().await {
        active.store(true, Relaxed);
        meter.add(data.len(), false);
        meter.shape(data.len(), false).await;
        let packet = Packet {
            target: target.clone(),
            data,
        };
        if replies.send(packet).await.is_err() {
            break;
        }
    }
}

async fn receive_shadowsocks(
    socket: Arc<UdpSocket>,
    remote: crate::shadowsocks::Remote,
    target: Target,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
) {
    loop {
        if socket.readable().await.is_err() {
            break;
        }
        for _ in 0..RECV_BURST {
            let mut bytes = match try_recv_scratch(&socket) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => break,
                Err(err) if transient_recv_error(&err) => continue,
                Err(_) => return,
            };
            // A datagram that does not authenticate is noise, not the end.
            let range = {
                let base = bytes.as_ptr() as usize;
                let Ok(slice) = remote.open_datagram_in_place(&mut bytes) else {
                    continue;
                };
                if slice.is_empty() {
                    0..0
                } else {
                    let offset = slice.as_ptr() as usize - base;
                    offset..offset + slice.len()
                }
            };
            let data = bytes.freeze().slice(range);
            active.store(true, Relaxed);
            meter.add(data.len(), false);
            meter.shape(data.len(), false).await;
            let packet = Packet {
                target: target.clone(),
                data,
            };
            if replies.send(packet).await.is_err() {
                return;
            }
        }
    }
}

async fn receive_stream(
    reader: impl AsyncRead + Unpin,
    header: bool,
    xudp: bool,
    target: Target,
    meter: Meter,
    active: Arc<AtomicBool>,
    replies: Replies,
    hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
) {
    let mut reader = BufReader::with_capacity(8 * 1024, reader);
    if header {
        match read_response_hint(&mut reader).await {
            Ok(Some(hint)) => {
                if let Some((cache, tag)) = &hint_sink {
                    cache.record(tag, hint);
                }
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
    let mut default = Some(target.clone());
    while let Ok(Some(packet)) = read_packet(&mut reader, xudp, &mut default).await {
        active.store(true, Relaxed);
        meter.add(packet.data.len(), false);
        meter.shape(packet.data.len(), false).await;
        if replies
            .send(Packet {
                target: target.clone(),
                data: packet.data,
            })
            .await
            .is_err()
        {
            break;
        }
    }
}

async fn read_packet(
    reader: &mut (impl AsyncRead + Unpin),
    xudp: bool,
    default: &mut Option<Target>,
) -> Result<Option<Packet>> {
    let mut meta_buf = [0u8; 512];
    loop {
        let Some(length) = read_length(reader).await? else {
            return Ok(None);
        };
        if !xudp {
            let Some(data) = read_data(reader, length).await? else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            return Ok(Some(Packet {
                target: default.clone().context("missing UDP destination")?,
                data,
            }));
        }
        ensure!((4..=512).contains(&length), "invalid XUDP metadata length");
        reader.read_exact(&mut meta_buf[..length]).await?;
        let mut meta = &meta_buf[..length];
        ensure!(
            u16::from_be_bytes([meta[0], meta[1]]) == 0,
            "only XUDP session ID 0 is supported"
        );
        let status = meta[2];
        // Go ignores option bits other than Data/End.
        let options = meta[3] & 3;
        meta = &meta[4..];
        let target = match status {
            1 => {
                ensure!(default.is_none(), "duplicate XUDP start");
                ensure!(meta.first().copied() == Some(2), "XUDP accepts UDP only");
                meta = &meta[1..];
                let address = read_target(&mut meta).await?;
                ensure!(matches!(meta.len(), 0 | 8), "invalid XUDP start metadata");
                *default = Some(address.clone());
                Some(address)
            }
            2 => {
                ensure!(default.is_some(), "XUDP data before start");
                if meta.is_empty() {
                    default.clone()
                } else {
                    // Go: a tail not starting with network 2 is padding.
                    if meta[0] == 2 {
                        meta = &meta[1..];
                        Some(read_target(&mut meta).await?)
                    } else {
                        default.clone()
                    }
                }
            }
            3 | 4 => None,
            _ => bail!("invalid XUDP frame status"),
        };
        let data = if options & 1 != 0 {
            let length = usize::from(reader.read_u16().await?);
            read_data(reader, length)
                .await?
                .filter(|data| !data.is_empty())
        } else {
            None
        };
        if status == 3 || options & 2 != 0 {
            return Ok(None);
        }
        if let (Some(target), Some(data)) = (target, data) {
            return Ok(Some(Packet { target, data }));
        }
    }
}

async fn read_length(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<usize>> {
    let high = match reader.read_u8().await {
        Ok(byte) => byte,
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(Some(
        u16::from_be_bytes([high, reader.read_u8().await?]).into(),
    ))
}

async fn read_data(reader: &mut (impl AsyncRead + Unpin), length: usize) -> Result<Option<Bytes>> {
    if length > MAX_DATAGRAM {
        // Drain the oversized payload so the carrier stream stays synchronized
        // and subsequent valid datagrams can still be processed.
        let mut remaining = length;
        let mut discard = [0u8; 4096];
        while remaining > 0 {
            let chunk = remaining.min(discard.len());
            reader.read_exact(&mut discard[..chunk]).await?;
            remaining -= chunk;
        }
        return Ok(None);
    }
    let mut data = vec![0; length];
    reader.read_exact(&mut data).await?;
    Ok(Some(Bytes::from(data)))
}

#[cfg(test)]
mod sender_tests {
    use super::*;
    use crate::routing::Host;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};

    struct Writes(Arc<Mutex<Vec<Vec<u8>>>>);

    impl AsyncWrite for Writes {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.lock().unwrap().push(data.to_vec());
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn user_level_defaults_to_zero_and_follows_the_scope() {
        assert_eq!(user_level(), 0);
        assert_eq!(USER_LEVEL.scope(3, async { user_level() }).await, 3);
    }

    #[test]
    fn icmp_style_recv_errors_are_transient() {
        for kind in [ErrorKind::ConnectionRefused, ErrorKind::ConnectionReset] {
            assert!(transient_recv_error(&std::io::Error::from(kind)));
        }
        assert!(!transient_recv_error(&std::io::Error::from(
            ErrorKind::BrokenPipe
        )));
    }

    fn example_target() -> Target {
        Target {
            host: Host::Ip(std::net::Ipv4Addr::new(1, 2, 3, 4).into()),
            port: 53,
        }
    }

    #[tokio::test]
    async fn first_datagram_protocol_selects_udp_route() {
        use serde_json::json;
        let config = serde_json::from_value(json!({"rules": [
            {"type":"field", "protocol":["dns"], "outboundTag":"dns-out"},
            {"type":"field", "protocol":["dtls"], "outboundTag":"dtls-out"}
        ]}))
        .unwrap();
        let outbounds = serde_json::from_value(json!([
            {"tag":"fallback", "protocol":"freedom"},
            {"tag":"dns-out", "protocol":"freedom"},
            {"tag":"dtls-out", "protocol":"freedom"}
        ]))
        .unwrap();
        let backend =
            Backend::Native(crate::routing::Router::new(config, outbounds, None, None).unwrap());
        let Backend::Native(router) = &backend else {
            unreachable!()
        };
        let dns =
            Bytes::from_static(b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01");
        let dtls = Bytes::from_static(b"\x16\xfe\xfd\0\0\0\0\0\0\0\0\0\0");
        for (enabled, metadata_only, data, expected) in [
            (true, false, dns.clone(), "dns-out"),
            (true, false, dtls.clone(), "dtls-out"),
            (true, true, dns, "fallback"),
            (false, false, dtls, "fallback"),
        ] {
            let sniffing =
                serde_json::from_value(json!({"enabled": enabled, "metadataOnly": metadata_only}))
                    .unwrap();
            let ctx = ContextInfo {
                backend: &backend,
                traffic: Arc::new(Traffic::default()),
                flow: Flow {
                    inbound: "in",
                    email: "udp@test",
                    id: Uuid::nil(),
                    route: 0,
                    peer: "127.0.0.1:1234".parse().unwrap(),
                    listener: "127.0.0.1:1080".parse().unwrap(),
                },
                sniffing: &sniffing,
            };
            let (target, frames, detected) = classify(
                Packet {
                    target: example_target(),
                    data: data.clone(),
                },
                &ctx,
                &mut HashMap::new(),
                &mut HashMap::new(),
                &mut HashMap::new(),
                0,
                &mut Vec::new(),
            )
            .await
            .unwrap();
            assert_eq!(frames, [data]);
            let route = router
                .route(&target, "udp", ctx.flow, &sniffing, &detected)
                .await
                .unwrap();
            assert_eq!(route.tag.as_ref(), expected);
        }
    }

    #[tokio::test]
    async fn direct_shortcut_is_republished_and_broken_torrent_route_is_withdrawn() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Target::socket(receiver.local_addr().unwrap());
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(socket);
        let traffic = Arc::new(Traffic::default());
        let meter = Meter::new(
            Arc::clone(&traffic),
            "in",
            Some("direct"),
            "udp@test",
            "127.0.0.1".parse().unwrap(),
        );
        let pending_task = tokio::spawn(std::future::pending::<()>());
        let mut entry = RouteEntry {
            sender: Sender::Datagram(socket, receiver.local_addr().unwrap()),
            meter,
            active: Arc::new(AtomicBool::new(false)),
            abort: Some(pending_task.abort_handle()),
            published: false,
            published_epoch: 0,
        };
        let mut sockets = HashMap::new();
        let mut torrent_sockets = HashMap::new();
        let direct = Direct::default();
        direct.publish(&target, &mut entry);
        assert!(entry.published);
        assert_eq!(direct.count.load(Relaxed), 1);
        torrent_sockets.insert(target.clone(), entry);
        // Simulate a transiently withdrawn shortcut while the BitTorrent route
        // itself is still healthy and handled by the relay.
        direct.forget(Some(&target));
        assert_eq!(direct.count.load(Relaxed), 0);
        let outbounds: Vec<crate::egress::Outbound> =
            serde_json::from_value(serde_json::json!([{"tag": "direct", "protocol": "freedom"}]))
                .unwrap();
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            outbounds,
            None,
            None,
        )
        .unwrap();
        let backend = Backend::Native(router);
        let sniffing = Sniffing::default();
        let ctx = ContextInfo {
            backend: &backend,
            traffic,
            flow: Flow {
                inbound: "in",
                email: "udp@test",
                id: uuid::Uuid::nil(),
                route: 0,
                peer: "127.0.0.1:0".parse().unwrap(),
                listener: "127.0.0.1:0".parse().unwrap(),
            },
            sniffing: &sniffing,
        };
        let mut scratch = Vec::new();
        let sent = send_routed(
            Packet {
                target: target.clone(),
                data: Bytes::from_static(b"bt"),
            },
            &ctx,
            &mut sockets,
            &mut torrent_sockets,
            Some(&direct),
            &mut scratch,
        )
        .await;
        assert!(
            sent.is_ok(),
            "existing torrent route must accept the packet"
        );
        assert!(
            direct
                .routes
                .read()
                .unwrap()
                .iter()
                .any(|slot| slot.as_ref().is_some_and(|route| route.target == target)),
            "a successful relayed send must republish the direct shortcut"
        );

        assert!(withdraw_route(
            &target,
            &mut sockets,
            &mut torrent_sockets,
            Some(&direct)
        ));
        assert!(sockets.is_empty());
        assert!(torrent_sockets.is_empty());
        assert_eq!(direct.count.load(Relaxed), 0);
        tokio::task::yield_now().await;
        assert!(
            pending_task.await.unwrap_err().is_cancelled(),
            "receiver task behind the broken BitTorrent route must be aborted"
        );
    }

    #[tokio::test]
    async fn plain_udp_skips_empty_datagrams() {
        let mut wire: &[u8] = b"\x00\x00\x00\x02hi";
        let mut default = Some(example_target());
        let packet = read_packet(&mut wire, false, &mut default)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet.data[..], b"hi");
    }

    #[tokio::test]
    async fn xudp_keep_tail_without_network_byte_is_padding() {
        // Keep, Data, tail "\x09" (not network 2) -> padding, default target.
        let mut wire: &[u8] = b"\x00\x05\x00\x00\x02\x01\x09\x00\x02hi";
        let mut default = Some(example_target());
        let packet = read_packet(&mut wire, true, &mut default)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet.data[..], b"hi");
        assert_eq!(packet.target, example_target());
    }

    #[tokio::test]
    async fn xudp_ignores_unknown_option_bits() {
        let mut wire: &[u8] = b"\x00\x04\x00\x00\x02\x05\x00\x02hi";
        let mut default = Some(example_target());
        let packet = read_packet(&mut wire, true, &mut default)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet.data[..], b"hi");
    }

    #[tokio::test]
    async fn reply_frames_match_the_previous_encoding() {
        for xudp in [false, true] {
            let packet = || Packet {
                target: example_target(),
                data: Bytes::from_static(b"payload"),
            };
            let mut expected = Vec::new();
            if xudp {
                let mut metadata = vec![0, 0, 2, 1, 2];
                put_target(&mut metadata, &example_target());
                expected.extend_from_slice(&(metadata.len() as u16).to_be_bytes());
                expected.extend(metadata);
            }
            expected.extend_from_slice(&7u16.to_be_bytes());
            expected.extend_from_slice(b"payload");
            let mut out = vec![9];
            put_reply_frame(&mut out, xudp, packet());
            assert_eq!(&out[1..], &expected[..]);
            // It reads back as the same packet.
            let mut wire = &out[1..];
            let mut default = Some(example_target());
            let read = read_packet(&mut wire, xudp, &mut default)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&read.data[..], b"payload");
            assert_eq!(read.target, example_target());
        }
    }

    #[tokio::test]
    async fn xudp_stream_sender_metadata() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let target = example_target();
        let mut sender = Sender::Stream(
            Box::new(Writes(writes.clone())),
            Some((target.clone(), true)),
            false,
        );
        sender.send(b"a").await.unwrap();
        sender.send(b"b").await.unwrap();
        let mut first = vec![0, 0, 1, 1, 2];
        put_target(&mut first, &target);
        let mut expected = (first.len() as u16).to_be_bytes().to_vec();
        expected.extend(first);
        expected.extend_from_slice(b"\x00\x01a");
        let writes = writes.lock().unwrap();
        assert_eq!(writes[0], expected);
        assert_eq!(writes[1], b"\x00\x04\x00\x00\x02\x01\x00\x01b");
    }

    #[tokio::test]
    async fn direct_shortcut_waits_for_queued_packets_and_matching_targets() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // tokio's try_send_to needs a readiness event first (in the relay, the
        // route's first packet went out with send_to().await).
        socket.writable().await.unwrap();
        let target = Target::socket(sink.local_addr().unwrap());
        let other = example_target();
        let traffic = Arc::new(Traffic::default());
        let meter = Meter::new_with_id(
            traffic,
            "in",
            None,
            "",
            Uuid::nil(),
            sink.local_addr().unwrap().ip(),
        );
        let (_, abort) = {
            let task = tokio::spawn(async {});
            ((), task.abort_handle())
        };
        let mut entry = RouteEntry {
            sender: Sender::Datagram(Arc::new(socket), sink.local_addr().unwrap()),
            meter,
            active: Arc::new(AtomicBool::new(false)),
            abort: Some(abort),
            published: false,
            published_epoch: 0,
        };
        let direct = Direct::default();
        // Nothing published yet.
        assert!(!direct.try_send(&target, b"a"));
        direct.publish(&target, &mut entry);
        assert!(entry.published);
        assert!(direct.try_send(&target, b"b"));
        assert!(entry.active.load(Relaxed), "the route counts as active");
        // Another destination goes through the relay.
        assert!(!direct.try_send(&other, b"c"));
        // A packet queued for the relay holds the shortcut back until done.
        direct.queue();
        assert!(!direct.try_send(&target, b"d"));
        direct.done(1);
        assert!(direct.try_send(&target, b"e"));
        direct.queue();
        direct.unqueue();
        assert!(direct.try_send(&target, b"f"));
        let mut buf = [0; 8];
        for expected in [b"b", b"e", b"f"] {
            let size = sink.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..size], expected);
        }
        // Withdrawn routes and the relay's end close the shortcut.
        direct.forget(Some(&other));
        assert!(direct.try_send(&target, b"g"));
        drop(Withdraw(&direct));
        assert!(!direct.try_send(&target, b"h"));
        assert!(direct.take_broken().is_none());
    }

    // One datagram, one write: no lone length-prefix packets.
    #[tokio::test]
    async fn a_datagram_is_written_at_once() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut sender = Sender::Stream(Box::new(Writes(writes.clone())), None, false);
        assert_eq!(sender.send(b"abc").await.unwrap(), 3);
        assert_eq!(*writes.lock().unwrap(), vec![b"\x00\x03abc".to_vec()]);
    }

    // Issue #4: PolicyRejected errors must be distinguishable from dial/transport
    // failures so xudpProxyUDP443="reject" does not poison healthy outbounds.
    #[test]
    fn policy_rejected_error_is_distinct_from_transport_failure() {
        let rejected = anyhow::Error::new(PolicyRejected("XUDP rejected UDP/443 traffic"));
        assert!(rejected.downcast_ref::<PolicyRejected>().is_some());
        let transport_err = anyhow::anyhow!("connection refused");
        assert!(transport_err.downcast_ref::<PolicyRejected>().is_none());
    }

    #[test]
    fn max_destinations_defaults_high_and_parses_override() {
        assert_eq!(parse_max_destinations(None), DEFAULT_MAX_DESTINATIONS);
        assert!(DEFAULT_MAX_DESTINATIONS >= 256);
        assert_eq!(parse_max_destinations(Some("512")), 512);
        assert_eq!(parse_max_destinations(Some("0")), DEFAULT_MAX_DESTINATIONS);
        assert_eq!(
            parse_max_destinations(Some("invalid")),
            DEFAULT_MAX_DESTINATIONS
        );
    }

    #[tokio::test]
    async fn receive_udp_full_cone_preserves_responder_source_port() {
        let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let other_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let orig_target = Target {
            host: crate::routing::Host::Ip("127.0.0.1".parse().unwrap()),
            port: 9999,
        };
        let traffic = Arc::new(Traffic::default());
        let meter = Meter::new(
            Arc::clone(&traffic),
            "in",
            Some("direct"),
            "udp@test",
            "127.0.0.1".parse().unwrap(),
        );
        let active = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = mpsc::channel(4);
        let task = tokio::spawn(receive_udp(
            local.clone(),
            None,
            orig_target,
            true,
            meter,
            active.clone(),
            Replies::Packets(tx),
        ));
        other_peer
            .send_to(b"hello-full-cone", local.local_addr().unwrap())
            .await
            .unwrap();
        let packet = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert_eq!(&packet.data[..], b"hello-full-cone");
        assert_eq!(packet.target.port, other_peer.local_addr().unwrap().port());
        assert!(active.load(Relaxed));
    }

    #[tokio::test]
    async fn masque_egress_relays_udp_and_records_traffic() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        let inbound_cfg = crate::masque::MasqueInboundConfig {
            tag: "masque-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: crate::masque::MasqueMode::ConnectUdp,
            certificate: None,
            key: None,
            alpn: vec![crate::masque::DEFAULT_ALPN.to_owned()],
            auth_token: Some("udp-relay-masque-token".to_owned()),
            assign_ipv4: None,
            assign_ipv6: None,
            mtu: 1280,
            idle_timeout_secs: 30,
            congestion_control: crate::masque::CongestionControl::Bbr,
        };
        let inbound = crate::masque::MasqueInbound::new(inbound_cfg).unwrap();
        let server_traffic = Arc::new(Traffic::default());
        let (server_addr, server_task) = inbound.spawn_for_test(server_traffic).unwrap();

        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([{
            "tag": "masque-out",
            "protocol": "masque",
            "settings": {
                "server": "127.0.0.1",
                "port": server_addr.port(),
                "sni": "localhost",
                "insecure": true,
                "authToken": "udp-relay-masque-token",
                "mode": "connect-udp",
                "useDatagrams": true,
                "idleTimeoutSecs": 30
            }
        }]))
        .unwrap();
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            outbounds,
            None,
            None,
        )
        .unwrap();
        let backend = Backend::Native(router);
        let traffic = Arc::new(Traffic::default());
        let sniffing = Sniffing::default();
        let ctx = ContextInfo {
            backend: &backend,
            traffic: Arc::clone(&traffic),
            flow: Flow {
                inbound: "in",
                email: "masque-udp@test",
                id: Uuid::nil(),
                route: 0,
                peer: "127.0.0.1:0".parse().unwrap(),
                listener: "127.0.0.1:0".parse().unwrap(),
            },
            sniffing: &sniffing,
        };

        let (pkt_tx, pkt_rx) = mpsc::channel::<Packet>(16);
        let (reply_tx, mut reply_rx) = mpsc::channel::<Packet>(16);
        let target = Target::socket(echo_addr);
        let payload1 = Bytes::from_static(b"hello-masque-udp-relay");
        let payload2 = Bytes::from_static(b"second-masque-datagram");

        let relay_fut = relay_packets(pkt_rx, reply_tx, &ctx);
        let driver = async {
            pkt_tx
                .send(Packet {
                    target: target.clone(),
                    data: payload1.clone(),
                })
                .await
                .unwrap();
            let reply1 = timeout(Duration::from_secs(5), reply_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply1.target, target);
            assert_eq!(reply1.data, payload1);

            pkt_tx
                .send(Packet {
                    target: target.clone(),
                    data: payload2.clone(),
                })
                .await
                .unwrap();
            let reply2 = timeout(Duration::from_secs(5), reply_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply2.target, target);
            assert_eq!(reply2.data, payload2);

            drop(pkt_tx);
        };
        let (relay_res, ()) = tokio::join!(relay_fut, driver);
        relay_res.unwrap();

        let expected_bytes = (payload1.len() + payload2.len()) as i64;
        let up = traffic
            .counters
            .get("outbound>>>masque-out>>>traffic>>>uplink")
            .expect("masque outbound uplink counter recorded");
        let down = traffic
            .counters
            .get("outbound>>>masque-out>>>traffic>>>downlink")
            .expect("masque outbound downlink counter recorded");
        assert_eq!(crate::state::read_counter(&up, false), expected_bytes);
        assert_eq!(crate::state::read_counter(&down, false), expected_bytes);

        server_task.abort();
        echo_task.abort();
    }

    fn example_ipv6_target() -> Target {
        Target {
            host: Host::Ip("2001:db8::1".parse().unwrap()),
            port: 443,
        }
    }

    fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i % 251) as u8))
            .collect()
    }

    #[tokio::test]
    async fn udp_framing_boundary_sizes_roundtrip_plain_and_xudp_ipv4_and_ipv6() {
        let sizes = [
            0usize,
            1,
            8191,
            8192,
            8193,
            16384,
            32768,
            65000,
            MAX_DATAGRAM,
        ];
        let targets = [example_target(), example_ipv6_target()];

        for target in targets {
            for xudp in [false, true] {
                for (idx, &size) in sizes.iter().enumerate() {
                    let payload =
                        deterministic_payload(size, (idx as u8).wrapping_mul(17).wrapping_add(1));

                    // 1. Sender::Stream writes a single unsplit frame per datagram.
                    let writes = Arc::new(Mutex::new(Vec::new()));
                    let mut sender = Sender::Stream(
                        Box::new(Writes(writes.clone())),
                        xudp.then(|| (target.clone(), true)),
                        false,
                    );
                    assert_eq!(sender.send(&payload).await.unwrap(), size);
                    let recorded = writes.lock().unwrap();
                    assert_eq!(
                        recorded.len(),
                        1,
                        "datagram of size {size} (xudp={xudp}) must not be split across writes"
                    );
                    let wire = recorded[0].clone();
                    drop(recorded);

                    let mut reader = wire.as_slice();
                    let mut default = (!xudp).then(|| target.clone());
                    let read = read_packet(&mut reader, xudp, &mut default).await.unwrap();
                    if size == 0 {
                        assert!(
                            read.is_none(),
                            "0-byte datagram (xudp={xudp}) should be skipped"
                        );
                    } else {
                        let packet = read.expect("non-empty datagram must be read intact");
                        assert_eq!(packet.target, target);
                        assert_eq!(packet.data.len(), size);
                        assert_eq!(packet.data, payload);
                    }
                    assert!(reader.is_empty(), "entire frame must be consumed");

                    // 2. put_reply_frame round-trips the same boundary sizes intact.
                    let mut reply_wire = Vec::new();
                    put_reply_frame(
                        &mut reply_wire,
                        xudp,
                        Packet {
                            target: target.clone(),
                            data: payload.clone().into(),
                        },
                    );
                    let mut reply_reader = reply_wire.as_slice();
                    let mut reply_default = Some(target.clone());
                    let reply_read = read_packet(&mut reply_reader, xudp, &mut reply_default)
                        .await
                        .unwrap();
                    if size == 0 {
                        assert!(reply_read.is_none());
                    } else {
                        let packet = reply_read.expect("non-empty reply must be read intact");
                        assert_eq!(packet.target, target);
                        assert_eq!(packet.data.len(), size);
                        assert_eq!(packet.data, payload);
                    }
                    assert!(reply_reader.is_empty());
                }
            }
        }
    }

    #[tokio::test]
    async fn udp_consecutive_multi_packet_burst_preserves_boundaries_and_order() {
        let burst_sizes = [1usize, 8191, 8192, 8193, 16384, 32768, 65000, 1, 8193];
        let v4 = example_target();
        let v6 = example_ipv6_target();

        // Plain UDP burst over a single contiguous stream.
        {
            let mut wire = Vec::new();
            let expected: Vec<Vec<u8>> = burst_sizes
                .iter()
                .enumerate()
                .map(|(i, &sz)| {
                    let data = deterministic_payload(sz, (i as u8).wrapping_add(10));
                    put_reply_frame(
                        &mut wire,
                        false,
                        Packet {
                            target: v4.clone(),
                            data: data.clone().into(),
                        },
                    );
                    data
                })
                .collect();
            let mut reader = wire.as_slice();
            let mut default = Some(v4.clone());
            for exp in &expected {
                let pkt = read_packet(&mut reader, false, &mut default)
                    .await
                    .unwrap()
                    .expect("expected burst packet");
                assert_eq!(pkt.target, v4);
                assert_eq!(&pkt.data, exp);
            }
            assert!(
                read_packet(&mut reader, false, &mut default)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        // XUDP burst alternating IPv4 and IPv6 targets over a single stream.
        {
            let mut wire = Vec::new();
            let mut expected = Vec::new();
            for (i, &sz) in burst_sizes.iter().enumerate() {
                let target = if i % 2 == 0 { v4.clone() } else { v6.clone() };
                let data = deterministic_payload(sz, (i as u8).wrapping_add(50));
                put_reply_frame(
                    &mut wire,
                    true,
                    Packet {
                        target: target.clone(),
                        data: data.clone().into(),
                    },
                );
                expected.push((target, data));
            }
            let mut reader = wire.as_slice();
            let mut default = Some(v4.clone());
            for (exp_target, exp_data) in &expected {
                let pkt = read_packet(&mut reader, true, &mut default)
                    .await
                    .unwrap()
                    .expect("expected XUDP burst packet");
                assert_eq!(&pkt.target, exp_target);
                assert_eq!(&pkt.data, exp_data);
            }
            assert!(
                read_packet(&mut reader, true, &mut default)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn udp_oversized_packet_is_dropped_without_tearing_down_carrier() {
        let v4 = example_target();
        let v6 = example_ipv6_target();

        // 1. Plain UDP: valid -> oversized (65508) -> valid (8193).
        {
            let first = deterministic_payload(128, 1);
            let oversized = vec![0xAA; MAX_DATAGRAM + 1];
            let second = deterministic_payload(8193, 2);

            let mut wire = Vec::new();
            wire.extend_from_slice(&(first.len() as u16).to_be_bytes());
            wire.extend_from_slice(&first);
            wire.extend_from_slice(&(oversized.len() as u16).to_be_bytes());
            wire.extend_from_slice(&oversized);
            wire.extend_from_slice(&(second.len() as u16).to_be_bytes());
            wire.extend_from_slice(&second);

            let mut reader = wire.as_slice();
            let mut default = Some(v4.clone());
            let pkt1 = read_packet(&mut reader, false, &mut default)
                .await
                .unwrap()
                .expect("first packet");
            assert_eq!(pkt1.data, first);
            let pkt2 = read_packet(&mut reader, false, &mut default)
                .await
                .unwrap()
                .expect("second packet after oversized must survive");
            assert_eq!(pkt2.data, second);
            assert!(
                read_packet(&mut reader, false, &mut default)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        // 2. XUDP: valid New -> oversized Keep (65535) -> valid Keep (16384, IPv6).
        {
            let first = deterministic_payload(256, 3);
            let oversized_len: u16 = u16::MAX;
            let second = deterministic_payload(16384, 4);

            let mut wire = Vec::new();
            // New frame (status=1, options=1, net=2, target=v4)
            let mut meta = vec![0, 0, 1, 1, 2];
            put_target(&mut meta, &v4);
            wire.extend_from_slice(&(meta.len() as u16).to_be_bytes());
            wire.extend_from_slice(&meta);
            wire.extend_from_slice(&(first.len() as u16).to_be_bytes());
            wire.extend_from_slice(&first);

            // Oversized Keep frame (status=2, options=1, len=65535)
            wire.extend_from_slice(&4u16.to_be_bytes());
            wire.extend_from_slice(&[0, 0, 2, 1]);
            wire.extend_from_slice(&oversized_len.to_be_bytes());
            wire.extend(std::iter::repeat_n(0xBBu8, usize::from(oversized_len)));

            // Valid Keep frame with IPv6 target
            put_reply_frame(
                &mut wire,
                true,
                Packet {
                    target: v6.clone(),
                    data: second.clone().into(),
                },
            );

            let mut reader = wire.as_slice();
            let mut default = None;
            let pkt1 = read_packet(&mut reader, true, &mut default)
                .await
                .unwrap()
                .expect("first XUDP packet");
            assert_eq!(pkt1.target, v4);
            assert_eq!(pkt1.data, first);
            let pkt2 = read_packet(&mut reader, true, &mut default)
                .await
                .unwrap()
                .expect("subsequent XUDP packet after oversized must survive");
            assert_eq!(pkt2.target, v6);
            assert_eq!(pkt2.data, second);
            assert!(
                read_packet(&mut reader, true, &mut default)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        // 3. Sender::Stream rejects oversized payloads instead of truncating u16 length.
        {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let mut sender = Sender::Stream(Box::new(Writes(writes.clone())), None, false);
            let oversized = vec![0u8; MAX_DATAGRAM + 1];
            assert!(sender.send(&oversized).await.is_err());
            assert!(writes.lock().unwrap().is_empty());
        }

        // 4. put_reply_frame drops oversized payloads without emitting corrupt frames.
        {
            let mut out = Vec::new();
            put_reply_frame(
                &mut out,
                true,
                Packet {
                    target: v4,
                    data: Bytes::from(vec![0u8; MAX_DATAGRAM + 1]),
                },
            );
            assert!(out.is_empty());
        }
    }
}
