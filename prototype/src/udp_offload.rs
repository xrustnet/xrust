//! Linux UDP GSO (`UDP_SEGMENT`) and GRO (`UDP_GRO`) socket offload helpers.
//!
//! Provides runtime capability probing, socket configuration, and batched
//! `sendmsg(2)` / `recvmsg(2)` helpers on Linux, with automatic graceful
//! fallback to standard single-datagram UDP I/O on non-Linux targets (e.g.
//! macOS) or kernels/NICs that do not support UDP offload.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::OnceLock;

/// Default GSO segment size in bytes (safe QUIC / WireGuard payload size).
pub const DEFAULT_GSO_SEGMENT_SIZE: u16 = 1200;
/// Linux kernel `UDP_MAX_SEGMENTS` upper bound per GSO `sendmsg(2)` call.
pub const MAX_GSO_SEGMENTS: usize = 64;
/// Default batch size for `recvmmsg(2)` / `sendmmsg(2)` batched UDP I/O.
pub const DEFAULT_BATCH_SIZE: usize = 32;

const UNSPECIFIED_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

/// Maximum total UDP payload bytes for a single GSO `sendmsg(2)` call.
/// IPv6 header (40) + UDP header (8) = 48 bytes; `65_535 - 48 = 65_487` fits
/// both IPv4 and IPv6 without triggering `EMSGSIZE`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_GSO_TOTAL_BYTES: usize = 65_487;

/// Computes a 64-byte cache-line-aligned slot stride that avoids exact 4 KiB
/// multiples to prevent L1d/L2 cache-set aliasing across consecutive batch slots.
#[inline]
fn compute_slot_stride(slot_size: usize) -> usize {
    let slot_size = slot_size.max(1);
    let mut stride = slot_size.checked_add(63).expect("slot stride overflow") & !63;
    if stride % 4096 == 0 {
        stride = stride.checked_add(64).expect("slot stride overflow");
    }
    stride
}

/// Computes the maximum byte size of a single GSO `sendmsg(2)` batch for
/// `segment_size`, respecting both `MAX_GSO_SEGMENTS` (64) and
/// `MAX_GSO_TOTAL_BYTES` (65,487). Returns `None` when fewer than 2 segments
/// fit (in which case callers fall back to individual datagram sends).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
fn gso_max_batch_bytes(segment_size: u16) -> Option<usize> {
    let seg = segment_size as usize;
    if seg == 0 {
        return None;
    }
    let max_segs = MAX_GSO_SEGMENTS.min(MAX_GSO_TOTAL_BYTES / seg);
    if max_segs < 2 {
        return None;
    }
    Some(max_segs * seg)
}

/// Validates `recvmsg(2)` `msg_flags` for GRO receives.
///
/// Rejects `MSG_CTRUNC` (truncated ancillary data would drop the `UDP_GRO`
/// cmsg and cause a coalesced multi-datagram buffer to be misparsed as a single
/// corrupt datagram) and `MSG_TRUNC` (truncated payload).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
fn validate_recv_gro_flags(msg_flags: i32, ctrunc_flag: i32, trunc_flag: i32) -> io::Result<()> {
    if (msg_flags & ctrunc_flag) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated UDP GRO control message (MSG_CTRUNC)",
        ));
    }
    if (msg_flags & trunc_flag) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated UDP GRO datagram (MSG_TRUNC)",
        ));
    }
    Ok(())
}

/// Validates that a `UDP_GRO` cmsg carries at least `size_of::<u16>()` bytes
/// both according to `cmsg_len` and within `[msg_control, control_end)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
fn validate_cmsg_u16_bounds(
    cmsg_len: usize,
    required_cmsg_len: usize,
    data_addr: usize,
    control_end: usize,
) -> bool {
    cmsg_len >= required_cmsg_len
        && data_addr
            .checked_add(std::mem::size_of::<u16>())
            .is_some_and(|end| end <= control_end)
}

/// Maps the byte count returned by a GSO `sendmsg(2)` call to the number of
/// complete leading datagrams delivered.
///
/// Returns `0` when `bytes_sent < payloads[0].len()` (including `0`) so the
/// caller never falsely claims packet 0 was sent and silently drops it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
fn gso_sent_packet_count(payloads: &[&[u8]], total_bytes: usize, bytes_sent: usize) -> usize {
    if bytes_sent >= total_bytes {
        return payloads.len();
    }
    let mut acc = 0usize;
    let mut sent_pkts = 0usize;
    for payload in payloads {
        acc += payload.len();
        if acc <= bytes_sent {
            sent_pkts += 1;
        } else {
            break;
        }
    }
    sent_pkts
}

/// Returns `true` when a per-socket GSO error indicates a persistent socket/NIC
/// incompatibility (`EIO` / `EINVAL`) rather than a transient per-packet PMTU
/// error (`EMSGSIZE`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
fn should_record_gso_failed_os_error(raw_os_error: Option<i32>) -> bool {
    matches!(raw_os_error, Some(libc::EIO | libc::EINVAL))
}

/// Small bounded cache of `(fd, socket_identity)` pairs whose NIC/route
/// rejected GSO (`EIO`/`EINVAL`).
///
/// Keying by `(fd, identity)` avoids poisoning a future unrelated socket that
/// reuses the same `RawFd` after close: the `identity` callback is only invoked
/// on the rare path where `fd` appears in the 4-entry cache, so healthy sockets
/// pay zero syscalls.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct GsoFailedCache {
    entries: [Option<(i32, (u64, u64))>; 4],
    next: usize,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl GsoFailedCache {
    fn new() -> Self {
        Self {
            entries: [None; 4],
            next: 0,
        }
    }

    #[inline]
    fn contains_matching(
        &mut self,
        fd: i32,
        current_id: impl FnOnce(i32) -> Option<(u64, u64)>,
    ) -> bool {
        let Some(pos) = self
            .entries
            .iter()
            .position(|entry| entry.is_some_and(|(cached_fd, _)| cached_fd == fd))
        else {
            return false;
        };
        let (_, cached_id) = self.entries[pos].unwrap();
        if current_id(fd) == Some(cached_id) {
            true
        } else {
            // The fd was closed and reused by a different socket; evict stale entry.
            self.entries[pos] = None;
            false
        }
    }

    fn record(&mut self, fd: i32, id: (u64, u64)) {
        for slot in &mut self.entries {
            if slot.is_some_and(|(cached_fd, _)| cached_fd == fd) {
                *slot = Some((fd, id));
                return;
            }
        }
        if let Some(empty) = self.entries.iter_mut().find(|slot| slot.is_none()) {
            *empty = Some((fd, id));
            return;
        }
        self.entries[self.next] = Some((fd, id));
        self.next = (self.next + 1) % self.entries.len();
    }
}

/// Computes the longest leading prefix of `payloads` eligible for scatter-gather
/// `UDP_SEGMENT` GSO coalescing without altering wire datagram boundaries.
///
/// Returns `Some((count, segment_size, total_bytes))` when `count >= 2`,
/// `payloads[0..count - 1]` all have length `segment_size` (`1..=u16::MAX`),
/// `payloads[count - 1]` has length `1..=segment_size`, `count <= MAX_GSO_SEGMENTS`,
/// and `total_bytes <= MAX_GSO_TOTAL_BYTES`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn compute_gso_run(payloads: &[&[u8]]) -> Option<(usize, u16, usize)> {
    if payloads.len() < 2 {
        return None;
    }
    let seg_len = payloads[0].len();
    if seg_len == 0 || seg_len > u16::MAX as usize || seg_len > MAX_GSO_TOTAL_BYTES {
        return None;
    }
    let max_count = payloads.len().min(MAX_GSO_SEGMENTS);
    let mut total_bytes = seg_len;
    let mut count = 1usize;

    for payload in &payloads[1..max_count] {
        let len = payload.len();
        if len == 0 || len > seg_len {
            break;
        }
        if total_bytes + len > MAX_GSO_TOTAL_BYTES {
            break;
        }
        total_bytes += len;
        count += 1;
        if len < seg_len {
            // A shorter trailing segment must terminate the GSO burst.
            break;
        }
    }

    if count >= 2 {
        Some((count, seg_len as u16, total_bytes))
    } else {
        None
    }
}

/// Heap-allocated buffer owned by raw pointer rather than `Box<[T]>` so moving
/// [`RecvBatch`] or [`SendBatch`] by value or taking `&mut self` never retags
/// or invalidates cached raw pointers in `iovec` / `mmsghdr`.
struct RawBuf<T> {
    ptr: std::ptr::NonNull<T>,
    len: usize,
}

// SAFETY: `RawBuf<T>` has exclusive ownership of its heap allocation, matching `Box<[T]>`.
unsafe impl<T: Send> Send for RawBuf<T> {}
// SAFETY: Shared references only permit shared reads when `T: Sync`.
unsafe impl<T: Sync> Sync for RawBuf<T> {}

impl<T> RawBuf<T> {
    fn from_boxed_slice(boxed: Box<[T]>) -> Self {
        let len = boxed.len();
        let raw = Box::into_raw(boxed) as *mut T;
        // SAFETY: `Box::into_raw` is always non-null (even for zero-length slices).
        let ptr = unsafe { std::ptr::NonNull::new_unchecked(raw) };
        Self { ptr, len }
    }

    #[inline]
    fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr()
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut T {
        self.ptr.as_ptr()
    }

    #[cfg(not(target_os = "linux"))]
    #[inline]
    fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: `self.ptr` points to `self.len` valid elements exclusively owned by `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl<T> Drop for RawBuf<T> {
    fn drop(&mut self) {
        let slice = std::ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len);
        // SAFETY: `slice` was produced by `Box::into_raw` with the exact same `len`
        // and has not been freed yet.
        unsafe {
            drop(Box::from_raw(slice));
        }
    }
}

/// Runtime UDP offload capabilities supported by the host kernel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpOffloadCapabilities {
    /// Kernel supports `UDP_SEGMENT` (Generic Segmentation Offload).
    pub gso: bool,
    /// Kernel supports `UDP_GRO` (Generic Receive Offload).
    pub gro: bool,
}

/// Configuration for UDP GSO/GRO socket offload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOffloadConfig {
    /// Attempt to enable `UDP_SEGMENT` (GSO) on outbound sends.
    pub gso: bool,
    /// Attempt to enable `UDP_GRO` (GRO) on inbound receives.
    ///
    /// Only enable `gro` when the reader parses `UDP_GRO` cmsg metadata (such
    /// as [`recv_gro_batch`] or `quinn-udp`), because plain `recv_from` would
    /// otherwise observe coalesced multi-datagram buffers.
    pub gro: bool,
    /// Default segment size in bytes for `UDP_SEGMENT` (`0` disables default
    /// socket-level segmentation, allowing per-message cmsg GSO).
    pub gso_segment_size: u16,
}

impl Default for UdpOffloadConfig {
    fn default() -> Self {
        Self {
            gso: true,
            gro: true,
            gso_segment_size: DEFAULT_GSO_SEGMENT_SIZE,
        }
    }
}

impl UdpOffloadConfig {
    /// Enables per-message GSO only (`gso_segment_size: 0`, so callers opt in
    /// per datagram via `UDP_SEGMENT` cmsg rather than setting a socket-wide
    /// default that would chop single packets larger than 1200 bytes; safe for
    /// sockets whose receive loop uses standard `recv_from` without `UDP_GRO`
    /// cmsg parsing, or where the transport layer manages `UDP_GRO` itself).
    pub const fn gso_only() -> Self {
        Self {
            gso: true,
            gro: false,
            gso_segment_size: 0,
        }
    }

    /// Disables both GSO and GRO.
    pub const fn disabled() -> Self {
        Self {
            gso: false,
            gro: false,
            gso_segment_size: 0,
        }
    }
}

/// Result of a batched GRO receive call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvGroBatch {
    /// Total bytes written into the caller's receive buffer.
    pub bytes: usize,
    /// Coalesced segment size reported by `UDP_GRO` cmsg, or `0` if the kernel
    /// delivered a single uncoalesced datagram.
    pub segment_size: u16,
    /// Source address of the received datagram(s).
    pub peer: SocketAddr,
}

impl RecvGroBatch {
    /// Iterates over individual datagram slices within `buf[..self.bytes]`.
    pub fn segments<'a>(&self, buf: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        let total = self.bytes.min(buf.len());
        let data = &buf[..total];
        let step = if self.segment_size == 0 || (self.segment_size as usize) >= total {
            total.max(1)
        } else {
            self.segment_size as usize
        };
        let empty_once = (self.bytes == 0).then_some(&buf[..0]);
        empty_once.into_iter().chain(data.chunks(step))
    }
}

/// Probes the running kernel for UDP GSO and GRO support (uncached).
pub fn probe_capabilities() -> UdpOffloadCapabilities {
    imp::probe_capabilities()
}

/// Returns cached host kernel UDP GSO/GRO capabilities.
pub fn capabilities() -> UdpOffloadCapabilities {
    static CAPS: OnceLock<UdpOffloadCapabilities> = OnceLock::new();
    *CAPS.get_or_init(probe_capabilities)
}

/// Configures UDP GSO/GRO options on `socket` according to `config`,
/// gracefully ignoring unsupported options and returning the capabilities that
/// were actually enabled on the socket.
pub fn configure_udp_socket(
    socket: &socket2::Socket,
    config: &UdpOffloadConfig,
) -> UdpOffloadCapabilities {
    imp::configure_udp_socket(socket, config)
}

/// Sends `payload` to `dst`, using Linux `UDP_SEGMENT` (GSO) when supported
/// and `payload.len() > segment_size`, with automatic fallback to chunked
/// `send_to` calls on non-Linux or unsupported kernels/NICs.
///
/// Returns the total number of payload bytes sent.
pub fn send_gso_batch(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    if payload.is_empty() {
        return Ok(0);
    }
    imp::send_gso_batch(socket, dst, payload, segment_size)
}

/// Receives one or more coalesced UDP datagrams using `recvmsg(2)` with
/// `UDP_GRO` cmsg parsing on Linux, or `recv_from` on non-Linux targets.
pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
    imp::recv_gro_batch(socket, buf)
}

/// Reusable buffer pool for batched non-blocking UDP receives (`recvmmsg(2)` on
/// Linux, looped `try_recv_from` / `try_recv` fallback elsewhere).
pub struct RecvBatch {
    inner: imp::RecvBatchInner,
}

// SAFETY: On Linux, raw pointers inside `inner` (`_iovs`/`msgs_*`) only point
// into owned heap `RawBuf` buffers that are never reallocated and are only
// accessed through `&mut self`.
#[cfg(target_os = "linux")]
unsafe impl Send for RecvBatch {}
#[cfg(target_os = "linux")]
unsafe impl Sync for RecvBatch {}

impl RecvBatch {
    /// Creates a new reusable receive batch holding up to `batch_size` packet
    /// slots of `slot_size` bytes each (both clamped to at least `1`).
    pub fn new(batch_size: usize, slot_size: usize) -> Self {
        Self {
            inner: imp::RecvBatchInner::new(batch_size.max(1), slot_size.max(1)),
        }
    }

    /// Number of packets received in the most recent batch.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the most recent batch contained zero packets.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum number of packets this batch can receive per call.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Returns the payload slice and peer address for packet `index` in the
    /// most recent batch.
    #[inline]
    pub fn packet(&self, index: usize) -> (&[u8], SocketAddr) {
        self.inner.packet(index)
    }

    /// Returns the payload slice for packet `index` in the most recent batch.
    #[inline]
    pub fn payload(&self, index: usize) -> &[u8] {
        self.inner.payload(index)
    }

    /// Attempts a non-blocking batched receive of datagrams and peer addresses.
    ///
    /// Returns the number of received packets (`1..=self.capacity()`), or
    /// `Err(WouldBlock)` if no datagrams are currently available.
    pub fn try_recv_from(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        self.inner.try_recv_from(socket)
    }

    /// Attempts a non-blocking batched receive of datagrams from a connected
    /// UDP socket (skipping peer address extraction).
    ///
    /// Returns the number of received packets (`1..=self.capacity()`), or
    /// `Err(WouldBlock)` if no datagrams are currently available.
    pub fn try_recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        self.inner.try_recv(socket)
    }

    /// Asynchronously receives a batch of datagrams and their source addresses.
    pub async fn recv_from(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        loop {
            socket.readable().await?;
            match self.try_recv_from(socket) {
                Ok(0) => continue,
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Asynchronously receives a batch of datagrams from a connected UDP socket.
    pub async fn recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        loop {
            socket.readable().await?;
            match self.try_recv(socket) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// Reusable descriptor pool for batched non-blocking UDP sends (`sendmmsg(2)`
/// on Linux, looped `try_send_to` / `try_send` fallback elsewhere).
pub struct SendBatch {
    inner: imp::SendBatchInner,
}

// SAFETY: On Linux, raw pointers inside `inner` (`msgs`/`iovs`) only reference
// owned heap `RawBuf` buffers (or caller packet slices for the duration of a
// single `&mut self` syscall) and are only accessed through `&mut self`.
#[cfg(target_os = "linux")]
unsafe impl Send for SendBatch {}
#[cfg(target_os = "linux")]
unsafe impl Sync for SendBatch {}

impl SendBatch {
    /// Creates a new reusable send batch capable of submitting up to
    /// `batch_size` datagrams per syscall (clamped to at least `1`).
    pub fn new(batch_size: usize) -> Self {
        Self {
            inner: imp::SendBatchInner::new(batch_size.max(1)),
        }
    }

    /// Maximum number of packets this batch can submit per syscall.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Attempts a non-blocking batched send of up to `self.capacity()`
    /// datagrams to their respective destination addresses.
    ///
    /// Returns the number of datagrams sent (`1..=min(packets.len(), self.capacity())`),
    /// `Ok(0)` if `packets` is empty, or `Err(WouldBlock)` if the socket is not
    /// currently writable.
    pub fn try_send_to(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[(&[u8], SocketAddr)],
    ) -> io::Result<usize> {
        self.inner.try_send_to(socket, packets)
    }

    /// Attempts a non-blocking batched send of up to `self.capacity()`
    /// datagrams to a single destination address `dst`.
    ///
    /// On Linux, encodes `dst` once and attempts scatter-gather `UDP_SEGMENT`
    /// (GSO) coalescing for contiguous equal-length segments, falling back
    /// per-socket to `sendmmsg(2)` on `EIO`/`EINVAL`/`EOPNOTSUPP`.
    ///
    /// Returns the number of datagrams sent (`1..=min(payloads.len(), self.capacity())`),
    /// `Ok(0)` if `payloads` is empty, or `Err(WouldBlock)` if the socket is not
    /// currently writable.
    pub fn try_send_to_same(
        &mut self,
        socket: &tokio::net::UdpSocket,
        dst: SocketAddr,
        payloads: &[&[u8]],
    ) -> io::Result<usize> {
        self.inner.try_send_to_same(socket, dst, payloads)
    }

    /// Attempts a non-blocking batched send of up to `self.capacity()`
    /// datagrams on a connected UDP socket.
    ///
    /// Returns the number of datagrams sent (`1..=min(packets.len(), self.capacity())`),
    /// `Ok(0)` if `packets` is empty, or `Err(WouldBlock)` if the socket is not
    /// currently writable.
    pub fn try_send(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[&[u8]],
    ) -> io::Result<usize> {
        self.inner.try_send(socket, packets)
    }

    /// Asynchronously sends all `packets` to their respective destination
    /// addresses in batched chunks, returning total payload bytes sent.
    pub async fn send_all_to(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[(&[u8], SocketAddr)],
    ) -> io::Result<usize> {
        let mut offset = 0usize;
        let mut total_bytes = 0usize;
        while offset < packets.len() {
            match self.try_send_to(socket, &packets[offset..]) {
                Ok(0) => {
                    socket.writable().await?;
                }
                Ok(sent) => {
                    for (payload, _) in &packets[offset..offset + sent] {
                        total_bytes += payload.len();
                    }
                    offset += sent;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    socket.writable().await?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total_bytes)
    }

    /// Asynchronously sends all `packets` on a connected UDP socket in batched
    /// chunks, returning total payload bytes sent.
    pub async fn send_all(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[&[u8]],
    ) -> io::Result<usize> {
        let mut offset = 0usize;
        let mut total_bytes = 0usize;
        while offset < packets.len() {
            match self.try_send(socket, &packets[offset..]) {
                Ok(0) => {
                    socket.writable().await?;
                }
                Ok(sent) => {
                    for payload in &packets[offset..offset + sent] {
                        total_bytes += payload.len();
                    }
                    offset += sent;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    socket.writable().await?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total_bytes)
    }
}

fn send_chunked_fallback(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    if segment_size == 0 || payload.len() <= segment_size as usize {
        return socket.send_to(payload, dst);
    }
    let mut sent = 0usize;
    for chunk in payload.chunks(segment_size as usize) {
        sent += socket.send_to(chunk, dst)?;
    }
    Ok(sent)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::fd::{AsRawFd, RawFd};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{
        DEFAULT_GSO_SEGMENT_SIZE, GsoFailedCache, RawBuf, RecvGroBatch, UNSPECIFIED_ADDR,
        UdpOffloadCapabilities, UdpOffloadConfig, compute_gso_run, compute_slot_stride,
        gso_max_batch_bytes, gso_sent_packet_count, send_chunked_fallback,
        should_record_gso_failed_os_error, validate_cmsg_u16_bounds, validate_recv_gro_flags,
    };

    // Linux <linux/udp.h> constants.
    const SOL_UDP: libc::c_int = libc::IPPROTO_UDP;
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;

    static GSO_DISABLED: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    union CmsgBuf<const N: usize> {
        _align: libc::cmsghdr,
        bytes: [u8; N],
    }

    fn set_udp_sockopt<T>(fd: RawFd, optname: libc::c_int, val: &T) -> io::Result<()> {
        let ret = unsafe {
            libc::setsockopt(
                fd,
                SOL_UDP,
                optname,
                (val as *const T).cast::<libc::c_void>(),
                mem::size_of::<T>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn probe_capabilities() -> UdpOffloadCapabilities {
        let Ok(sock) = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) else {
            return UdpOffloadCapabilities::default();
        };
        let fd = sock.as_raw_fd();
        let gso =
            set_udp_sockopt(fd, UDP_SEGMENT, &(DEFAULT_GSO_SEGMENT_SIZE as libc::c_int)).is_ok();
        let gro = set_udp_sockopt(fd, UDP_GRO, &1i32).is_ok();
        UdpOffloadCapabilities { gso, gro }
    }

    pub fn configure_udp_socket(
        socket: &socket2::Socket,
        config: &UdpOffloadConfig,
    ) -> UdpOffloadCapabilities {
        let caps = super::capabilities();
        let fd = socket.as_raw_fd();
        let mut applied = UdpOffloadCapabilities::default();

        if config.gso && caps.gso && config.gso_segment_size > 0 {
            let seg = config.gso_segment_size as libc::c_int;
            if set_udp_sockopt(fd, UDP_SEGMENT, &seg).is_ok() {
                applied.gso = true;
            }
        }
        if config.gro && caps.gro {
            if set_udp_sockopt(fd, UDP_GRO, &1i32).is_ok() {
                applied.gro = true;
            }
        }
        applied
    }

    fn socket_identity(fd: RawFd) -> Option<(u64, u64)> {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        let ret = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
        if ret == 0 {
            let st = unsafe { st.assume_init() };
            Some((st.st_dev as u64, st.st_ino as u64))
        } else {
            None
        }
    }

    fn is_gso_local_fallback_err(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(
                libc::EIO
                    | libc::EINVAL
                    | libc::ENOPROTOOPT
                    | libc::EOPNOTSUPP
                    | libc::ENOSYS
                    | libc::EMSGSIZE
            )
        )
    }

    fn is_gso_permanently_unsupported_err(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::ENOSYS)
        )
    }

    pub fn send_gso_batch(
        socket: &UdpSocket,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        let Some(max_batch) = gso_max_batch_bytes(segment_size) else {
            return send_chunked_fallback(socket, dst, payload, segment_size);
        };
        if payload.len() <= segment_size as usize
            || !super::capabilities().gso
            || GSO_DISABLED.load(Ordering::Relaxed)
        {
            return send_chunked_fallback(socket, dst, payload, segment_size);
        }

        let mut total_sent = 0usize;
        let mut use_gso = true;
        for batch in payload.chunks(max_batch) {
            if batch.len() <= segment_size as usize {
                total_sent += socket.send_to(batch, dst)?;
                continue;
            }
            if !use_gso || GSO_DISABLED.load(Ordering::Relaxed) {
                total_sent += send_chunked_fallback(socket, dst, batch, segment_size)?;
                continue;
            }
            match sendmsg_gso(socket.as_raw_fd(), dst, batch, segment_size) {
                Ok(n) => total_sent += n,
                Err(err) if is_gso_local_fallback_err(&err) => {
                    use_gso = false;
                    // Only disable GSO process-wide when the kernel lacks GSO
                    // support; a per-NIC/per-route EIO, EINVAL, or transient
                    // EMSGSIZE must not poison healthy interfaces.
                    if is_gso_permanently_unsupported_err(&err) {
                        GSO_DISABLED.store(true, Ordering::Relaxed);
                    }
                    total_sent += send_chunked_fallback(socket, dst, batch, segment_size)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total_sent)
    }

    fn sendmsg_gso(
        fd: RawFd,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        let mut storage: MaybeUninit<libc::sockaddr_storage> = MaybeUninit::uninit();
        let addr_len = unsafe { socket_addr_to_storage_raw(dst, storage.as_mut_ptr()) };

        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };

        let cmsg_space = unsafe { libc::CMSG_SPACE(mem::size_of::<u16>() as u32) } as usize;
        if cmsg_space > 64 {
            return Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
        }
        let mut cmsg_buf = CmsgBuf::<64> { bytes: [0u8; 64] };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = storage.as_mut_ptr().cast();
        msg.msg_namelen = addr_len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() }.cast();
        msg.msg_controllen = cmsg_space as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null() {
                (*cmsg).cmsg_level = SOL_UDP;
                (*cmsg).cmsg_type = UDP_SEGMENT;
                (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
                ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
            }
        }

        loop {
            let ret = unsafe { libc::sendmsg(fd, &msg, 0) };
            if ret >= 0 {
                return Ok(ret as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    /// Non-blocking scatter-gather `sendmsg(2)` with `UDP_SEGMENT` cmsg.
    ///
    /// # Safety
    /// `storage_ptr` must be valid for reads of `addr_len` bytes, and `iovs_ptr`
    /// must point to `iov_len` initialized `libc::iovec` entries whose buffers
    /// remain valid for the duration of this call.
    unsafe fn sendmsg_gso_iov_nonblock(
        socket: &tokio::net::UdpSocket,
        storage_ptr: *const libc::sockaddr_storage,
        addr_len: libc::socklen_t,
        iovs_ptr: *mut libc::iovec,
        iov_len: usize,
        segment_size: u16,
    ) -> io::Result<usize> {
        let cmsg_space = unsafe { libc::CMSG_SPACE(mem::size_of::<u16>() as u32) } as usize;
        if cmsg_space > 64 {
            return Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
        }
        let mut cmsg_buf = CmsgBuf::<64> { bytes: [0u8; 64] };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = storage_ptr as *mut libc::c_void;
        msg.msg_namelen = addr_len;
        msg.msg_iov = iovs_ptr;
        msg.msg_iovlen = iov_len as _;
        msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() }.cast();
        msg.msg_controllen = cmsg_space as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
            }
            (*cmsg).cmsg_level = SOL_UDP;
            (*cmsg).cmsg_type = UDP_SEGMENT;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
        }

        let fd = socket.as_raw_fd();
        socket.try_io(tokio::io::Interest::WRITABLE, || {
            loop {
                let ret = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT as _) };
                if ret >= 0 {
                    return Ok(ret as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        })
    }

    pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
        let mut storage: MaybeUninit<libc::sockaddr_storage> = MaybeUninit::uninit();
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = CmsgBuf::<128> { bytes: [0u8; 128] };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = storage.as_mut_ptr().cast();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() }.cast();

        let bytes = loop {
            msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_controllen = 128 as _;
            msg.msg_flags = 0;
            let ret = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
            if ret >= 0 {
                break ret as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        };

        validate_recv_gro_flags(msg.msg_flags, libc::MSG_CTRUNC, libc::MSG_TRUNC)?;

        let control_start = msg.msg_control as usize;
        let control_end = control_start.saturating_add(msg.msg_controllen as usize);
        let required_cmsg_len = unsafe { libc::CMSG_LEN(mem::size_of::<u16>() as u32) } as usize;
        let mut segment_size = 0u16;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == SOL_UDP && (*cmsg).cmsg_type == UDP_GRO {
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    if !validate_cmsg_u16_bounds(
                        (*cmsg).cmsg_len as usize,
                        required_cmsg_len,
                        data_ptr as usize,
                        control_end,
                    ) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated UDP_GRO control message payload",
                        ));
                    }
                    segment_size = ptr::read_unaligned(data_ptr.cast::<u16>());
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        let peer = unsafe { storage_to_socket_addr(storage.as_ptr(), msg.msg_namelen as usize) }?;
        Ok(RecvGroBatch {
            bytes,
            segment_size,
            peer,
        })
    }

    /// Writes `addr` into `storage` and returns its `socklen_t`.
    ///
    /// # Safety
    /// `storage` must be properly aligned and valid for writes of
    /// `size_of::<libc::sockaddr_storage>()` bytes.
    unsafe fn socket_addr_to_storage_raw(
        addr: SocketAddr,
        storage: *mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    ptr::write(storage.cast::<libc::sockaddr_in>(), sa);
                }
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    ptr::write(storage.cast::<libc::sockaddr_in6>(), sa);
                }
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    /// Parses a kernel-written `sockaddr_storage` with explicit `namelen` validation.
    ///
    /// # Safety
    /// `storage` must be valid for reads of at least `namelen` initialized bytes
    /// (up to `size_of::<libc::sockaddr_storage>()`).
    unsafe fn storage_to_socket_addr(
        storage: *const libc::sockaddr_storage,
        namelen: usize,
    ) -> io::Result<SocketAddr> {
        if namelen < mem::size_of::<libc::sa_family_t>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated socket address family in recvmsg",
            ));
        }
        let family = unsafe { ptr::addr_of!((*storage).ss_family).read() } as libc::c_int;
        match family {
            libc::AF_INET => {
                if namelen < mem::size_of::<libc::sockaddr_in>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated AF_INET socket address in recvmsg",
                    ));
                }
                let mut sa: MaybeUninit<libc::sockaddr_in> = MaybeUninit::uninit();
                let sa = unsafe {
                    ptr::copy_nonoverlapping(
                        storage.cast::<u8>(),
                        sa.as_mut_ptr().cast::<u8>(),
                        mem::size_of::<libc::sockaddr_in>(),
                    );
                    sa.assume_init()
                };
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sa.sin_port);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                if namelen < mem::size_of::<libc::sockaddr_in6>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated AF_INET6 socket address in recvmsg",
                    ));
                }
                let mut sa: MaybeUninit<libc::sockaddr_in6> = MaybeUninit::uninit();
                let sa = unsafe {
                    ptr::copy_nonoverlapping(
                        storage.cast::<u8>(),
                        sa.as_mut_ptr().cast::<u8>(),
                        mem::size_of::<libc::sockaddr_in6>(),
                    );
                    sa.assume_init()
                };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                let port = u16::from_be(sa.sin6_port);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported socket address family in recvmsg",
            )),
        }
    }

    #[derive(Clone, Copy)]
    struct RecvMeta {
        slot: usize,
        len: usize,
        addr: SocketAddr,
    }

    pub(super) struct RecvBatchInner {
        // Drop order: header slices -> `_iovs` -> backing `RawBuf`s (`storages`, `buf`).
        msgs_unconnected: Box<[libc::mmsghdr]>,
        msgs_connected: Box<[libc::mmsghdr]>,
        _iovs: RawBuf<libc::iovec>,
        storages: RawBuf<MaybeUninit<libc::sockaddr_storage>>,
        buf: RawBuf<MaybeUninit<u8>>,
        meta: Box<[RecvMeta]>,
        slot_size: usize,
        slot_stride: usize,
        capacity: usize,
        count: usize,
        dirty_unconnected: usize,
        dirty_connected: usize,
    }

    impl RecvBatchInner {
        pub(super) fn new(batch_size: usize, slot_size: usize) -> Self {
            let capacity = batch_size.clamp(1, libc::c_uint::MAX as usize);
            let slot_size = slot_size.max(1);
            let slot_stride = compute_slot_stride(slot_size);
            let total_bytes = capacity
                .checked_mul(slot_stride)
                .expect("RecvBatch buffer size overflow");

            let mut buf = RawBuf::from_boxed_slice(Box::new_uninit_slice(total_bytes));
            let mut storages = RawBuf::from_boxed_slice(Box::new_uninit_slice(capacity));
            let mut iovs = RawBuf::from_boxed_slice(
                (0..capacity)
                    .map(|_| unsafe { mem::zeroed::<libc::iovec>() })
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            let mut msgs_unconnected: Box<[libc::mmsghdr]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let mut msgs_connected: Box<[libc::mmsghdr]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let meta = vec![
                RecvMeta {
                    slot: 0,
                    len: 0,
                    addr: UNSPECIFIED_ADDR,
                };
                capacity
            ]
            .into_boxed_slice();

            let buf_ptr = buf.as_mut_ptr();
            let storages_ptr = storages.as_mut_ptr();
            let iovs_ptr = iovs.as_mut_ptr();
            let storage_len = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            for i in 0..capacity {
                // SAFETY: `i < capacity`; `buf` has `capacity * slot_stride` elements,
                // `storages` and `iovs` have `capacity` elements, and all three are
                // owned by `RawBuf` so moving `self` never invalidates these pointers.
                unsafe {
                    let iov = iovs_ptr.add(i);
                    iov.write(libc::iovec {
                        iov_base: buf_ptr.add(i * slot_stride).cast(),
                        iov_len: slot_size,
                    });

                    let hdr_unconn = &mut msgs_unconnected[i].msg_hdr;
                    hdr_unconn.msg_name = storages_ptr.add(i).cast();
                    hdr_unconn.msg_namelen = storage_len;
                    hdr_unconn.msg_iov = iov;
                    hdr_unconn.msg_iovlen = 1 as _;
                    hdr_unconn.msg_control = ptr::null_mut();
                    hdr_unconn.msg_controllen = 0 as _;
                    hdr_unconn.msg_flags = 0;
                    msgs_unconnected[i].msg_len = 0;

                    let hdr_conn = &mut msgs_connected[i].msg_hdr;
                    hdr_conn.msg_name = ptr::null_mut();
                    hdr_conn.msg_namelen = 0;
                    hdr_conn.msg_iov = iov;
                    hdr_conn.msg_iovlen = 1 as _;
                    hdr_conn.msg_control = ptr::null_mut();
                    hdr_conn.msg_controllen = 0 as _;
                    hdr_conn.msg_flags = 0;
                    msgs_connected[i].msg_len = 0;
                }
            }

            Self {
                msgs_unconnected,
                msgs_connected,
                _iovs: iovs,
                storages,
                buf,
                meta,
                slot_size,
                slot_stride,
                capacity,
                count: 0,
                dirty_unconnected: 0,
                dirty_connected: 0,
            }
        }

        #[inline]
        pub(super) fn len(&self) -> usize {
            self.count
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        #[inline]
        pub(super) fn payload(&self, index: usize) -> &[u8] {
            assert!(
                index < self.count,
                "packet index {index} out of bounds for batch len {}",
                self.count
            );
            let meta = self.meta[index];
            let start = meta.slot * self.slot_stride;
            // SAFETY: `recvmmsg` wrote `meta.len <= self.slot_size <= self.slot_stride`
            // initialized bytes into `self.buf[start..start + meta.len]`.
            unsafe {
                std::slice::from_raw_parts(self.buf.as_ptr().add(start).cast::<u8>(), meta.len)
            }
        }

        #[inline]
        pub(super) fn packet(&self, index: usize) -> (&[u8], SocketAddr) {
            assert!(
                index < self.count,
                "packet index {index} out of bounds for batch len {}",
                self.count
            );
            let meta = self.meta[index];
            let start = meta.slot * self.slot_stride;
            // SAFETY: `recvmmsg` wrote `meta.len <= self.slot_size <= self.slot_stride`
            // initialized bytes into `self.buf[start..start + meta.len]`.
            let payload = unsafe {
                std::slice::from_raw_parts(self.buf.as_ptr().add(start).cast::<u8>(), meta.len)
            };
            (payload, meta.addr)
        }

        pub(super) fn try_recv_from(
            &mut self,
            socket: &tokio::net::UdpSocket,
        ) -> io::Result<usize> {
            loop {
                if self.dirty_unconnected > 0 {
                    let storage_len = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    for mmsg in &mut self.msgs_unconnected[..self.dirty_unconnected] {
                        mmsg.msg_hdr.msg_namelen = storage_len;
                        mmsg.msg_hdr.msg_flags = 0;
                        mmsg.msg_len = 0;
                    }
                    self.dirty_unconnected = 0;
                }
                self.count = 0;

                let n = match Self::recvmmsg_raw(
                    socket,
                    self.msgs_unconnected.as_mut_ptr(),
                    self.capacity,
                ) {
                    Ok(n) => n.min(self.capacity),
                    Err(err) => {
                        if err.kind() != io::ErrorKind::WouldBlock {
                            self.dirty_unconnected = self.capacity;
                        }
                        return Err(err);
                    }
                };
                self.dirty_unconnected = n;

                let mut valid = 0usize;
                for i in 0..n {
                    let namelen = self.msgs_unconnected[i].msg_hdr.msg_namelen as usize;
                    let Ok(addr) = (unsafe {
                        storage_to_socket_addr(
                            self.storages
                                .as_ptr()
                                .add(i)
                                .cast::<libc::sockaddr_storage>(),
                            namelen,
                        )
                    }) else {
                        continue;
                    };
                    let len = (self.msgs_unconnected[i].msg_len as usize).min(self.slot_size);
                    self.meta[valid] = RecvMeta { slot: i, len, addr };
                    valid += 1;
                }
                if valid > 0 {
                    self.count = valid;
                    return Ok(valid);
                }
            }
        }

        pub(super) fn try_recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
            if self.dirty_connected > 0 {
                for mmsg in &mut self.msgs_connected[..self.dirty_connected] {
                    mmsg.msg_hdr.msg_flags = 0;
                    mmsg.msg_len = 0;
                }
                self.dirty_connected = 0;
            }
            self.count = 0;

            let n =
                match Self::recvmmsg_raw(socket, self.msgs_connected.as_mut_ptr(), self.capacity) {
                    Ok(n) => n.min(self.capacity),
                    Err(err) => {
                        if err.kind() != io::ErrorKind::WouldBlock {
                            self.dirty_connected = self.capacity;
                        }
                        return Err(err);
                    }
                };
            self.dirty_connected = n;

            for i in 0..n {
                let len = (self.msgs_connected[i].msg_len as usize).min(self.slot_size);
                self.meta[i] = RecvMeta {
                    slot: i,
                    len,
                    addr: UNSPECIFIED_ADDR,
                };
            }
            self.count = n;
            Ok(n)
        }

        fn recvmmsg_raw(
            socket: &tokio::net::UdpSocket,
            msgs_ptr: *mut libc::mmsghdr,
            capacity: usize,
        ) -> io::Result<usize> {
            let fd = socket.as_raw_fd();
            let cap = capacity as libc::c_uint;
            socket.try_io(tokio::io::Interest::READABLE, || {
                loop {
                    let ret = unsafe {
                        libc::recvmmsg(fd, msgs_ptr, cap, libc::MSG_DONTWAIT as _, ptr::null_mut())
                    };
                    if ret > 0 {
                        return Ok(ret as usize);
                    }
                    if ret == 0 {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            })
        }
    }

    pub(super) struct SendBatchInner {
        // Drop order: `msgs` -> backing `RawBuf`s (`iovs`, `storages`).
        msgs: Box<[libc::mmsghdr]>,
        iovs: RawBuf<libc::iovec>,
        storages: RawBuf<MaybeUninit<libc::sockaddr_storage>>,
        capacity: usize,
        gso_failed: GsoFailedCache,
    }

    impl SendBatchInner {
        pub(super) fn new(batch_size: usize) -> Self {
            let capacity = batch_size.clamp(1, libc::c_uint::MAX as usize);
            let mut storages = RawBuf::from_boxed_slice(Box::new_uninit_slice(capacity));
            let mut iovs = RawBuf::from_boxed_slice(
                (0..capacity)
                    .map(|_| unsafe { mem::zeroed::<libc::iovec>() })
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            let mut msgs: Box<[libc::mmsghdr]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();

            let storages_ptr = storages.as_mut_ptr();
            let iovs_ptr = iovs.as_mut_ptr();
            for i in 0..capacity {
                // SAFETY: `i < capacity`; `storages` and `iovs` are `RawBuf`-owned
                // heap allocations so moving `self` never invalidates these pointers.
                unsafe {
                    let hdr = &mut msgs[i].msg_hdr;
                    hdr.msg_name = storages_ptr.add(i).cast();
                    hdr.msg_namelen = 0;
                    hdr.msg_iov = iovs_ptr.add(i);
                    hdr.msg_iovlen = 1 as _;
                    hdr.msg_control = ptr::null_mut();
                    hdr.msg_controllen = 0 as _;
                    hdr.msg_flags = 0;
                    msgs[i].msg_len = 0;
                }
            }

            Self {
                msgs,
                iovs,
                storages,
                capacity,
                gso_failed: GsoFailedCache::new(),
            }
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        pub(super) fn try_send_to(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[(&[u8], SocketAddr)],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }

            let iovs_ptr = self.iovs.as_mut_ptr();
            let storages_ptr = self.storages.as_mut_ptr();
            let mut prev: Option<(SocketAddr, *mut libc::c_void, libc::socklen_t)> = None;

            for (i, &(payload, dst)) in packets.iter().take(n).enumerate() {
                unsafe {
                    iovs_ptr.add(i).write(libc::iovec {
                        iov_base: payload.as_ptr() as *mut libc::c_void,
                        iov_len: payload.len(),
                    });
                }
                let (name_ptr, addr_len) = match prev {
                    Some((prev_dst, prev_ptr, prev_len)) if prev_dst == dst => (prev_ptr, prev_len),
                    _ => {
                        let slot_ptr =
                            unsafe { storages_ptr.add(i).cast::<libc::sockaddr_storage>() };
                        let len = unsafe { socket_addr_to_storage_raw(dst, slot_ptr) };
                        let ptr = slot_ptr.cast::<libc::c_void>();
                        prev = Some((dst, ptr, len));
                        (ptr, len)
                    }
                };
                let hdr = &mut self.msgs[i].msg_hdr;
                hdr.msg_name = name_ptr;
                hdr.msg_namelen = addr_len;
                hdr.msg_flags = 0;
                self.msgs[i].msg_len = 0;
            }

            self.sendmmsg_raw(socket, n)
        }

        pub(super) fn try_send_to_same(
            &mut self,
            socket: &tokio::net::UdpSocket,
            dst: SocketAddr,
            payloads: &[&[u8]],
        ) -> io::Result<usize> {
            let n = payloads.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }

            let storage0_ptr = self.storages.as_mut_ptr().cast::<libc::sockaddr_storage>();
            let addr_len = unsafe { socket_addr_to_storage_raw(dst, storage0_ptr) };
            let iovs_ptr = self.iovs.as_mut_ptr();
            for (i, &payload) in payloads.iter().take(n).enumerate() {
                unsafe {
                    iovs_ptr.add(i).write(libc::iovec {
                        iov_base: payload.as_ptr() as *mut libc::c_void,
                        iov_len: payload.len(),
                    });
                }
            }

            let fd = socket.as_raw_fd();
            if n >= 2
                && super::capabilities().gso
                && !GSO_DISABLED.load(Ordering::Relaxed)
                && !self.gso_failed.contains_matching(fd, socket_identity)
            {
                if let Some((gso_len, seg_size, total_bytes)) = compute_gso_run(&payloads[..n]) {
                    match unsafe {
                        sendmsg_gso_iov_nonblock(
                            socket,
                            storage0_ptr,
                            addr_len,
                            iovs_ptr,
                            gso_len,
                            seg_size,
                        )
                    } {
                        Ok(bytes_sent) => {
                            let sent_pkts = gso_sent_packet_count(
                                &payloads[..gso_len],
                                total_bytes,
                                bytes_sent,
                            );
                            return Ok(sent_pkts);
                        }
                        Err(err) if is_gso_local_fallback_err(&err) => {
                            if is_gso_permanently_unsupported_err(&err) {
                                GSO_DISABLED.store(true, Ordering::Relaxed);
                            } else if should_record_gso_failed_os_error(err.raw_os_error())
                                && let Some(id) = socket_identity(fd)
                            {
                                self.gso_failed.record(fd, id);
                            }
                            // Fall through to `sendmmsg` below.
                        }
                        Err(err) => return Err(err),
                    }
                }
            }

            let name_ptr = self.storages.as_mut_ptr().cast::<libc::c_void>();
            for i in 0..n {
                let hdr = &mut self.msgs[i].msg_hdr;
                hdr.msg_name = name_ptr;
                hdr.msg_namelen = addr_len;
                hdr.msg_flags = 0;
                self.msgs[i].msg_len = 0;
            }

            self.sendmmsg_raw(socket, n)
        }

        pub(super) fn try_send(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[&[u8]],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }

            let iovs_ptr = self.iovs.as_mut_ptr();
            for (i, &payload) in packets.iter().take(n).enumerate() {
                unsafe {
                    iovs_ptr.add(i).write(libc::iovec {
                        iov_base: payload.as_ptr() as *mut libc::c_void,
                        iov_len: payload.len(),
                    });
                }
                let hdr = &mut self.msgs[i].msg_hdr;
                hdr.msg_name = ptr::null_mut();
                hdr.msg_namelen = 0;
                hdr.msg_flags = 0;
                self.msgs[i].msg_len = 0;
            }

            self.sendmmsg_raw(socket, n)
        }

        fn sendmmsg_raw(
            &mut self,
            socket: &tokio::net::UdpSocket,
            count: usize,
        ) -> io::Result<usize> {
            let fd = socket.as_raw_fd();
            let vlen = count as libc::c_uint;
            let msgs_ptr = self.msgs.as_mut_ptr();
            socket.try_io(tokio::io::Interest::WRITABLE, || {
                loop {
                    let ret =
                        unsafe { libc::sendmmsg(fd, msgs_ptr, vlen, libc::MSG_DONTWAIT as _) };
                    if ret > 0 {
                        return Ok(ret as usize);
                    }
                    if ret == 0 {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            })
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::mem::MaybeUninit;
    use std::net::{SocketAddr, UdpSocket};

    use super::{
        RawBuf, RecvGroBatch, UNSPECIFIED_ADDR, UdpOffloadCapabilities, UdpOffloadConfig,
        compute_slot_stride, send_chunked_fallback,
    };

    struct UninitSliceBuf<'a> {
        buf: &'a mut [MaybeUninit<u8>],
        written: usize,
    }

    unsafe impl bytes::BufMut for UninitSliceBuf<'_> {
        #[inline]
        fn remaining_mut(&self) -> usize {
            self.buf.len() - self.written
        }

        #[inline]
        unsafe fn advance_mut(&mut self, cnt: usize) {
            debug_assert!(cnt <= self.remaining_mut());
            self.written += cnt;
        }

        #[inline]
        fn chunk_mut(&mut self) -> &mut bytes::buf::UninitSlice {
            bytes::buf::UninitSlice::uninit(&mut self.buf[self.written..])
        }
    }

    pub fn probe_capabilities() -> UdpOffloadCapabilities {
        UdpOffloadCapabilities::default()
    }

    pub fn configure_udp_socket(
        _socket: &socket2::Socket,
        _config: &UdpOffloadConfig,
    ) -> UdpOffloadCapabilities {
        UdpOffloadCapabilities::default()
    }

    pub fn send_gso_batch(
        socket: &UdpSocket,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        send_chunked_fallback(socket, dst, payload, segment_size)
    }

    pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
        loop {
            match socket.recv_from(buf) {
                Ok((bytes, peer)) => {
                    return Ok(RecvGroBatch {
                        bytes,
                        segment_size: 0,
                        peer,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    pub(super) struct RecvBatchInner {
        buf: RawBuf<MaybeUninit<u8>>,
        lens: Box<[usize]>,
        addrs: Box<[SocketAddr]>,
        slot_size: usize,
        slot_stride: usize,
        capacity: usize,
        count: usize,
    }

    impl RecvBatchInner {
        pub(super) fn new(batch_size: usize, slot_size: usize) -> Self {
            let capacity = batch_size.max(1);
            let slot_size = slot_size.max(1);
            let slot_stride = compute_slot_stride(slot_size);
            let total_bytes = capacity
                .checked_mul(slot_stride)
                .expect("RecvBatch buffer size overflow");
            Self {
                buf: RawBuf::from_boxed_slice(Box::new_uninit_slice(total_bytes)),
                lens: vec![0usize; capacity].into_boxed_slice(),
                addrs: vec![UNSPECIFIED_ADDR; capacity].into_boxed_slice(),
                slot_size,
                slot_stride,
                capacity,
                count: 0,
            }
        }

        #[inline]
        pub(super) fn len(&self) -> usize {
            self.count
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        #[inline]
        pub(super) fn payload(&self, index: usize) -> &[u8] {
            assert!(
                index < self.count,
                "packet index {index} out of bounds for batch len {}",
                self.count
            );
            let start = index * self.slot_stride;
            let len = self.lens[index];
            // SAFETY: `try_recv_buf(_from)` initialized `len <= self.slot_size <= self.slot_stride`
            // bytes at `self.buf[start..start + len]`.
            unsafe { std::slice::from_raw_parts(self.buf.as_ptr().add(start).cast::<u8>(), len) }
        }

        #[inline]
        pub(super) fn packet(&self, index: usize) -> (&[u8], SocketAddr) {
            (self.payload(index), self.addrs[index])
        }

        pub(super) fn try_recv_from(
            &mut self,
            socket: &tokio::net::UdpSocket,
        ) -> io::Result<usize> {
            self.count = 0;
            let slot_size = self.slot_size;
            let slot_stride = self.slot_stride;
            for i in 0..self.capacity {
                let start = i * slot_stride;
                loop {
                    let mut slot = UninitSliceBuf {
                        buf: &mut self.buf.as_mut_slice()[start..start + slot_size],
                        written: 0,
                    };
                    match socket.try_recv_buf_from(&mut slot) {
                        Ok((len, addr)) => {
                            self.lens[i] = len.min(slot_size);
                            self.addrs[i] = addr;
                            self.count = i + 1;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            if self.count > 0 {
                                return Ok(self.count);
                            }
                            return Err(err);
                        }
                    }
                }
            }
            Ok(self.count)
        }

        pub(super) fn try_recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
            self.count = 0;
            let slot_size = self.slot_size;
            let slot_stride = self.slot_stride;
            for i in 0..self.capacity {
                let start = i * slot_stride;
                loop {
                    let mut slot = UninitSliceBuf {
                        buf: &mut self.buf.as_mut_slice()[start..start + slot_size],
                        written: 0,
                    };
                    match socket.try_recv_buf(&mut slot) {
                        Ok(len) => {
                            self.lens[i] = len.min(slot_size);
                            self.count = i + 1;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            if self.count > 0 {
                                return Ok(self.count);
                            }
                            return Err(err);
                        }
                    }
                }
            }
            Ok(self.count)
        }
    }

    pub(super) struct SendBatchInner {
        capacity: usize,
    }

    impl SendBatchInner {
        pub(super) fn new(batch_size: usize) -> Self {
            Self {
                capacity: batch_size.max(1),
            }
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        pub(super) fn try_send_to(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[(&[u8], SocketAddr)],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }
            let mut sent = 0usize;
            for &(payload, dst) in &packets[..n] {
                loop {
                    match socket.try_send_to(payload, dst) {
                        Ok(_) => {
                            sent += 1;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            if sent > 0 {
                                return Ok(sent);
                            }
                            return Err(err);
                        }
                    }
                }
            }
            Ok(sent)
        }

        pub(super) fn try_send_to_same(
            &mut self,
            socket: &tokio::net::UdpSocket,
            dst: SocketAddr,
            payloads: &[&[u8]],
        ) -> io::Result<usize> {
            let n = payloads.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }
            let mut sent = 0usize;
            for &payload in &payloads[..n] {
                loop {
                    match socket.try_send_to(payload, dst) {
                        Ok(_) => {
                            sent += 1;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            if sent > 0 {
                                return Ok(sent);
                            }
                            return Err(err);
                        }
                    }
                }
            }
            Ok(sent)
        }

        pub(super) fn try_send(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[&[u8]],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }
            let mut sent = 0usize;
            for &payload in &packets[..n] {
                loop {
                    match socket.try_send(payload) {
                        Ok(_) => {
                            sent += 1;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            if sent > 0 {
                                return Ok(sent);
                            }
                            return Err(err);
                        }
                    }
                }
            }
            Ok(sent)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, UdpSocket};

    use super::*;

    #[test]
    fn probe_and_configure_are_safe_on_all_platforms() {
        let caps = probe_capabilities();
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!caps.gso);
            assert!(!caps.gro);
        }
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        let gso_only = UdpOffloadConfig::gso_only();
        assert!(gso_only.gso);
        assert!(!gso_only.gro);
        assert_eq!(gso_only.gso_segment_size, 0);
        let applied = configure_udp_socket(&sock, &gso_only);
        assert!(!applied.gro);
        assert!(!applied.gso);
    }

    #[test]
    fn gro_batch_segments_iterator_splits_correctly() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let buf = [1u8, 2, 3, 4, 5, 6, 7];

        let uncoalesced = RecvGroBatch {
            bytes: 7,
            segment_size: 0,
            peer,
        };
        let parts: Vec<&[u8]> = uncoalesced.segments(&buf).collect();
        assert_eq!(parts, vec![&buf[..]]);

        let coalesced = RecvGroBatch {
            bytes: 7,
            segment_size: 3,
            peer,
        };
        let parts: Vec<&[u8]> = coalesced.segments(&buf).collect();
        assert_eq!(parts, vec![&buf[0..3], &buf[3..6], &buf[6..7]]);
    }

    #[test]
    fn send_gso_batch_and_recv_gro_batch_roundtrip_loopback() -> io::Result<()> {
        let rx = UdpSocket::bind("127.0.0.1:0")?;
        let tx = UdpSocket::bind("127.0.0.1:0")?;
        let rx_addr = rx.local_addr()?;

        let payload: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
        let sent = send_gso_batch(&tx, rx_addr, &payload, 1000)?;
        assert_eq!(sent, payload.len());

        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while received.len() < payload.len() {
            let batch = recv_gro_batch(&rx, &mut buf)?;
            for seg in batch.segments(&buf) {
                received.extend_from_slice(seg);
            }
        }
        assert_eq!(received, payload);
        Ok(())
    }

    #[test]
    fn batch_types_are_send_sync_and_clamp_minimums() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RecvBatch>();
        assert_send_sync::<SendBatch>();

        let recv = RecvBatch::new(0, 0);
        assert_eq!(recv.capacity(), 1);
        assert_eq!(recv.len(), 0);
        assert!(recv.is_empty());

        let send = SendBatch::new(0);
        assert_eq!(send.capacity(), 1);
    }

    #[tokio::test]
    async fn try_recv_from_and_try_recv_return_would_block_when_empty() -> io::Result<()> {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let mut batch = RecvBatch::new(DEFAULT_BATCH_SIZE, 2048);

        let err = batch.try_recv_from(&rx).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(batch.is_empty());

        rx.connect(tx.local_addr()?).await?;
        let err = batch.try_recv(&rx).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(batch.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn recv_batch_and_send_batch_unconnected_burst_roundtrip() -> io::Result<()> {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx_addr = rx.local_addr()?;
        let tx_addr = tx.local_addr()?;

        let packet_count = DEFAULT_BATCH_SIZE + 16;
        let payloads: Vec<Vec<u8>> = (0..packet_count)
            .map(|i| {
                let len = 16 + (i * 7) % 128;
                let mut p = vec![(i as u8).wrapping_mul(31); len];
                p[0] = (i & 0xff) as u8;
                p[1] = ((i >> 8) & 0xff) as u8;
                p
            })
            .collect();
        let expected_bytes: usize = payloads.iter().map(Vec::len).sum();
        let send_items: Vec<(&[u8], SocketAddr)> =
            payloads.iter().map(|p| (p.as_slice(), rx_addr)).collect();

        let mut send_batch = SendBatch::new(DEFAULT_BATCH_SIZE);
        assert_eq!(send_batch.send_all_to(&tx, &[]).await?, 0);
        let sent_bytes = send_batch.send_all_to(&tx, &send_items).await?;
        assert_eq!(sent_bytes, expected_bytes);

        let mut recv_batch = RecvBatch::new(DEFAULT_BATCH_SIZE, 2048);
        let mut received: Vec<Vec<u8>> = Vec::with_capacity(packet_count);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while received.len() < packet_count {
                let n = recv_batch.recv_from(&rx).await?;
                assert!(n >= 1 && n <= recv_batch.capacity());
                assert_eq!(recv_batch.len(), n);
                assert!(!recv_batch.is_empty());
                for i in 0..n {
                    let (data, peer) = recv_batch.packet(i);
                    assert_eq!(peer, tx_addr);
                    assert_eq!(data, recv_batch.payload(i));
                    received.push(data.to_vec());
                }
            }
            Ok::<(), io::Error>(())
        })
        .await
        .expect("timed out waiting for unconnected UDP burst")?;

        assert_eq!(received, payloads);
        Ok(())
    }

    #[tokio::test]
    async fn recv_batch_and_send_batch_connected_burst_roundtrip() -> io::Result<()> {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx_addr = rx.local_addr()?;
        let tx_addr = tx.local_addr()?;
        tx.connect(rx_addr).await?;
        rx.connect(tx_addr).await?;

        let packet_count = DEFAULT_BATCH_SIZE + 16;
        let payloads: Vec<Vec<u8>> = (0..packet_count)
            .map(|i| {
                let len = 8 + (i * 11) % 200;
                let mut p = vec![(i as u8).wrapping_mul(17); len];
                p[0] = (i & 0xff) as u8;
                p
            })
            .collect();
        let expected_bytes: usize = payloads.iter().map(Vec::len).sum();
        let send_items: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();

        let mut send_batch = SendBatch::new(DEFAULT_BATCH_SIZE);
        assert_eq!(send_batch.send_all(&tx, &[]).await?, 0);
        let sent_bytes = send_batch.send_all(&tx, &send_items).await?;
        assert_eq!(sent_bytes, expected_bytes);

        let mut recv_batch = RecvBatch::new(DEFAULT_BATCH_SIZE, 2048);
        let mut received: Vec<Vec<u8>> = Vec::with_capacity(packet_count);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while received.len() < packet_count {
                let n = recv_batch.recv(&rx).await?;
                assert!(n >= 1 && n <= recv_batch.capacity());
                assert_eq!(recv_batch.len(), n);
                for i in 0..n {
                    received.push(recv_batch.payload(i).to_vec());
                }
            }
            Ok::<(), io::Error>(())
        })
        .await
        .expect("timed out waiting for connected UDP burst")?;

        assert_eq!(received, payloads);

        // Verify mode switching on the same RecvBatch/SendBatch instances.
        let extra = b"mode-switch-check";
        let rx2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx2_addr = rx2.local_addr()?;
        let tx2_addr = tx2.local_addr()?;
        let sent = send_batch
            .send_all_to(&tx2, &[(extra.as_slice(), rx2_addr)])
            .await?;
        assert_eq!(sent, extra.len());
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            recv_batch.recv_from(&rx2),
        )
        .await
        .expect("timed out waiting for mode-switch datagram")?;
        assert_eq!(n, 1);
        assert_eq!(recv_batch.packet(0), (extra.as_slice(), tx2_addr));
        Ok(())
    }

    #[test]
    fn slot_stride_aligns_and_avoids_4k_aliasing() {
        assert_eq!(compute_slot_stride(1), 64);
        assert_eq!(compute_slot_stride(64), 64);
        assert_eq!(compute_slot_stride(65), 128);
        assert_eq!(compute_slot_stride(2048), 2048);
        assert_eq!(compute_slot_stride(4096), 4160);
        assert_eq!(compute_slot_stride(65_535), 65_600);
        assert_eq!(compute_slot_stride(65_536), 65_600);
        for &size in &[1usize, 63, 64, 1500, 2048, 4096, 8192, 65_535, 65_536] {
            let stride = compute_slot_stride(size);
            assert!(stride >= size);
            assert_eq!(stride % 64, 0);
            assert_ne!(stride % 4096, 0);
        }
    }

    #[test]
    fn compute_gso_run_respects_boundaries_and_caps() {
        let b1200 = [1u8; 1200];
        let b500 = [2u8; 500];
        let b0: [u8; 0] = [];
        let b1400 = [3u8; 1400];

        assert_eq!(compute_gso_run(&[]), None);
        assert_eq!(compute_gso_run(&[&b1200]), None);
        assert_eq!(compute_gso_run(&[&b0, &b0]), None);
        assert_eq!(compute_gso_run(&[&b1200, &b0]), None);
        assert_eq!(compute_gso_run(&[&b500, &b1200]), None);
        assert_eq!(compute_gso_run(&[&b1200, &b1200]), Some((2, 1200, 2400)));
        assert_eq!(
            compute_gso_run(&[&b1200, &b1200, &b500, &b1200]),
            Some((3, 1200, 2900))
        );
        assert_eq!(
            compute_gso_run(&[&b1200, &b500, &b500]),
            Some((2, 1200, 1700))
        );

        let many_1000 = vec![&b1200[..1000]; MAX_GSO_SEGMENTS + 8];
        assert_eq!(
            compute_gso_run(&many_1000),
            Some((MAX_GSO_SEGMENTS, 1000, MAX_GSO_SEGMENTS * 1000))
        );

        let many_1400 = vec![&b1400[..]; MAX_GSO_SEGMENTS];
        assert_eq!(compute_gso_run(&many_1400), Some((46, 1400, 46 * 1400)));
    }

    #[tokio::test]
    async fn send_batch_try_send_to_same_and_cached_destinations_roundtrip() -> io::Result<()> {
        let rx1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx1_addr = rx1.local_addr()?;
        let rx2_addr = rx2.local_addr()?;
        let tx_addr = tx.local_addr()?;

        // Move SendBatch and RecvBatch by value into spawned tasks to verify
        // pointer stability with RawBuf backing.
        let mut send_batch = SendBatch::new(DEFAULT_BATCH_SIZE);
        assert_eq!(send_batch.try_send_to_same(&tx, rx1_addr, &[])?, 0);

        let uniform_payloads: Vec<Vec<u8>> = (0..10)
            .map(|i| {
                let mut v = vec![0x40u8.wrapping_add(i as u8); 1200];
                v[0] = i as u8;
                v
            })
            .collect();
        let tail_payload = vec![0x99u8; 321];
        let mut all_same: Vec<&[u8]> = uniform_payloads.iter().map(Vec::as_slice).collect();
        all_same.push(tail_payload.as_slice());

        let mut offset = 0usize;
        while offset < all_same.len() {
            tx.writable().await?;
            match send_batch.try_send_to_same(&tx, rx1_addr, &all_same[offset..]) {
                Ok(sent) => {
                    assert!(sent >= 1);
                    offset += sent;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }

        let recv_batch = RecvBatch::new(DEFAULT_BATCH_SIZE, 2048);
        let rx1_task = tokio::spawn(async move {
            let mut batch = recv_batch;
            let mut got = Vec::new();
            while got.len() < 11 {
                let n = batch.recv_from(&rx1).await?;
                for i in 0..n {
                    let (data, peer) = batch.packet(i);
                    assert_eq!(peer, tx_addr);
                    got.push(data.to_vec());
                }
            }
            Ok::<_, io::Error>((got, batch))
        });

        let (got_same, mut recv_batch) =
            tokio::time::timeout(std::time::Duration::from_secs(5), rx1_task)
                .await
                .expect("timed out waiting for try_send_to_same burst")
                .unwrap()?;
        let mut expected_same = uniform_payloads;
        expected_same.push(tail_payload);
        assert_eq!(got_same, expected_same);

        // Verify consecutive duplicate destination caching in try_send_to routes
        // every packet to its exact intended receiver.
        let rx_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx_a_addr = rx_a.local_addr()?;
        let items: Vec<(&[u8], SocketAddr)> = vec![
            (b"a1", rx_a_addr),
            (b"a2", rx_a_addr),
            (b"b1", rx2_addr),
            (b"b2", rx2_addr),
            (b"a3", rx_a_addr),
        ];
        send_batch.send_all_to(&tx, &items).await?;

        let mut got_a = Vec::new();
        while got_a.len() < 3 {
            let n = recv_batch.recv_from(&rx_a).await?;
            for i in 0..n {
                got_a.push(recv_batch.payload(i).to_vec());
            }
        }
        let mut got_b = Vec::new();
        while got_b.len() < 2 {
            let n = recv_batch.recv_from(&rx2).await?;
            for i in 0..n {
                got_b.push(recv_batch.payload(i).to_vec());
            }
        }
        assert_eq!(got_a, vec![b"a1".to_vec(), b"a2".to_vec(), b"a3".to_vec()]);
        assert_eq!(got_b, vec![b"b1".to_vec(), b"b2".to_vec()]);
        Ok(())
    }

    #[test]
    fn gso_max_batch_bytes_never_exceeds_max_gso_total_bytes() {
        assert_eq!(gso_max_batch_bytes(0), None);
        assert_eq!(gso_max_batch_bytes(512), Some(64 * 512));
        assert_eq!(gso_max_batch_bytes(1000), Some(64 * 1000));
        assert_eq!(gso_max_batch_bytes(1200), Some(54 * 1200));
        assert_eq!(gso_max_batch_bytes(1472), Some(44 * 1472));
        assert_eq!(gso_max_batch_bytes(4096), Some(15 * 4096));
        assert_eq!(gso_max_batch_bytes(32_743), Some(2 * 32_743));
        assert_eq!(gso_max_batch_bytes(32_744), None);
        assert_eq!(gso_max_batch_bytes(65_507), None);

        for seg in 1u16..=u16::MAX {
            if let Some(batch) = gso_max_batch_bytes(seg) {
                assert!(batch <= MAX_GSO_TOTAL_BYTES, "seg={seg} batch={batch}");
                assert_eq!(batch % seg as usize, 0);
                let segs = batch / seg as usize;
                assert!((2..=MAX_GSO_SEGMENTS).contains(&segs));
            }
        }
    }

    #[test]
    fn recv_gro_flags_and_cmsg_bounds_validation() {
        const CTRUNC: i32 = 0x08;
        const TRUNC: i32 = 0x20;
        assert!(validate_recv_gro_flags(0, CTRUNC, TRUNC).is_ok());
        assert_eq!(
            validate_recv_gro_flags(CTRUNC, CTRUNC, TRUNC)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            validate_recv_gro_flags(TRUNC, CTRUNC, TRUNC)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            validate_recv_gro_flags(CTRUNC | TRUNC, CTRUNC, TRUNC)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // cmsg_len and buffer-end bounds checks before reading u16.
        assert!(validate_cmsg_u16_bounds(18, 18, 1000, 1002));
        assert!(validate_cmsg_u16_bounds(24, 18, 1000, 1064));
        assert!(!validate_cmsg_u16_bounds(17, 18, 1000, 1064));
        assert!(!validate_cmsg_u16_bounds(18, 18, 1000, 1001));
        assert!(!validate_cmsg_u16_bounds(18, 18, 1002, 1002));
        assert!(!validate_cmsg_u16_bounds(18, 18, usize::MAX, usize::MAX));
    }

    #[test]
    fn gso_failed_cache_excludes_emsgsize_and_evicts_reused_fds() {
        assert!(!should_record_gso_failed_os_error(Some(libc::EMSGSIZE)));
        assert!(should_record_gso_failed_os_error(Some(libc::EIO)));
        assert!(should_record_gso_failed_os_error(Some(libc::EINVAL)));
        assert!(!should_record_gso_failed_os_error(None));

        let mut cache = GsoFailedCache::new();
        let mut called = false;
        assert!(!cache.contains_matching(10, |_| {
            called = true;
            Some((1, 100))
        }));
        assert!(!called, "healthy fd must not invoke identity syscall");

        cache.record(10, (1, 100));
        assert!(cache.contains_matching(10, |_| Some((1, 100))));
        // Reused fd with a new socket inode must NOT be poisoned and must evict stale entry.
        assert!(!cache.contains_matching(10, |_| Some((1, 200))));
        let mut called_after_evict = false;
        assert!(!cache.contains_matching(10, |_| {
            called_after_evict = true;
            Some((1, 200))
        }));
        assert!(!called_after_evict);
    }

    #[test]
    fn gso_sent_packet_count_does_not_drop_packet_zero_on_short_write() {
        let p0 = [1u8; 1200];
        let p1 = [2u8; 1200];
        let p2 = [3u8; 500];
        let payloads: [&[u8]; 3] = [&p0, &p1, &p2];
        let total = 2900;

        assert_eq!(gso_sent_packet_count(&payloads, total, 0), 0);
        assert_eq!(gso_sent_packet_count(&payloads, total, 1199), 0);
        assert_eq!(gso_sent_packet_count(&payloads, total, 1200), 1);
        assert_eq!(gso_sent_packet_count(&payloads, total, 2399), 1);
        assert_eq!(gso_sent_packet_count(&payloads, total, 2400), 2);
        assert_eq!(gso_sent_packet_count(&payloads, total, 2900), 3);
    }

    #[test]
    fn gro_batch_segments_yields_one_empty_slice_for_zero_byte_datagram() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let batch = RecvGroBatch {
            bytes: 0,
            segment_size: 0,
            peer,
        };
        let buf = [0xaa; 16];
        let parts: Vec<&[u8]> = batch.segments(&buf).collect();
        assert_eq!(parts, vec![&b""[..]]);

        let empty_buf: [u8; 0] = [];
        let parts_empty: Vec<&[u8]> = batch.segments(&empty_buf).collect();
        assert_eq!(parts_empty, vec![&b""[..]]);
    }
}
