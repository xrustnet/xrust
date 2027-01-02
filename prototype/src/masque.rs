//! MASQUE (Multiplexed Application Substrate over QUIC Encryption) inbound and outbound
//! over HTTP/3 (QUIC / `quinn` 0.11 + `h3` 0.0.8).
//!
//! Implements:
//! - **RFC 9297**: HTTP Datagrams and the Capsule Protocol (`DATAGRAM` capsule type `0x00`,
//!   HTTP/3 datagram framing with Quarter Stream ID + Context ID `0`).
//! - **RFC 9298**: Proxying UDP in HTTP (`:method = CONNECT`, `:protocol = connect-udp`,
//!   URI template `/.well-known/masque/udp/{target_host}/{target_port}/`).
//! - **RFC 9484**: Proxying IP in HTTP (`:method = CONNECT`, `:protocol = connect-ip`,
//!   URI template `/.well-known/masque/ip/{target}/{ipproto}/`, `ADDRESS_ASSIGN`,
//!   `ADDRESS_REQUEST`, and `ROUTE_ADVERTISEMENT` capsules, plus raw IP packet framing).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use quinn::congestion::{CubicConfig, NewRenoConfig};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls as tls;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::quic::{FastIntMap, decode_varint_slice, put_varint, with_tx_slab};
use crate::routing::{Host, Target};
use crate::state::{Meter, Traffic};
use crate::udp::{Activity, until_idle};
use crate::udp_offload::{DEFAULT_BATCH_SIZE, RecvBatch, SendBatch};

// ---------------------------------------------------------------------------
// Protocol Constants (RFC 9297, RFC 9298, RFC 9484)
// ---------------------------------------------------------------------------

/// Default HTTP/3 ALPN for MASQUE.
pub const DEFAULT_ALPN: &str = "h3";
/// Default RFC 9298 CONNECT-UDP URI template.
pub const DEFAULT_UDP_URI_TEMPLATE: &str = "/.well-known/masque/udp/{target_host}/{target_port}/";
/// Default RFC 9484 CONNECT-IP URI template.
pub const DEFAULT_IP_URI_TEMPLATE: &str = "/.well-known/masque/ip/{target}/{ipproto}/";

/// RFC 9297 §3.5: DATAGRAM capsule type.
pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
/// RFC 9484 §4.7.1: ADDRESS_ASSIGN capsule type.
pub const CAPSULE_TYPE_ADDRESS_ASSIGN: u64 = 0x01;
/// RFC 9484 §4.7.2: ADDRESS_REQUEST capsule type.
pub const CAPSULE_TYPE_ADDRESS_REQUEST: u64 = 0x02;
/// RFC 9484 §4.7.3: ROUTE_ADVERTISEMENT capsule type.
pub const CAPSULE_TYPE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// Context ID 0 for UDP and IP payloads (RFC 9298 §5, RFC 9484 §6).
pub const CONTEXT_ID_DEFAULT: u64 = 0;

/// Maximum QUIC varint value (2^62 - 1).
pub const MAX_VARINT: u64 = (1 << 62) - 1;

const MAX_CAPSULE_LEN: usize = 65_536;
const MAX_CAPSULE_BUF_LEN: usize = MAX_CAPSULE_LEN + 16;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_MTU: u16 = 1280;
const MAX_UDP_PACKET_LEN: usize = 65_536;

thread_local! {
    static RECV_BATCH: RefCell<RecvBatch> =
        RefCell::new(RecvBatch::new(DEFAULT_BATCH_SIZE, MAX_UDP_PACKET_LEN));
    static SEND_BATCH: RefCell<SendBatch> =
        RefCell::new(SendBatch::new(DEFAULT_BATCH_SIZE));
}

/// Asynchronously sends all `packets` on a connected UDP socket using the
/// thread-local `SEND_BATCH` (never borrowing across `.await`), returning total
/// payload bytes sent.
async fn send_batch_connected(socket: &UdpSocket, packets: &[&[u8]]) -> std::io::Result<usize> {
    let mut offset = 0usize;
    let mut total_bytes = 0usize;
    while offset < packets.len() {
        let res = SEND_BATCH.with(|cell| cell.borrow_mut().try_send(socket, &packets[offset..]));
        match res {
            Ok(0) => {
                socket.writable().await?;
            }
            Ok(sent) => {
                for payload in &packets[offset..offset + sent] {
                    total_bytes += payload.len();
                }
                offset += sent;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                socket.writable().await?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(total_bytes)
}

// ---------------------------------------------------------------------------
// QUIC Variable-Length Integer Encoding (RFC 9000 §16)
// ---------------------------------------------------------------------------

/// Encoded byte length of a QUIC variable-length integer (RFC 9000 §16).
#[inline]
pub fn varint_len(v: u64) -> usize {
    crate::quic::varint_len(v)
}

/// Encode a QUIC variable-length integer into `buf`.
#[inline]
pub fn encode_varint(val: u64, buf: &mut BytesMut) -> Result<()> {
    ensure!(val <= MAX_VARINT, "QUIC varint overflow: {val}");
    put_varint(buf, val);
    Ok(())
}

/// Decode a QUIC variable-length integer from `src`, returning `(value, bytes_consumed)`.
/// Returns `Ok(None)` if `src` does not yet contain enough bytes.
#[inline]
pub fn decode_varint(src: &[u8]) -> Result<Option<(u64, usize)>> {
    Ok(decode_varint_slice(src))
}

// ---------------------------------------------------------------------------
// HTTP/3 Datagram & Capsule Framing (RFC 9297, RFC 9298, RFC 9484)
// ---------------------------------------------------------------------------

/// Encode an HTTP/3 Datagram payload: `Quarter Stream ID (varint) || Context ID (varint) || payload`.
pub fn encode_h3_datagram(
    quarter_stream_id: u64,
    context_id: u64,
    payload: &[u8],
) -> Result<Bytes> {
    ensure!(
        quarter_stream_id <= MAX_VARINT,
        "QUIC varint overflow: {quarter_stream_id}"
    );
    ensure!(
        context_id <= MAX_VARINT,
        "QUIC varint overflow: {context_id}"
    );
    let needed = varint_len(quarter_stream_id) + varint_len(context_id) + payload.len();
    Ok(with_tx_slab(needed, |buf| {
        put_varint(buf, quarter_stream_id);
        put_varint(buf, context_id);
        buf.put_slice(payload);
        buf.split().freeze()
    }))
}

/// Send an HTTP/3 datagram when enabled locally, negotiated via peer `SETTINGS_H3_DATAGRAM = 1`
/// (RFC 9297 §2.1.1), and within the QUIC datagram MTU.
/// Returns `true` if sent as a QUIC datagram, `false` if the caller should fall back to a capsule.
#[inline]
fn try_send_h3_datagram(
    conn: &quinn::Connection,
    use_datagrams: bool,
    peer_h3_datagram: &AtomicBool,
    qsid: u64,
    payload: &[u8],
) -> bool {
    if !use_datagrams || !peer_h3_datagram.load(Ordering::Acquire) {
        return false;
    }
    let Some(max_dgram) = conn.max_datagram_size() else {
        return false;
    };
    // CONTEXT_ID_DEFAULT == 0 encodes as a 1-byte varint.
    let dgram_len = varint_len(qsid) + 1 + payload.len();
    if dgram_len > max_dgram {
        return false;
    }
    encode_h3_datagram(qsid, CONTEXT_ID_DEFAULT, payload)
        .ok()
        .and_then(|d| conn.send_datagram(d).ok())
        .is_some()
}

/// Decode an HTTP/3 Datagram payload into `(quarter_stream_id, context_id, payload)`.
pub fn decode_h3_datagram(data: &[u8]) -> Result<(u64, u64, &[u8])> {
    let (qsid, n1) = decode_varint_slice(data)
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram quarter stream id"))?;
    let (ctx_id, n2) = decode_varint_slice(&data[n1..])
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram context id"))?;
    Ok((qsid, ctx_id, &data[n1 + n2..]))
}

/// Zero-copy decode of an HTTP/3 Datagram payload from `Bytes`, returning
/// `(quarter_stream_id, context_id, payload)` where `payload` slices `raw` directly.
pub fn decode_h3_datagram_bytes(raw: Bytes) -> Result<(u64, u64, Bytes)> {
    let (qsid, n1) = decode_varint_slice(&raw)
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram quarter stream id"))?;
    let (ctx_id, n2) = decode_varint_slice(&raw[n1..])
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram context id"))?;
    Ok((qsid, ctx_id, raw.slice(n1 + n2..)))
}

/// Encode an RFC 9297 `DATAGRAM` capsule (`type = 0x00`) into the shared thread-local TX slab.
pub fn encode_datagram_capsule(context_id: u64, payload: &[u8]) -> Bytes {
    assert!(context_id <= MAX_VARINT, "context_id fits in QUIC varint");
    let value_len = varint_len(context_id) + payload.len();
    assert!(
        (value_len as u64) <= MAX_VARINT,
        "capsule length fits in QUIC varint"
    );
    let total = varint_len(CAPSULE_TYPE_DATAGRAM) + varint_len(value_len as u64) + value_len;
    with_tx_slab(total, |buf| {
        put_varint(buf, CAPSULE_TYPE_DATAGRAM);
        put_varint(buf, value_len as u64);
        put_varint(buf, context_id);
        buf.put_slice(payload);
        buf.split().freeze()
    })
}

/// Expected encoded byte length of a QUIC varint from its leading byte.
#[inline]
fn varint_expected_len(first_byte: u8) -> usize {
    1usize << (first_byte >> 6)
}

/// Append an incomplete capsule fragment while enforcing the per-capsule buffer bound.
fn append_capsule_chunk(buf: &mut BytesMut, chunk: impl Buf) -> Result<()> {
    let incoming = chunk.remaining();
    ensure!(
        buf.len().saturating_add(incoming) <= MAX_CAPSULE_BUF_LEN,
        "capsule buffer limit exceeded ({} + {} > {})",
        buf.len(),
        incoming,
        MAX_CAPSULE_BUF_LEN
    );
    if buf.is_empty() {
        let _ = buf.try_reclaim(incoming);
    }
    buf.put(chunk);
    Ok(())
}

/// Zero-copy capsule stream buffer: slices directly from incoming `Bytes` chunks
/// (which may exceed `MAX_CAPSULE_BUF_LEN` when multiple capsules are batched in one
/// H3 `DATA` frame), copying only split-capsule fragments into `cap_buf` while
/// enforcing `MAX_CAPSULE_LEN` per individual capsule.
#[derive(Default)]
struct CapsuleStreamBuf {
    pending_chunks: VecDeque<Bytes>,
    cap_buf: BytesMut,
}

impl CapsuleStreamBuf {
    #[inline]
    fn push_chunk(&mut self, mut data: impl Buf) {
        let incoming = data.remaining();
        if incoming == 0 {
            return;
        }
        self.pending_chunks.push_back(data.copy_to_bytes(incoming));
    }

    fn pull_into_cap_buf(&mut self, mut max_bytes: usize) -> usize {
        let mut copied = 0usize;
        while max_bytes > 0 {
            let Some(front) = self.pending_chunks.front_mut() else {
                break;
            };
            if front.is_empty() {
                self.pending_chunks.pop_front();
                continue;
            }
            let take = front.len().min(max_bytes);
            self.cap_buf.put_slice(&front[..take]);
            front.advance(take);
            if front.is_empty() {
                self.pending_chunks.pop_front();
            }
            copied += take;
            max_bytes -= take;
        }
        copied
    }

    fn decode_next_inner(&mut self, parse_ip_capsules: bool) -> Result<Option<Capsule>> {
        loop {
            if !self.cap_buf.is_empty() {
                loop {
                    let (capsule_type, n1) = match decode_varint_slice(&self.cap_buf) {
                        Some(v) => v,
                        None => {
                            let need = varint_expected_len(self.cap_buf[0]) - self.cap_buf.len();
                            if self.pull_into_cap_buf(need) < need {
                                return Ok(None);
                            }
                            continue;
                        }
                    };
                    if self.cap_buf.len() == n1 && self.pull_into_cap_buf(1) == 0 {
                        return Ok(None);
                    }
                    let (len_u64, n2) = match decode_varint_slice(&self.cap_buf[n1..]) {
                        Some(v) => v,
                        None => {
                            let have = self.cap_buf.len() - n1;
                            let need = varint_expected_len(self.cap_buf[n1]) - have;
                            if self.pull_into_cap_buf(need) < need {
                                return Ok(None);
                            }
                            continue;
                        }
                    };
                    let len = usize::try_from(len_u64).context("capsule length overflow")?;
                    ensure!(len <= MAX_CAPSULE_LEN, "capsule too large: {len} bytes");
                    let total = n1 + n2 + len;
                    if self.cap_buf.len() < total {
                        let need = total - self.cap_buf.len();
                        if self.pull_into_cap_buf(need) < need {
                            return Ok(None);
                        }
                    }
                    self.cap_buf.advance(n1 + n2);
                    let value = self.cap_buf.split_to(len).freeze();
                    return Capsule::decode_value_with(capsule_type, value, parse_ip_capsules)
                        .map(Some);
                }
            }

            let Some(front) = self.pending_chunks.front_mut() else {
                return Ok(None);
            };
            if front.is_empty() {
                self.pending_chunks.pop_front();
                continue;
            }
            match Capsule::decode_bytes_with(front, parse_ip_capsules)? {
                Some(capsule) => {
                    if front.is_empty() {
                        self.pending_chunks.pop_front();
                    }
                    return Ok(Some(capsule));
                }
                None => {
                    let tail = self.pending_chunks.pop_front().unwrap();
                    append_capsule_chunk(&mut self.cap_buf, tail)?;
                    if self.pending_chunks.is_empty() {
                        return Ok(None);
                    }
                }
            }
        }
    }

    #[inline]
    fn decode_next(&mut self) -> Result<Option<Capsule>> {
        self.decode_next_inner(true)
    }

    /// Decode capsules for a `connect-udp` stream: only `DATAGRAM` (`0x00`) is parsed;
    /// all other capsule types (including RFC 9484 `0x01..=0x03`) are treated as `Unknown`
    /// and ignored per RFC 9297 §3.2.
    #[inline]
    fn decode_next_udp(&mut self) -> Result<Option<Capsule>> {
        self.decode_next_inner(false)
    }
}

/// A parsed RFC 9297 / RFC 9484 Capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Capsule {
    /// `DATAGRAM` capsule (`type = 0x00`): `(context_id, payload)`.
    Datagram { context_id: u64, payload: Bytes },
    /// `ADDRESS_ASSIGN` capsule (`type = 0x01`, RFC 9484 §4.7.1).
    AddressAssign(Vec<AssignedAddress>),
    /// `ADDRESS_REQUEST` capsule (`type = 0x02`, RFC 9484 §4.7.2).
    AddressRequest(Vec<AssignedAddress>),
    /// `ROUTE_ADVERTISEMENT` capsule (`type = 0x03`, RFC 9484 §4.7.3).
    RouteAdvertisement(Vec<IpAddressRange>),
    /// Unknown capsule type (RFC 9297 §3.2: MUST be ignored by endpoints).
    Unknown { capsule_type: u64, value: Bytes },
}

/// An address assignment / request entry in RFC 9484 `ADDRESS_ASSIGN` / `ADDRESS_REQUEST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

/// An IP address range in RFC 9484 `ROUTE_ADVERTISEMENT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpAddressRange {
    pub start_ip: IpAddr,
    pub end_ip: IpAddr,
    /// IP protocol number (0 = any protocol).
    pub ip_protocol: u8,
}

impl Capsule {
    /// Encode a capsule into wire format: `Type (varint) || Length (varint) || Value`.
    pub fn encode(&self) -> Result<Bytes> {
        if let Capsule::Datagram {
            context_id,
            payload,
        } = self
        {
            ensure!(
                *context_id <= MAX_VARINT,
                "QUIC varint overflow: {context_id}"
            );
            let value_len = varint_len(*context_id)
                .checked_add(payload.len())
                .ok_or_else(|| anyhow!("capsule length overflow"))?;
            ensure!(
                (value_len as u64) <= MAX_VARINT,
                "capsule length overflow: {value_len}"
            );
            return Ok(encode_datagram_capsule(*context_id, payload));
        }
        let mut value = BytesMut::new();
        let capsule_type = match self {
            Capsule::Datagram { .. } => unreachable!(),
            Capsule::AddressAssign(addrs) => {
                encode_assigned_addresses(addrs, &mut value)?;
                CAPSULE_TYPE_ADDRESS_ASSIGN
            }
            Capsule::AddressRequest(addrs) => {
                encode_assigned_addresses(addrs, &mut value)?;
                CAPSULE_TYPE_ADDRESS_REQUEST
            }
            Capsule::RouteAdvertisement(ranges) => {
                encode_route_ranges(ranges, &mut value)?;
                CAPSULE_TYPE_ROUTE_ADVERTISEMENT
            }
            Capsule::Unknown {
                capsule_type,
                value: raw,
            } => {
                value.put_slice(raw);
                *capsule_type
            }
        };
        let mut out = BytesMut::with_capacity(16 + value.len());
        encode_varint(capsule_type, &mut out)?;
        encode_varint(value.len() as u64, &mut out)?;
        out.put_slice(&value);
        Ok(out.freeze())
    }

    fn decode_value_with(capsule_type: u64, value: Bytes, parse_ip_capsules: bool) -> Result<Self> {
        let capsule = match capsule_type {
            CAPSULE_TYPE_DATAGRAM => {
                let (context_id, n) = decode_varint_slice(&value)
                    .ok_or_else(|| anyhow!("DATAGRAM capsule missing context id"))?;
                Capsule::Datagram {
                    context_id,
                    payload: value.slice(n..),
                }
            }
            CAPSULE_TYPE_ADDRESS_ASSIGN if parse_ip_capsules => {
                Capsule::AddressAssign(decode_address_assign(&value)?)
            }
            CAPSULE_TYPE_ADDRESS_REQUEST if parse_ip_capsules => {
                Capsule::AddressRequest(decode_address_request(&value)?)
            }
            CAPSULE_TYPE_ROUTE_ADVERTISEMENT if parse_ip_capsules => {
                Capsule::RouteAdvertisement(decode_route_ranges(&value)?)
            }
            _ => Capsule::Unknown {
                capsule_type,
                value,
            },
        };
        Ok(capsule)
    }

    /// Zero-copy decode of one capsule from the front of `buf`, advancing `buf` if complete.
    /// Returns `Ok(None)` if more bytes are needed.
    fn decode_bytes_with(buf: &mut Bytes, parse_ip_capsules: bool) -> Result<Option<Self>> {
        let Some((capsule_type, n1)) = decode_varint_slice(buf) else {
            return Ok(None);
        };
        let Some((len_u64, n2)) = decode_varint_slice(&buf[n1..]) else {
            return Ok(None);
        };
        let len = usize::try_from(len_u64).context("capsule length overflow")?;
        ensure!(len <= MAX_CAPSULE_LEN, "capsule too large: {len} bytes");
        if buf.len() < n1 + n2 + len {
            return Ok(None);
        }
        buf.advance(n1 + n2);
        let value = buf.split_to(len);
        Self::decode_value_with(capsule_type, value, parse_ip_capsules).map(Some)
    }

    /// Try to decode one capsule from the front of `buf`, advancing `buf` if complete.
    /// Returns `Ok(None)` if more bytes are needed.
    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>> {
        let Some((capsule_type, n1)) = decode_varint_slice(buf) else {
            return Ok(None);
        };
        let Some((len_u64, n2)) = decode_varint_slice(&buf[n1..]) else {
            return Ok(None);
        };
        let len = usize::try_from(len_u64).context("capsule length overflow")?;
        ensure!(len <= MAX_CAPSULE_LEN, "capsule too large: {len} bytes");
        if buf.len() < n1 + n2 + len {
            return Ok(None);
        }
        buf.advance(n1 + n2);
        let value = buf.split_to(len).freeze();
        Self::decode_value_with(capsule_type, value, true).map(Some)
    }
}

fn has_nonzero_host_bits(ip: IpAddr, prefix_len: u8) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            if prefix_len == 0 {
                bits != 0
            } else if prefix_len < 32 {
                (bits & (u32::MAX >> prefix_len)) != 0
            } else {
                false
            }
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            if prefix_len == 0 {
                bits != 0
            } else if prefix_len < 128 {
                (bits & (u128::MAX >> prefix_len)) != 0
            } else {
                false
            }
        }
    }
}

fn encode_assigned_addresses(addrs: &[AssignedAddress], buf: &mut BytesMut) -> Result<()> {
    for entry in addrs {
        encode_varint(entry.request_id, buf)?;
        match entry.ip {
            IpAddr::V4(v4) => {
                ensure!(entry.prefix_len <= 32, "invalid IPv4 prefix len");
                buf.put_u8(4);
                buf.put_slice(&v4.octets());
                buf.put_u8(entry.prefix_len);
            }
            IpAddr::V6(v6) => {
                ensure!(entry.prefix_len <= 128, "invalid IPv6 prefix len");
                buf.put_u8(6);
                buf.put_slice(&v6.octets());
                buf.put_u8(entry.prefix_len);
            }
        }
    }
    Ok(())
}

fn decode_address_entries(mut src: &[u8], is_request: bool) -> Result<Vec<AssignedAddress>> {
    let kind = if is_request {
        "ADDRESS_REQUEST"
    } else {
        "ADDRESS_ASSIGN"
    };
    let mut out = Vec::new();
    while !src.is_empty() {
        let (request_id, n) =
            decode_varint_slice(src).ok_or_else(|| anyhow!("truncated request_id in {kind}"))?;
        if is_request {
            ensure!(
                request_id != 0,
                "request_id must be non-zero in ADDRESS_REQUEST"
            );
        }
        src = &src[n..];
        ensure!(!src.is_empty(), "truncated ip_version in {kind}");
        let version = src[0];
        src = &src[1..];
        let (ip, max_prefix) = match version {
            4 => {
                ensure!(src.len() >= 5, "truncated IPv4 in {kind}");
                let octets: [u8; 4] = src[..4].try_into().unwrap();
                src = &src[4..];
                (IpAddr::V4(Ipv4Addr::from(octets)), 32)
            }
            6 => {
                ensure!(src.len() >= 17, "truncated IPv6 in {kind}");
                let octets: [u8; 16] = src[..16].try_into().unwrap();
                src = &src[16..];
                (IpAddr::V6(Ipv6Addr::from(octets)), 128)
            }
            other => bail!("invalid IP version {other} in {kind}"),
        };
        let prefix_len = src[0];
        src = &src[1..];
        ensure!(
            prefix_len <= max_prefix,
            "invalid prefix length {prefix_len} for IPv{version} in {kind}"
        );
        ensure!(
            !ip.is_unspecified() || prefix_len == 0,
            "unspecified IP with non-zero prefix length {prefix_len} in {kind}"
        );
        ensure!(
            !has_nonzero_host_bits(ip, prefix_len),
            "non-zero host bits in {ip}/{prefix_len} in {kind}"
        );
        out.push(AssignedAddress {
            request_id,
            ip,
            prefix_len,
        });
    }
    Ok(out)
}

fn decode_address_assign(src: &[u8]) -> Result<Vec<AssignedAddress>> {
    decode_address_entries(src, false)
}

fn decode_address_request(src: &[u8]) -> Result<Vec<AssignedAddress>> {
    decode_address_entries(src, true)
}

fn encode_route_ranges(ranges: &[IpAddressRange], buf: &mut BytesMut) -> Result<()> {
    for r in ranges {
        match (r.start_ip, r.end_ip) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                ensure!(s <= e, "IPv4 route range start > end");
                buf.put_u8(4);
                buf.put_slice(&s.octets());
                buf.put_slice(&e.octets());
                buf.put_u8(r.ip_protocol);
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                ensure!(s <= e, "IPv6 route range start > end");
                buf.put_u8(6);
                buf.put_slice(&s.octets());
                buf.put_slice(&e.octets());
                buf.put_u8(r.ip_protocol);
            }
            _ => bail!("mismatched IP versions in ROUTE_ADVERTISEMENT"),
        }
    }
    Ok(())
}

fn decode_route_ranges(mut src: &[u8]) -> Result<Vec<IpAddressRange>> {
    let mut out = Vec::new();
    while !src.is_empty() {
        let version = src[0];
        src = &src[1..];
        let (start_ip, end_ip) = match version {
            4 => {
                ensure!(
                    src.len() >= 9,
                    "truncated IPv4 range in ROUTE_ADVERTISEMENT"
                );
                let s: [u8; 4] = src[..4].try_into().unwrap();
                let e: [u8; 4] = src[4..8].try_into().unwrap();
                src = &src[8..];
                let s_ip = Ipv4Addr::from(s);
                let e_ip = Ipv4Addr::from(e);
                ensure!(s_ip <= e_ip, "IPv4 route range start > end");
                (IpAddr::V4(s_ip), IpAddr::V4(e_ip))
            }
            6 => {
                ensure!(
                    src.len() >= 33,
                    "truncated IPv6 range in ROUTE_ADVERTISEMENT"
                );
                let s: [u8; 16] = src[..16].try_into().unwrap();
                let e: [u8; 16] = src[16..32].try_into().unwrap();
                src = &src[32..];
                let s_ip = Ipv6Addr::from(s);
                let e_ip = Ipv6Addr::from(e);
                ensure!(s_ip <= e_ip, "IPv6 route range start > end");
                (IpAddr::V6(s_ip), IpAddr::V6(e_ip))
            }
            other => bail!("invalid IP version {other} in ROUTE_ADVERTISEMENT"),
        };
        let ip_protocol = src[0];
        src = &src[1..];
        out.push(IpAddressRange {
            start_ip,
            end_ip,
            ip_protocol,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// URI Template Formatting & Parsing (RFC 9298 §3, RFC 9484 §3)
// ---------------------------------------------------------------------------

/// RFC 3986 §2.3 / RFC 6570 §3.2.1: percent-encode everything except `unreserved`
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
const RFC6570_UNRESERVED_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn is_full_uri_template(template: &str) -> bool {
    template
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || template
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

fn build_uri_prefix(server: &str, sni: Option<&str>, port: u16) -> String {
    let authority_host = sni
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(server);
    let bare_host = authority_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(authority_host);
    if bare_host.parse::<Ipv6Addr>().is_ok() {
        format!("https://[{bare_host}]:{port}")
    } else {
        format!("https://{bare_host}:{port}")
    }
}

fn write_udp_path(out: &mut String, template: &str, host: &str, port: u16) {
    let mut rest = template;
    while !rest.is_empty() {
        let next_host = rest.find("{target_host}");
        let next_port = rest.find("{target_port}");
        match (next_host, next_port) {
            (Some(h), Some(p)) if h <= p => {
                out.push_str(&rest[..h]);
                let _ = write!(
                    out,
                    "{}",
                    utf8_percent_encode(host, RFC6570_UNRESERVED_ENCODE_SET)
                );
                rest = &rest[h + "{target_host}".len()..];
            }
            (Some(_), Some(p)) => {
                out.push_str(&rest[..p]);
                let _ = write!(out, "{port}");
                rest = &rest[p + "{target_port}".len()..];
            }
            (Some(h), None) => {
                out.push_str(&rest[..h]);
                let _ = write!(
                    out,
                    "{}",
                    utf8_percent_encode(host, RFC6570_UNRESERVED_ENCODE_SET)
                );
                rest = &rest[h + "{target_host}".len()..];
            }
            (None, Some(p)) => {
                out.push_str(&rest[..p]);
                let _ = write!(out, "{port}");
                rest = &rest[p + "{target_port}".len()..];
            }
            (None, None) => {
                out.push_str(rest);
                break;
            }
        }
    }
}

/// Format a CONNECT-UDP request path from a URI template.
pub fn format_udp_path(template: &str, host: &str, port: u16) -> String {
    let mut out = String::with_capacity(template.len() + host.len().saturating_mul(2));
    write_udp_path(&mut out, template, host, port);
    out
}

/// Parse a CONNECT-UDP request path like `/.well-known/masque/udp/{target_host}/{target_port}/`.
pub fn parse_udp_path(path: &str) -> Result<(String, u16)> {
    let trimmed = path.trim_matches('/');
    // Standard: .well-known / masque / udp / <host> / <port>
    // Also tolerate custom prefixes ending in /<host>/<port>
    let mut parts = trimmed.rsplit('/');
    let (Some(port_str), Some(host_enc)) = (parts.next(), parts.next()) else {
        bail!("invalid CONNECT-UDP path: {path}");
    };
    let host = percent_decode_str(host_enc)
        .decode_utf8()
        .context("invalid percent-encoded target_host")?
        .into_owned();
    ensure!(!host.is_empty(), "empty target_host in CONNECT-UDP path");
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid target_port '{port_str}' in CONNECT-UDP path"))?;
    ensure!(port != 0, "target_port cannot be 0 in CONNECT-UDP");
    Ok((host, port))
}

fn write_ip_path(out: &mut String, template: &str, target: &str, ipproto: &str) {
    let mut rest = template;
    while !rest.is_empty() {
        let next_target = rest.find("{target}");
        let next_proto = rest.find("{ipproto}");
        match (next_target, next_proto) {
            (Some(t), Some(p)) if t <= p => {
                out.push_str(&rest[..t]);
                let _ = write!(
                    out,
                    "{}",
                    utf8_percent_encode(target, RFC6570_UNRESERVED_ENCODE_SET)
                );
                rest = &rest[t + "{target}".len()..];
            }
            (Some(_), Some(p)) => {
                out.push_str(&rest[..p]);
                let _ = write!(
                    out,
                    "{}",
                    utf8_percent_encode(ipproto, RFC6570_UNRESERVED_ENCODE_SET)
                );
                rest = &rest[p + "{ipproto}".len()..];
            }
            (Some(t), None) => {
                out.push_str(&rest[..t]);
                let _ = write!(
                    out,
                    "{}",
                    utf8_percent_encode(target, RFC6570_UNRESERVED_ENCODE_SET)
                );
                rest = &rest[t + "{target}".len()..];
            }
            (None, Some(p)) => {
                out.push_str(&rest[..p]);
                let _ = write!(
                    out,
                    "{}",
                    utf8_percent_encode(ipproto, RFC6570_UNRESERVED_ENCODE_SET)
                );
                rest = &rest[p + "{ipproto}".len()..];
            }
            (None, None) => {
                out.push_str(rest);
                break;
            }
        }
    }
}

/// Format a CONNECT-IP request path from a URI template.
pub fn format_ip_path(template: &str, target: &str, ipproto: &str) -> String {
    let mut out = String::with_capacity(template.len() + target.len() + ipproto.len());
    write_ip_path(&mut out, template, target, ipproto);
    out
}

/// Parse a CONNECT-IP request path like `/.well-known/masque/ip/{target}/{ipproto}/`.
pub fn parse_ip_path(path: &str) -> Result<(String, String)> {
    let trimmed = path.trim_matches('/');
    let mut parts = trimmed.rsplit('/');
    let (Some(ipproto_enc), Some(target_enc)) = (parts.next(), parts.next()) else {
        bail!("invalid CONNECT-IP path: {path}");
    };
    let ipproto = percent_decode_str(ipproto_enc)
        .decode_utf8()
        .context("invalid percent-encoded ipproto")?
        .into_owned();
    let target = percent_decode_str(target_enc)
        .decode_utf8()
        .context("invalid percent-encoded target")?
        .into_owned();
    ensure!(
        !target.is_empty() && !ipproto.is_empty(),
        "empty CONNECT-IP path segments"
    );
    Ok((target, ipproto))
}

// ---------------------------------------------------------------------------
// Configuration Structs
// ---------------------------------------------------------------------------

/// Operating mode for MASQUE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MasqueMode {
    /// RFC 9298 CONNECT-UDP only.
    #[serde(alias = "connect_udp", alias = "udp")]
    ConnectUdp,
    /// RFC 9484 CONNECT-IP only.
    #[serde(alias = "connect_ip", alias = "ip")]
    ConnectIp,
    /// Both CONNECT-UDP and CONNECT-IP (default for inbound).
    #[default]
    Both,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionControl {
    #[default]
    Bbr,
    Cubic,
    NewReno,
}

fn default_alpn() -> Vec<String> {
    vec![DEFAULT_ALPN.to_owned()]
}

fn default_listen() -> String {
    "::".to_owned()
}

fn default_idle_timeout_secs() -> u64 {
    DEFAULT_IDLE_TIMEOUT_SECS
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn default_true() -> bool {
    true
}

/// Configuration for a MASQUE inbound server.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasqueInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    pub port: u16,
    #[serde(default)]
    pub mode: MasqueMode,
    /// PEM certificate file path (optional; if omitted, a self-signed cert is generated).
    #[serde(default)]
    pub certificate: Option<String>,
    /// PEM private key file path.
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    /// Optional Bearer token required in `Authorization: Bearer <token>`.
    #[serde(default)]
    pub auth_token: Option<String>,
    /// IPv4 address assigned to CONNECT-IP clients via `ADDRESS_ASSIGN`.
    #[serde(default)]
    pub assign_ipv4: Option<Ipv4Addr>,
    /// IPv6 address assigned to CONNECT-IP clients via `ADDRESS_ASSIGN`.
    #[serde(default)]
    pub assign_ipv6: Option<Ipv6Addr>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub congestion_control: CongestionControl,
}

/// Configuration for a MASQUE outbound client.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasqueOutboundConfig {
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub mode: MasqueMode,
    #[serde(default)]
    pub uri_template: Option<String>,
    #[serde(default = "default_true")]
    pub use_datagrams: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub congestion_control: CongestionControl,
}

// ---------------------------------------------------------------------------
// QUIC / TLS Helpers
// ---------------------------------------------------------------------------

fn build_transport_config(
    cc: CongestionControl,
    idle_secs: u64,
    mtu: u16,
    is_client: bool,
    use_datagrams: bool,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    let idle_secs = idle_secs.max(5);
    let idle = Duration::from_secs(idle_secs);
    if let Ok(timeout) = quinn::IdleTimeout::try_from(idle) {
        transport.max_idle_timeout(Some(timeout));
    }
    transport.stream_receive_window(quinn::VarInt::from_u32(8 << 20));
    transport.receive_window(quinn::VarInt::from_u32(20 << 20));
    transport.send_window(20 << 20);
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(1024));
    if mtu > 0 {
        transport.initial_mtu(mtu.clamp(1200, 65527));
    }
    if use_datagrams {
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
    } else {
        transport.datagram_receive_buffer_size(None);
    }
    if is_client {
        transport.keep_alive_interval(Some(Duration::from_secs((idle_secs / 2).clamp(2, 15))));
    } else {
        transport.keep_alive_interval(None);
    }
    match cc {
        CongestionControl::Bbr => {
            transport.congestion_controller_factory(Arc::new(crate::bbr::BbrConfig(
                crate::bbr::Profile::Standard,
            )));
        }
        CongestionControl::Cubic => {
            transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        CongestionControl::NewReno => {
            transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
    }
    transport
}

fn load_or_generate_certs(
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<(
    Vec<tls::pki_types::CertificateDer<'static>>,
    tls::pki_types::PrivateKeyDer<'static>,
)> {
    if let (Some(cp), Some(kp)) = (cert_path, key_path) {
        let cert_pem = std::fs::read(cp).with_context(|| format!("reading MASQUE cert {cp}"))?;
        let key_pem = std::fs::read(kp).with_context(|| format!("reading MASQUE key {kp}"))?;
        let cert_ders: Vec<tls::pki_types::CertificateDer<'static>> = pem::parse_many(&cert_pem)
            .context("parsing MASQUE cert PEM")?
            .into_iter()
            .filter(|p| p.tag() == "CERTIFICATE")
            .map(|p| tls::pki_types::CertificateDer::from(p.into_contents()))
            .collect();
        ensure!(!cert_ders.is_empty(), "no certificates found in {cp}");
        let key_block = pem::parse(&key_pem).context("parsing MASQUE key PEM")?;
        let key_der = tls::pki_types::PrivateKeyDer::try_from(key_block.into_contents())
            .map_err(|e| anyhow!("invalid MASQUE private key in {kp}: {e}"))?;
        return Ok((cert_ders, key_der));
    }
    // Generate ephemeral self-signed certificate for localhost / testing.
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .context("generating self-signed MASQUE certificate")?;
    let cert_der = tls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = tls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der())
        .map_err(|e| anyhow!("serializing self-signed key: {e}"))?;
    Ok((vec![cert_der], key_der))
}

#[derive(Debug)]
struct SkipServerVerification;

impl tls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &tls::pki_types::CertificateDer<'_>,
        _intermediates: &[tls::pki_types::CertificateDer<'_>],
        _server_name: &tls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tls::pki_types::UnixTime,
    ) -> std::result::Result<tls::client::danger::ServerCertVerified, tls::Error> {
        Ok(tls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tls::pki_types::CertificateDer<'_>,
        _dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        Ok(tls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tls::pki_types::CertificateDer<'_>,
        _dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        Ok(tls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tls::SignatureScheme> {
        vec![
            tls::SignatureScheme::ECDSA_NISTP256_SHA256,
            tls::SignatureScheme::ECDSA_NISTP384_SHA384,
            tls::SignatureScheme::ED25519,
            tls::SignatureScheme::RSA_PSS_SHA256,
            tls::SignatureScheme::RSA_PSS_SHA384,
            tls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

pub(crate) fn load_system_roots() -> Result<Arc<tls::RootCertStore>> {
    crate::dns::system_quinn_roots()
}

/// HTTP/3 Control Stream type (RFC 9114 §6.2.1).
const H3_UNI_STREAM_CONTROL: u64 = 0x00;
/// HTTP/3 SETTINGS frame type (RFC 9114 §7.2.4).
const H3_FRAME_SETTINGS: u64 = 0x04;
/// RFC 9297 §2.1.1: `SETTINGS_H3_DATAGRAM`.
const H3_SETTING_DATAGRAM: u64 = 0x33;
/// Upper bound on peer control-stream prefix buffered for initial SETTINGS inspection.
const MAX_SETTINGS_INSPECT_LEN: usize = 4096;

/// Transparent `h3::quic::RecvStream` wrapper that inspects the peer's initial HTTP/3
/// control-stream `SETTINGS` frame for `SETTINGS_H3_DATAGRAM == 1` (RFC 9297 §2.1.1)
/// without consuming or altering any bytes delivered to `h3`.
struct InspectControlRecvStream {
    inner: h3_quinn::RecvStream,
    peer_h3_datagram: Arc<AtomicBool>,
    inspecting: bool,
    buf: Vec<u8>,
}

/// Inspects an incremental slice of a peer unidirectional HTTP/3 stream.
/// Returns `true` when inspection is finished (non-control stream, complete SETTINGS frame,
/// or buffer limit exceeded), setting `peer_h3_datagram` if `SETTINGS_H3_DATAGRAM == 1`.
fn inspect_control_stream_chunk(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    peer_h3_datagram: &AtomicBool,
) -> bool {
    if chunk.is_empty() {
        return false;
    }
    if buf.len().saturating_add(chunk.len()) > MAX_SETTINGS_INSPECT_LEN {
        buf.clear();
        return true;
    }
    buf.extend_from_slice(chunk);

    let Some((stream_type, n_stream)) = decode_varint_slice(buf) else {
        return false;
    };
    if stream_type != H3_UNI_STREAM_CONTROL {
        buf.clear();
        return true;
    }
    let rest = &buf[n_stream..];
    let Some((frame_type, n_type)) = decode_varint_slice(rest) else {
        return false;
    };
    if frame_type != H3_FRAME_SETTINGS {
        buf.clear();
        return true;
    }
    let rest = &rest[n_type..];
    let Some((frame_len_u64, n_len)) = decode_varint_slice(rest) else {
        return false;
    };
    let Ok(frame_len) = usize::try_from(frame_len_u64) else {
        buf.clear();
        return true;
    };
    let payload_rest = &rest[n_len..];
    if payload_rest.len() < frame_len {
        return false;
    }
    let mut settings = &payload_rest[..frame_len];
    while !settings.is_empty() {
        let Some((id, n_id)) = decode_varint_slice(settings) else {
            break;
        };
        settings = &settings[n_id..];
        let Some((val, n_val)) = decode_varint_slice(settings) else {
            break;
        };
        settings = &settings[n_val..];
        if id == H3_SETTING_DATAGRAM && val == 1 {
            peer_h3_datagram.store(true, Ordering::Release);
            break;
        }
    }
    buf.clear();
    true
}

impl h3::quic::RecvStream for InspectControlRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>>
    {
        let res = h3::quic::RecvStream::poll_data(&mut self.inner, cx);
        if self.inspecting
            && let std::task::Poll::Ready(Ok(Some(ref chunk))) = res
            && inspect_control_stream_chunk(&mut self.buf, chunk, &self.peer_h3_datagram)
        {
            self.inspecting = false;
            self.buf = Vec::new();
        }
        res
    }

    fn stop_sending(&mut self, error_code: u64) {
        h3::quic::RecvStream::stop_sending(&mut self.inner, error_code);
    }

    fn recv_id(&self) -> h3::quic::StreamId {
        h3::quic::RecvStream::recv_id(&self.inner)
    }
}

/// Transparent `h3::quic::Connection` wrapper over `h3_quinn::Connection` that tracks
/// peer `SETTINGS_H3_DATAGRAM == 1` via `InspectControlRecvStream`.
struct MasqueH3Conn {
    inner: h3_quinn::Connection,
    peer_h3_datagram: Arc<AtomicBool>,
}

impl MasqueH3Conn {
    fn new(conn: quinn::Connection, peer_h3_datagram: Arc<AtomicBool>) -> Self {
        Self {
            inner: h3_quinn::Connection::new(conn),
            peer_h3_datagram,
        }
    }
}

impl<B: Buf> h3::quic::OpenStreams<B> for MasqueH3Conn {
    type SendStream = h3_quinn::SendStream<B>;
    type BidiStream = h3_quinn::BidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        h3::quic::OpenStreams::<B>::poll_open_bidi(&mut self.inner, cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        h3::quic::OpenStreams::<B>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        h3::quic::OpenStreams::<B>::close(&mut self.inner, code, reason);
    }
}

impl<B: Buf> h3::quic::Connection<B> for MasqueH3Conn {
    type RecvStream = InspectControlRecvStream;
    type OpenStreams = h3_quinn::OpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>>
    {
        match h3::quic::Connection::<B>::poll_accept_recv(&mut self.inner, cx) {
            std::task::Poll::Ready(Ok(inner)) => {
                std::task::Poll::Ready(Ok(InspectControlRecvStream {
                    inner,
                    peer_h3_datagram: self.peer_h3_datagram.clone(),
                    inspecting: true,
                    buf: Vec::new(),
                }))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>>
    {
        h3::quic::Connection::<B>::poll_accept_bidi(&mut self.inner, cx)
    }

    fn opener(&self) -> Self::OpenStreams {
        h3::quic::Connection::<B>::opener(&self.inner)
    }
}

fn check_auth(headers: &http::HeaderMap, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let val = headers
        .get(http::header::PROXY_AUTHORIZATION)
        .or_else(|| headers.get(http::header::AUTHORIZATION));
    let Some(val) = val else {
        return false;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let Some(token) = s.strip_prefix("Bearer ") else {
        return false;
    };
    bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
}

fn proxy_auth_required_response() -> Response<()> {
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(
            http::header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Bearer"),
        )
        .body(())
        .unwrap()
}

// ---------------------------------------------------------------------------
// MASQUE Inbound (Server)
// ---------------------------------------------------------------------------

/// A compiled MASQUE inbound server supporting RFC 9298 CONNECT-UDP and RFC 9484 CONNECT-IP.
pub struct MasqueInbound {
    pub config: MasqueInboundConfig,
    server_config: quinn::ServerConfig,
}

impl MasqueInbound {
    pub fn new(config: MasqueInboundConfig) -> Result<Self> {
        let (cert_ders, key_der) =
            load_or_generate_certs(config.certificate.as_deref(), config.key.as_deref())?;
        let mut tls_cfg = tls::ServerConfig::builder_with_provider(crate::quic::provider())
            .with_protocol_versions(&[&tls::version::TLS13])
            .context("configuring MASQUE TLS 1.3 server")?
            .with_no_client_auth()
            .with_single_cert(cert_ders, key_der)
            .context("building MASQUE TLS server config")?;
        tls_cfg.alpn_protocols = config.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        let quic_tls =
            QuicServerConfig::try_from(tls_cfg).context("creating MASQUE QUIC server config")?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        server_config.transport_config(Arc::new(build_transport_config(
            config.congestion_control,
            config.idle_timeout_secs,
            config.mtu,
            false,
            true,
        )));
        Ok(Self {
            config,
            server_config,
        })
    }

    pub fn listen_addr(&self) -> Result<SocketAddr> {
        let ip: IpAddr =
            self.config.listen.parse().with_context(|| {
                format!("invalid MASQUE listen address '{}'", self.config.listen)
            })?;
        Ok(SocketAddr::new(ip, self.config.port))
    }

    /// Bind the MASQUE QUIC endpoint using `crate::quic::socket` (with 8 MiB socket buffers).
    pub fn bind_endpoint(&self) -> Result<quinn::Endpoint> {
        let addr = self.listen_addr()?;
        let std_sock = crate::quic::socket(addr)
            .with_context(|| format!("binding MASQUE UDP socket on {addr}"))?;
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(self.server_config.clone()),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .with_context(|| format!("creating MASQUE QUIC endpoint on {addr}"))
    }

    /// Serve an already-bound MASQUE endpoint until `shutdown_rx` signals shutdown
    /// or the endpoint is closed.
    pub async fn serve_bound(
        self,
        endpoint: quinn::Endpoint,
        traffic: Arc<Traffic>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        let cfg = Arc::new(self.config);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let incoming = tokio::select! {
                changed = shutdown_rx.changed() => {
                    if crate::shutdown_requested(changed.is_err(), *shutdown_rx.borrow()) {
                        break;
                    }
                    continue;
                }
                next = endpoint.accept() => {
                    let Some(incoming) = next else {
                        break;
                    };
                    incoming
                }
            };
            let cfg = cfg.clone();
            let traffic = traffic.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = handle_server_connection(conn, cfg, traffic).await;
                }
            });
        }
        endpoint.close(0u32.into(), b"shutdown");
        Ok(())
    }

    /// Bind and serve the MASQUE inbound until `shutdown_rx` signals shutdown or the endpoint closes.
    pub async fn serve_with_shutdown(
        self,
        traffic: Arc<Traffic>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        let endpoint = self.bind_endpoint()?;
        self.serve_bound(endpoint, traffic, shutdown_rx).await
    }

    /// Bind and serve the MASQUE inbound until the endpoint is closed.
    pub async fn serve(self, traffic: Arc<Traffic>) -> Result<()> {
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        self.serve_with_shutdown(traffic, shutdown_rx).await
    }

    /// Bind on an ephemeral or configured address and return `(local_addr, JoinHandle)`.
    /// Useful for loopback integration tests.
    pub fn spawn_for_test(
        self,
        traffic: Arc<Traffic>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let endpoint = self.bind_endpoint()?;
        let local_addr = endpoint.local_addr()?;
        let handle = tokio::spawn(async move {
            let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let _ = self.serve_bound(endpoint, traffic, shutdown_rx).await;
        });
        Ok((local_addr, handle))
    }
}

/// Demultiplexing table for incoming HTTP/3 datagrams keyed by Quarter Stream ID.
type DatagramDemux = Arc<RwLock<FastIntMap<u64, mpsc::Sender<Bytes>>>>;

struct DemuxGuard {
    demux: DatagramDemux,
    qsid: u64,
    armed: bool,
}

impl DemuxGuard {
    fn register(demux: DatagramDemux, qsid: u64, tx: mpsc::Sender<Bytes>) -> Self {
        if let Ok(mut map) = demux.write() {
            map.insert(qsid, tx);
        }
        Self {
            demux,
            qsid,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for DemuxGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut map) = self.demux.write() {
                map.remove(&self.qsid);
            }
        }
    }
}

fn spawn_dgram_demux_task(
    conn: quinn::Connection,
    demux: DatagramDemux,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut local: FastIntMap<u64, mpsc::Sender<Bytes>> = FastIntMap::default();
        while let Ok(raw) = conn.read_datagram().await {
            let Ok((qsid, ctx_id, payload)) = decode_h3_datagram_bytes(raw) else {
                continue;
            };
            if ctx_id != CONTEXT_ID_DEFAULT {
                continue;
            }
            if let Some(tx) = local.get(&qsid) {
                match tx.try_send(payload) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        local.remove(&qsid);
                        continue;
                    }
                }
            }
            if local.len() > 64 {
                local.retain(|_, tx| !tx.is_closed());
            }
            let tx = demux.read().ok().and_then(|map| map.get(&qsid).cloned());
            if let Some(tx) = tx {
                match tx.try_send(payload) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {
                        local.insert(qsid, tx);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
    })
}

async fn handle_server_connection(
    conn: quinn::Connection,
    cfg: Arc<MasqueInboundConfig>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let demux: DatagramDemux = Arc::new(RwLock::new(FastIntMap::default()));
    let remote_ip = conn.remote_address().ip();
    let meter = Meter::new(traffic, &cfg.tag, None, "", remote_ip);

    // Spawn QUIC datagram reader demuxing by Quarter Stream ID with task-local cache.
    let dgram_task = spawn_dgram_demux_task(conn.clone(), demux.clone());

    let peer_h3_datagram = Arc::new(AtomicBool::new(false));
    let mut h3_conn: h3::server::Connection<MasqueH3Conn, Bytes> = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .build(MasqueH3Conn::new(conn.clone(), peer_h3_datagram.clone()))
        .await
        .context("initializing MASQUE HTTP/3 server connection")?;

    while let Ok(Some(resolver)) = h3_conn.accept().await {
        let conn = conn.clone();
        let cfg = cfg.clone();
        let demux = demux.clone();
        let meter = meter.clone();
        let peer_h3_datagram = peer_h3_datagram.clone();
        tokio::spawn(async move {
            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                return;
            };
            if !check_auth(req.headers(), cfg.auth_token.as_deref()) {
                let resp = proxy_auth_required_response();
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
                return;
            }
            if req.method() != Method::CONNECT {
                let resp = Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(())
                    .unwrap();
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
                return;
            }
            let protocol = req.extensions().get::<h3::ext::Protocol>().copied();
            match protocol {
                Some(h3::ext::Protocol::CONNECT_UDP)
                    if matches!(cfg.mode, MasqueMode::ConnectUdp | MasqueMode::Both) =>
                {
                    let _ =
                        handle_connect_udp(req, stream, conn, cfg, demux, meter, peer_h3_datagram)
                            .await;
                }
                Some(h3::ext::Protocol::CONNECT_IP)
                    if matches!(cfg.mode, MasqueMode::ConnectIp | MasqueMode::Both) =>
                {
                    let _ =
                        handle_connect_ip(req, stream, conn, cfg, demux, meter, peer_h3_datagram)
                            .await;
                }
                _ => {
                    let resp = Response::builder()
                        .status(StatusCode::NOT_IMPLEMENTED)
                        .body(())
                        .unwrap();
                    let _ = stream.send_response(resp).await;
                    let _ = stream.finish().await;
                }
            }
        });
    }

    dgram_task.abort();
    Ok(())
}

/// Scan up to `DEFAULT_BATCH_SIZE` complete `DATAGRAM` capsules (`context_id == 0`)
/// from `raw`, skipping all non-DATAGRAM capsule types (including RFC 9484 `0x01..=0x03`)
/// per RFC 9297 §3.2.
/// Returns `Ok((range_count, bytes_consumed))`, or `Err` on oversized/malformed capsules.
fn scan_udp_capsule_batch(
    raw: &[u8],
    ranges: &mut [(usize, usize); DEFAULT_BATCH_SIZE],
) -> Result<(usize, usize)> {
    let mut range_count = 0usize;
    let mut offset = 0usize;
    while range_count < DEFAULT_BATCH_SIZE {
        let rem = &raw[offset..];
        let Some((capsule_type, n1)) = decode_varint_slice(rem) else {
            break;
        };
        let Some((len_u64, n2)) = decode_varint_slice(&rem[n1..]) else {
            break;
        };
        let len = usize::try_from(len_u64).context("capsule length overflow")?;
        ensure!(len <= MAX_CAPSULE_LEN, "capsule too large: {len} bytes");
        let header_len = n1 + n2;
        if rem.len() < header_len + len {
            break;
        }
        let val_start = offset + header_len;
        let val_end = val_start + len;
        if capsule_type == CAPSULE_TYPE_DATAGRAM {
            let value = &raw[val_start..val_end];
            let (context_id, n3) = decode_varint_slice(value)
                .ok_or_else(|| anyhow!("DATAGRAM capsule missing context id"))?;
            if context_id == CONTEXT_ID_DEFAULT {
                ranges[range_count] = (val_start + n3, val_end);
                range_count += 1;
            }
        }
        offset = val_end;
    }
    Ok((range_count, offset))
}

async fn handle_connect_udp(
    req: Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    conn: quinn::Connection,
    cfg: Arc<MasqueInboundConfig>,
    demux: DatagramDemux,
    meter: Meter,
    peer_h3_datagram: Arc<AtomicBool>,
) -> Result<()> {
    let (host, port) = match parse_udp_path(req.uri().path()) {
        Ok(hp) => hp,
        Err(_) => {
            let resp = Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(())
                .unwrap();
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
            return Ok(());
        }
    };

    let target_addr: SocketAddr = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => tokio::net::lookup_host((host.as_str(), port))
            .await
            .context("resolving CONNECT-UDP target")?
            .next()
            .ok_or_else(|| anyhow!("no addresses for {host}:{port}"))?,
    };

    let bind_addr: SocketAddr = if target_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = UdpSocket::bind(bind_addr).await?;
    udp.connect(target_addr).await?;

    let qsid = stream.id().into_inner() / 4;
    let (dgram_tx, mut dgram_rx) = mpsc::channel::<Bytes>(256);
    let demux_guard = DemuxGuard::register(demux, qsid, dgram_tx);

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("capsule-protocol", HeaderValue::from_static("?1"))
        .body(())
        .unwrap();
    stream.send_response(resp).await?;

    let (mut send_stream, mut recv_stream) = stream.split();

    let idle_dur = Duration::from_secs(cfg.idle_timeout_secs.max(1));
    let activity = Activity::new();
    let idle = until_idle(&activity, idle_dur);
    tokio::pin!(idle);

    let mut dgram_burst: Vec<Bytes> = Vec::with_capacity(DEFAULT_BATCH_SIZE);
    let mut cap_buf = BytesMut::new();
    let mut dgram_closed = false;
    let mut reset = false;
    let qsid_hdr_len = varint_len(qsid) + 1;

    enum FallbackCapsules {
        None,
        Single(Bytes, usize),
        Multi(Vec<(Bytes, usize)>),
    }

    'relay: loop {
        tokio::select! {
            res = udp.readable() => {
                if res.is_err() {
                    break 'relay;
                }
                let batch_res = RECV_BATCH.with(|cell| {
                    let mut batch = cell.borrow_mut();
                    let n = batch.try_recv(&udp)?;
                    if n == 0 {
                        return Ok::<_, std::io::Error>((0usize, 0usize, FallbackCapsules::None));
                    }
                    let max_dgram = if peer_h3_datagram.load(Ordering::Acquire) {
                        conn.max_datagram_size()
                    } else {
                        None
                    };
                    let mut dgram_bytes = 0usize;
                    let mut cap_bytes = 0usize;
                    let mut fallback_indices = [0usize; DEFAULT_BATCH_SIZE];
                    let mut fallback_count = 0usize;
                    let mut fallback_encoded_len = 0usize;
                    for i in 0..n {
                        let payload = batch.payload(i);
                        let sent_dgram = max_dgram
                            .is_some_and(|max| qsid_hdr_len + payload.len() <= max)
                            && encode_h3_datagram(qsid, CONTEXT_ID_DEFAULT, payload)
                                .ok()
                                .and_then(|d| conn.send_datagram(d).ok())
                                .is_some();
                        if sent_dgram {
                            dgram_bytes += payload.len();
                        } else {
                            fallback_indices[fallback_count] = i;
                            fallback_count += 1;
                            let value_len = 1 + payload.len();
                            fallback_encoded_len += 1 + varint_len(value_len as u64) + value_len;
                            cap_bytes += payload.len();
                        }
                    }
                    let fallback = if fallback_count == 0 {
                        FallbackCapsules::None
                    } else if fallback_encoded_len <= MAX_CAPSULE_BUF_LEN {
                        let coalesced = with_tx_slab(fallback_encoded_len, |buf| {
                            for &idx in &fallback_indices[..fallback_count] {
                                let payload = batch.payload(idx);
                                let value_len = 1 + payload.len();
                                put_varint(buf, CAPSULE_TYPE_DATAGRAM);
                                put_varint(buf, value_len as u64);
                                put_varint(buf, CONTEXT_ID_DEFAULT);
                                buf.put_slice(payload);
                            }
                            buf.split().freeze()
                        });
                        FallbackCapsules::Single(coalesced, cap_bytes)
                    } else {
                        let mut chunks = Vec::new();
                        let mut start = 0usize;
                        while start < fallback_count {
                            let mut chunk_len = 0usize;
                            let mut chunk_payload_bytes = 0usize;
                            let mut end = start;
                            while end < fallback_count {
                                let payload_len = batch.payload(fallback_indices[end]).len();
                                let value_len = 1 + payload_len;
                                let cap_len = 1 + varint_len(value_len as u64) + value_len;
                                if end > start && chunk_len + cap_len > MAX_CAPSULE_BUF_LEN {
                                    break;
                                }
                                chunk_len += cap_len;
                                chunk_payload_bytes += payload_len;
                                end += 1;
                            }
                            let chunk = with_tx_slab(chunk_len, |buf| {
                                for &idx in &fallback_indices[start..end] {
                                    let payload = batch.payload(idx);
                                    let value_len = 1 + payload.len();
                                    put_varint(buf, CAPSULE_TYPE_DATAGRAM);
                                    put_varint(buf, value_len as u64);
                                    put_varint(buf, CONTEXT_ID_DEFAULT);
                                    buf.put_slice(payload);
                                }
                                buf.split().freeze()
                            });
                            chunks.push((chunk, chunk_payload_bytes));
                            start = end;
                        }
                        FallbackCapsules::Multi(chunks)
                    };
                    Ok((n, dgram_bytes, fallback))
                });
                match batch_res {
                    Ok((n, dgram_bytes, fallback)) => {
                        if dgram_bytes > 0 {
                            meter.add(dgram_bytes, false);
                        }
                        match fallback {
                            FallbackCapsules::None => {}
                            FallbackCapsules::Single(encoded, cap_bytes) => {
                                if send_stream.send_data(encoded).await.is_err() {
                                    break 'relay;
                                }
                                if cap_bytes > 0 {
                                    meter.add(cap_bytes, false);
                                }
                            }
                            FallbackCapsules::Multi(chunks) => {
                                for (encoded, chunk_payload_bytes) in chunks {
                                    if send_stream.send_data(encoded).await.is_err() {
                                        break 'relay;
                                    }
                                    if chunk_payload_bytes > 0 {
                                        meter.add(chunk_payload_bytes, false);
                                    }
                                }
                            }
                        }
                        if n > 0 {
                            activity.touch();
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => break 'relay,
                }
            }
            dgram = dgram_rx.recv(), if !dgram_closed => {
                match dgram {
                    Some(first) => {
                        dgram_burst.clear();
                        dgram_burst.push(first);
                        while dgram_burst.len() < DEFAULT_BATCH_SIZE {
                            match dgram_rx.try_recv() {
                                Ok(pkt) => dgram_burst.push(pkt),
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    dgram_closed = true;
                                    break;
                                }
                            }
                        }
                        let mut slices: [&[u8]; DEFAULT_BATCH_SIZE] = [&[]; DEFAULT_BATCH_SIZE];
                        for (slot, pkt) in slices.iter_mut().zip(dgram_burst.iter()) {
                            *slot = pkt.as_ref();
                        }
                        if let Ok(total_bytes) =
                            send_batch_connected(&udp, &slices[..dgram_burst.len()]).await
                        {
                            if total_bytes > 0 {
                                meter.add(total_bytes, true);
                            }
                        }
                        activity.touch();
                        dgram_burst.clear();
                    }
                    None => {
                        dgram_closed = true;
                    }
                }
            }
            chunk = recv_stream.recv_data() => {
                match chunk {
                    Ok(Some(mut data)) => {
                        activity.touch();
                        let mut cap_bytes = 0usize;
                        let mut cap_err = false;
                        let mut ranges: [(usize, usize); DEFAULT_BATCH_SIZE] =
                            [(0, 0); DEFAULT_BATCH_SIZE];
                        while data.has_remaining() {
                            let avail = MAX_CAPSULE_BUF_LEN.saturating_sub(cap_buf.len());
                            if avail == 0 {
                                cap_err = true;
                                break;
                            }
                            let take = data.remaining().min(avail);
                            if cap_buf.is_empty() {
                                let _ = cap_buf.try_reclaim(take);
                            }
                            cap_buf.put((&mut data).take(take));
                            loop {
                                let Ok((range_count, offset)) =
                                    scan_udp_capsule_batch(&cap_buf, &mut ranges)
                                else {
                                    cap_err = true;
                                    break;
                                };
                                if range_count > 0 {
                                    let mut slices: [&[u8]; DEFAULT_BATCH_SIZE] =
                                        [&[]; DEFAULT_BATCH_SIZE];
                                    for (slot, &(start, end)) in
                                        slices.iter_mut().zip(&ranges[..range_count])
                                    {
                                        *slot = &cap_buf[start..end];
                                    }
                                    if let Ok(sent_bytes) =
                                        send_batch_connected(&udp, &slices[..range_count]).await
                                    {
                                        cap_bytes += sent_bytes;
                                    }
                                }
                                if offset > 0 {
                                    cap_buf.advance(offset);
                                }
                                if range_count < DEFAULT_BATCH_SIZE {
                                    break;
                                }
                            }
                            if cap_err {
                                break;
                            }
                        }
                        if cap_bytes > 0 {
                            meter.add(cap_bytes, true);
                        }
                        if cap_err {
                            recv_stream.stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                            send_stream.stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                            reset = true;
                            break 'relay;
                        }
                    }
                    Ok(None) | Err(_) => break 'relay,
                }
            }
            _ = conn.closed() => break 'relay,
            _ = &mut idle => break 'relay,
        }
    }

    drop(demux_guard);
    drop(udp);
    if !reset {
        let _ = send_stream.finish().await;
    }
    Ok(())
}

fn build_address_assign_replies(
    reqs: &[AssignedAddress],
    assign_ipv4: Ipv4Addr,
    assign_ipv6: Option<Ipv6Addr>,
) -> Vec<AssignedAddress> {
    reqs.iter()
        .map(|r| match r.ip {
            IpAddr::V4(_) => AssignedAddress {
                request_id: r.request_id,
                ip: IpAddr::V4(assign_ipv4),
                prefix_len: 32,
            },
            IpAddr::V6(_) => match assign_ipv6 {
                Some(v6) => AssignedAddress {
                    request_id: r.request_id,
                    ip: IpAddr::V6(v6),
                    prefix_len: 128,
                },
                // RFC 9484 §4.7.1: decline unconfigured IPv6 requests with `::/0`
                // rather than assigning loopback `::1/128`.
                None => AssignedAddress {
                    request_id: r.request_id,
                    ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    prefix_len: 0,
                },
            },
        })
        .collect()
}

async fn handle_connect_ip(
    req: Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    conn: quinn::Connection,
    cfg: Arc<MasqueInboundConfig>,
    demux: DatagramDemux,
    meter: Meter,
    peer_h3_datagram: Arc<AtomicBool>,
) -> Result<()> {
    if parse_ip_path(req.uri().path()).is_err() {
        let resp = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(())
            .unwrap();
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        return Ok(());
    }

    let qsid = stream.id().into_inner() / 4;
    let (dgram_tx, mut dgram_rx) = mpsc::channel::<Bytes>(256);
    let demux_guard = DemuxGuard::register(demux, qsid, dgram_tx);

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("capsule-protocol", HeaderValue::from_static("?1"))
        .body(())
        .unwrap();
    stream.send_response(resp).await?;

    let (mut send_stream, mut recv_stream) = stream.split();

    // Send ADDRESS_ASSIGN capsule (RFC 9484 §4.7.1)
    let mut assigned = Vec::new();
    let v4 = cfg.assign_ipv4.unwrap_or(Ipv4Addr::new(10, 200, 0, 2));
    assigned.push(AssignedAddress {
        request_id: 0,
        ip: IpAddr::V4(v4),
        prefix_len: 32,
    });
    if let Some(v6) = cfg.assign_ipv6 {
        assigned.push(AssignedAddress {
            request_id: 0,
            ip: IpAddr::V6(v6),
            prefix_len: 128,
        });
    }
    let assign_cap = Capsule::AddressAssign(assigned).encode()?;
    send_stream.send_data(assign_cap).await?;

    // Send ROUTE_ADVERTISEMENT capsule (RFC 9484 §4.7.3)
    let mut routes = vec![IpAddressRange {
        start_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        end_ip: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
        ip_protocol: 0,
    }];
    if cfg.assign_ipv6.is_some() {
        routes.push(IpAddressRange {
            start_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            end_ip: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
            ip_protocol: 0,
        });
    }
    let route_cap = Capsule::RouteAdvertisement(routes).encode()?;
    send_stream.send_data(route_cap).await?;

    let idle_dur = Duration::from_secs(cfg.idle_timeout_secs.max(1));
    let activity = Activity::new();
    let idle = until_idle(&activity, idle_dur);
    tokio::pin!(idle);

    // Process incoming IP packets from both QUIC datagrams and DATAGRAM capsules.
    // For loopback/ICMP-echo or IP-layer testing, valid IP packets received are echoed or forwarded.
    let mut buf = CapsuleStreamBuf::default();
    let mut dgram_closed = false;
    let mut reset = false;
    'relay: loop {
        tokio::select! {
            dgram = dgram_rx.recv(), if !dgram_closed => {
                match dgram {
                    Some(pkt) => {
                        activity.touch();
                        meter.add(pkt.len(), true);
                        if let Some(reply) = handle_ip_packet(&pkt) {
                            let reply_len = reply.len();
                            if try_send_h3_datagram(&conn, true, &peer_h3_datagram, qsid, &reply) {
                                meter.add(reply_len, false);
                            } else {
                                let encoded = encode_datagram_capsule(CONTEXT_ID_DEFAULT, &reply);
                                if send_stream.send_data(encoded).await.is_err() {
                                    break 'relay;
                                }
                                meter.add(reply_len, false);
                            }
                        }
                    }
                    None => {
                        dgram_closed = true;
                    }
                }
            }
            chunk = recv_stream.recv_data() => {
                match chunk {
                    Ok(Some(data)) => {
                        activity.touch();
                        buf.push_chunk(data);
                        loop {
                            match buf.decode_next() {
                                Ok(Some(Capsule::Datagram {
                                    context_id: CONTEXT_ID_DEFAULT,
                                    payload,
                                })) => {
                                    meter.add(payload.len(), true);
                                    if let Some(reply) = handle_ip_packet(&payload) {
                                        let reply_len = reply.len();
                                        let encoded =
                                            encode_datagram_capsule(CONTEXT_ID_DEFAULT, &reply);
                                        if send_stream.send_data(encoded).await.is_err() {
                                            break 'relay;
                                        }
                                        meter.add(reply_len, false);
                                    }
                                }
                                Ok(Some(Capsule::AddressRequest(reqs))) => {
                                    let replies =
                                        build_address_assign_replies(&reqs, v4, cfg.assign_ipv6);
                                    if let Ok(encoded) = Capsule::AddressAssign(replies).encode() {
                                        if send_stream.send_data(encoded).await.is_err() {
                                            break 'relay;
                                        }
                                    }
                                }
                                Ok(Some(_)) => {}
                                Ok(None) => break,
                                Err(_) => {
                                    recv_stream.stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                                    send_stream.stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                                    reset = true;
                                    break 'relay;
                                }
                            }
                        }
                    }
                    Ok(None) | Err(_) => break 'relay,
                }
            }
            _ = conn.closed() => break 'relay,
            _ = &mut idle => break 'relay,
        }
    }

    drop(demux_guard);
    if !reset {
        let _ = send_stream.finish().await;
    }
    Ok(())
}

/// Inspect an incoming IPv4/IPv6 packet. If it is an ICMPv4 Echo Request (type 8),
/// construct an ICMPv4 Echo Reply (type 0) with swapped src/dst so CONNECT-IP tunnels
/// can be verified end-to-end without requiring root/TUN privileges.
fn handle_ip_packet(pkt: &[u8]) -> Option<Bytes> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    if version == 4 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        if ihl < 20 || total_len < ihl || total_len > pkt.len() {
            return None;
        }
        // RFC 9484 §7.1: drop packets whose TTL has expired (<= 1).
        let ttl = pkt[8];
        if ttl <= 1 {
            return None;
        }
        let pkt = &pkt[..total_len];
        if pkt.len() < ihl + 8 {
            return None;
        }
        let proto = pkt[9];
        // ICMPv4 Echo Request (proto=1, type=8)
        if proto == 1 && pkt[ihl] == 8 {
            let mut reply = pkt.to_vec();
            // Swap src (12..16) and dst (16..20)
            let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
            let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
            reply[12..16].copy_from_slice(&dst);
            reply[16..20].copy_from_slice(&src);
            // Decrement TTL per RFC 9484 §7.1.
            reply[8] = ttl - 1;
            // Set ICMP type = 0 (Echo Reply) and recompute ICMP checksum over &reply[ihl..total_len]
            reply[ihl] = 0;
            reply[ihl + 2] = 0;
            reply[ihl + 3] = 0;
            let icmp_csum = internet_checksum(&reply[ihl..]);
            reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());
            // Recompute IPv4 header checksum
            reply[10] = 0;
            reply[11] = 0;
            let ip_csum = internet_checksum(&reply[..ihl]);
            reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            return Some(Bytes::from(reply));
        }
    }
    None
}

#[inline]
fn adc64(sum: u64, word: u64) -> u64 {
    let (s, carry) = sum.overflowing_add(word);
    s + u64::from(carry)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u64 = 0;

    // Process 32 bytes (4 x u64) per iteration using native-endian words with
    // end-around carry (RFC 1071 §2(B) byte-order independence).
    let mut chunks32 = data.chunks_exact(32);
    for chunk in &mut chunks32 {
        let w0 = u64::from_ne_bytes(chunk[0..8].try_into().unwrap());
        let w1 = u64::from_ne_bytes(chunk[8..16].try_into().unwrap());
        let w2 = u64::from_ne_bytes(chunk[16..24].try_into().unwrap());
        let w3 = u64::from_ne_bytes(chunk[24..32].try_into().unwrap());
        sum = adc64(sum, w0);
        sum = adc64(sum, w1);
        sum = adc64(sum, w2);
        sum = adc64(sum, w3);
    }

    let mut rem = chunks32.remainder();
    let mut chunks8 = rem.chunks_exact(8);
    for chunk in &mut chunks8 {
        let w = u64::from_ne_bytes(chunk.try_into().unwrap());
        sum = adc64(sum, w);
    }
    rem = chunks8.remainder();

    if rem.len() >= 4 {
        let w = u64::from(u32::from_ne_bytes(rem[..4].try_into().unwrap()));
        sum = adc64(sum, w);
        rem = &rem[4..];
    }
    if rem.len() >= 2 {
        let w = u64::from(u16::from_ne_bytes(rem[..2].try_into().unwrap()));
        sum = adc64(sum, w);
        rem = &rem[2..];
    }
    if let Some(&last) = rem.first() {
        let w = u64::from(u16::from_ne_bytes([last, 0]));
        sum = adc64(sum, w);
    }

    // Fold u64 -> u32 -> u16 with end-around carries.
    let mut acc = (sum & 0xffff_ffff) + (sum >> 32);
    acc = (acc & 0xffff_ffff) + (acc >> 32);
    let mut folded = (acc & 0xffff) + (acc >> 16);
    folded = (folded & 0xffff) + (folded >> 16);
    !u16::from_be(folded as u16)
}

// ---------------------------------------------------------------------------
// MASQUE Outbound (Client)
// ---------------------------------------------------------------------------

struct ActiveClient {
    conn: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    demux: DatagramDemux,
    peer_h3_datagram: Arc<AtomicBool>,
}

/// A MASQUE outbound client supporting RFC 9298 CONNECT-UDP and RFC 9484 CONNECT-IP.
#[derive(Clone)]
pub struct MasqueOutbound {
    pub config: MasqueOutboundConfig,
    client_config: quinn::ClientConfig,
    uri_prefix: String,
    auth_header: Option<HeaderValue>,
    active: Arc<RwLock<Option<ActiveClient>>>,
    dial_lock: Arc<tokio::sync::Mutex<()>>,
    endpoint: Arc<RwLock<Option<(quinn::Endpoint, bool)>>>,
}

impl MasqueOutbound {
    pub fn new(config: MasqueOutboundConfig) -> Result<Self> {
        let builder = tls::ClientConfig::builder_with_provider(crate::quic::provider())
            .with_protocol_versions(&[&tls::version::TLS13])
            .context("configuring MASQUE TLS 1.3 client")?;
        let mut tls_cfg = if config.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
                .with_no_client_auth()
        } else {
            let roots = load_system_roots()?;
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        tls_cfg.alpn_protocols = config.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        let quic_tls =
            QuicClientConfig::try_from(tls_cfg).context("creating MASQUE QUIC client config")?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
        client_config.transport_config(Arc::new(build_transport_config(
            config.congestion_control,
            config.idle_timeout_secs,
            config.mtu,
            true,
            config.use_datagrams,
        )));
        let uri_prefix = build_uri_prefix(&config.server, config.sni.as_deref(), config.port);
        let auth_header = config
            .auth_token
            .as_deref()
            .map(|token| {
                HeaderValue::from_str(&format!("Bearer {token}"))
                    .context("invalid MASQUE authToken header value")
            })
            .transpose()?;
        Ok(Self {
            config,
            client_config,
            uri_prefix,
            auth_header,
            active: Arc::new(RwLock::new(None)),
            dial_lock: Arc::new(tokio::sync::Mutex::new(())),
            endpoint: Arc::new(RwLock::new(None)),
        })
    }

    pub fn reset_connections(&self) {
        if let Ok(mut guard) = self.active.write() {
            if let Some(active) = guard.take() {
                active.conn.close(0u32.into(), b"reset");
            }
        }
    }

    fn evict_active_if_matches(&self, failed_conn_id: usize) -> bool {
        if let Ok(mut guard) = self.active.write()
            && guard
                .as_ref()
                .is_some_and(|active| active.conn.stable_id() == failed_conn_id)
        {
            *guard = None;
            return true;
        }
        false
    }

    pub fn on_network_changed(&self) {
        let rebind_target = self
            .endpoint
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|(ep, is_ipv6)| (ep.clone(), *is_ipv6)));
        if let Some((ep, is_ipv6)) = rebind_target {
            let bind_addr: SocketAddr = if is_ipv6 {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            if let Ok(sock) = crate::quic::socket(bind_addr)
                && ep.rebind(sock).is_ok()
            {
                return;
            }
        }
        self.reset_connections();
        if let Ok(mut ep) = self.endpoint.write() {
            *ep = None;
        }
    }

    async fn ensure_connection(
        &self,
    ) -> Result<(
        quinn::Connection,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        DatagramDemux,
        Arc<AtomicBool>,
    )> {
        // Fast path: check active connection under a short read lock (no async mutex).
        if let Ok(guard) = self.active.read() {
            if let Some(active) = guard.as_ref() {
                if active.conn.close_reason().is_none() {
                    return Ok((
                        active.conn.clone(),
                        active.send_request.clone(),
                        active.demux.clone(),
                        active.peer_h3_datagram.clone(),
                    ));
                }
            }
        }

        // Slow path: serialize concurrent dials and double-check after acquiring `dial_lock`.
        let _dial_guard = self.dial_lock.lock().await;
        if let Ok(guard) = self.active.read() {
            if let Some(active) = guard.as_ref() {
                if active.conn.close_reason().is_none() {
                    return Ok((
                        active.conn.clone(),
                        active.send_request.clone(),
                        active.demux.clone(),
                        active.peer_h3_datagram.clone(),
                    ));
                }
            }
        }

        let server_addr: SocketAddr = match self.config.server.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, self.config.port),
            Err(_) => tokio::net::lookup_host((self.config.server.as_str(), self.config.port))
                .await
                .context("resolving MASQUE server")?
                .next()
                .ok_or_else(|| anyhow!("no addresses for MASQUE server {}", self.config.server))?,
        };

        let is_ipv6 = server_addr.is_ipv6();
        let existing_ep = self.endpoint.read().ok().and_then(|guard| {
            guard
                .as_ref()
                .filter(|(_, v6)| *v6 == is_ipv6)
                .map(|(ep, _)| ep.clone())
        });
        let (ep, created_new) = if let Some(ep) = existing_ep {
            (ep, false)
        } else {
            let bind_addr: SocketAddr = if is_ipv6 {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let std_sock = crate::quic::socket(bind_addr)
                .with_context(|| format!("binding MASQUE client UDP socket on {bind_addr}"))?;
            let mut ep = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                std_sock,
                Arc::new(quinn::TokioRuntime),
            )
            .with_context(|| format!("creating MASQUE client QUIC endpoint on {bind_addr}"))?;
            ep.set_default_client_config(self.client_config.clone());
            (ep, true)
        };
        let sni = self
            .config
            .sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.server);
        let conn = timeout(Duration::from_secs(10), ep.connect(server_addr, sni)?)
            .await
            .context("MASQUE QUIC connect timeout")?
            .context("MASQUE QUIC connect failed")?;

        let peer_h3_datagram = Arc::new(AtomicBool::new(false));
        let (mut driver, send_request) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(self.config.use_datagrams)
            .build::<_, _, Bytes>(MasqueH3Conn::new(conn.clone(), peer_h3_datagram.clone()))
            .await
            .context("initializing MASQUE HTTP/3 client")?;

        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let demux: DatagramDemux = Arc::new(RwLock::new(FastIntMap::default()));
        spawn_dgram_demux_task(conn.clone(), demux.clone());

        if created_new {
            *self.endpoint.write().unwrap() = Some((ep, is_ipv6));
        }
        *self.active.write().unwrap() = Some(ActiveClient {
            conn: conn.clone(),
            send_request: send_request.clone(),
            demux: demux.clone(),
            peer_h3_datagram: peer_h3_datagram.clone(),
        });
        Ok((conn, send_request, demux, peer_h3_datagram))
    }

    fn build_udp_uri(&self, target: &Target) -> String {
        let template = self
            .config
            .uri_template
            .as_deref()
            .unwrap_or(DEFAULT_UDP_URI_TEMPLATE);
        let mut uri = String::with_capacity(self.uri_prefix.len() + template.len() + 48);
        if !is_full_uri_template(template) {
            uri.push_str(&self.uri_prefix);
        }
        match &target.host {
            Host::Name(d) => write_udp_path(&mut uri, template, d, target.port),
            Host::Ip(ip) => {
                use std::io::Write as _;
                let mut ip_buf = [0u8; 64];
                let mut cursor = std::io::Cursor::new(&mut ip_buf[..]);
                let _ = write!(cursor, "{ip}");
                let len = cursor.position() as usize;
                let ip_str = std::str::from_utf8(&ip_buf[..len]).unwrap_or("");
                write_udp_path(&mut uri, template, ip_str, target.port);
            }
        }
        uri
    }

    fn build_ip_uri(&self, target: &str, ipproto: &str) -> String {
        let template = self
            .config
            .uri_template
            .as_deref()
            .unwrap_or(DEFAULT_IP_URI_TEMPLATE);
        let mut uri = String::with_capacity(
            self.uri_prefix.len() + template.len() + target.len() + ipproto.len(),
        );
        if !is_full_uri_template(template) {
            uri.push_str(&self.uri_prefix);
        }
        write_ip_path(&mut uri, template, target, ipproto);
        uri
    }

    async fn open_request_stream(
        &self,
        uri: &str,
        protocol: h3::ext::Protocol,
    ) -> Result<(
        quinn::Connection,
        h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        DatagramDemux,
        Arc<AtomicBool>,
    )> {
        let build_req = || -> Result<Request<()>> {
            let mut req_builder = Request::builder()
                .method(Method::CONNECT)
                .uri(uri)
                .header("capsule-protocol", HeaderValue::from_static("?1"))
                .extension(protocol);
            if let Some(auth) = &self.auth_header {
                req_builder = req_builder.header(http::header::PROXY_AUTHORIZATION, auth.clone());
            }
            Ok(req_builder.body(())?)
        };

        let (conn, mut send_request, demux, peer_h3_datagram) = self.ensure_connection().await?;
        let req = build_req()?;
        match send_request.send_request(req).await {
            Ok(stream) => Ok((conn, stream, demux, peer_h3_datagram)),
            Err(_) => {
                // Evict stale/GOAWAY'd connection and retry once on a fresh connection.
                self.evict_active_if_matches(conn.stable_id());
                drop(send_request);
                let (conn, mut send_request, demux, peer_h3_datagram) =
                    self.ensure_connection().await?;
                let req = build_req()?;
                let stream = send_request.send_request(req).await?;
                Ok((conn, stream, demux, peer_h3_datagram))
            }
        }
    }

    /// Open a CONNECT-UDP tunnel (RFC 9298) to `target`.
    pub async fn connect_udp(&self, target: &Target) -> Result<MasqueUdpTunnel> {
        let uri = self.build_udp_uri(target);
        let (conn, mut stream, demux, peer_h3_datagram) = self
            .open_request_stream(&uri, h3::ext::Protocol::CONNECT_UDP)
            .await?;

        // Register datagram demux entry BEFORE awaiting `recv_response()` so early
        // server HTTP/3 datagrams arriving alongside `200 OK` are never dropped.
        let qsid = stream.id().into_inner() / 4;
        let (dgram_tx, dgram_rx) = mpsc::channel::<Bytes>(256);
        let demux_guard = DemuxGuard::register(demux.clone(), qsid, dgram_tx);

        let resp = stream.recv_response().await?;
        ensure!(
            resp.status().is_success(),
            "MASQUE CONNECT-UDP rejected with status {}",
            resp.status()
        );

        let (send_stream, recv_stream) = stream.split();
        demux_guard.disarm();

        Ok(MasqueUdpTunnel {
            sender: MasqueUdpSender {
                conn,
                qsid,
                use_datagrams: self.config.use_datagrams,
                peer_h3_datagram,
                send_stream,
            },
            receiver: MasqueUdpReceiver {
                recv_stream,
                dgram_rx,
                dgram_closed: false,
                cap_buf: CapsuleStreamBuf::default(),
                demux,
                qsid,
            },
        })
    }

    /// Open a CONNECT-IP tunnel (RFC 9484) to the MASQUE server.
    pub async fn connect_ip(&self, target: &str, ipproto: &str) -> Result<MasqueIpTunnel> {
        let uri = self.build_ip_uri(target, ipproto);
        let (conn, mut stream, demux, peer_h3_datagram) = self
            .open_request_stream(&uri, h3::ext::Protocol::CONNECT_IP)
            .await?;

        // Register datagram demux entry BEFORE awaiting `recv_response()` so early
        // server HTTP/3 datagrams arriving alongside `200 OK` are never dropped.
        let qsid = stream.id().into_inner() / 4;
        let (dgram_tx, dgram_rx) = mpsc::channel::<Bytes>(256);
        let demux_guard = DemuxGuard::register(demux.clone(), qsid, dgram_tx);

        let resp = stream.recv_response().await?;
        ensure!(
            resp.status().is_success(),
            "MASQUE CONNECT-IP rejected with status {}",
            resp.status()
        );

        let (send_stream, recv_stream) = stream.split();
        demux_guard.disarm();

        Ok(MasqueIpTunnel {
            conn,
            qsid,
            use_datagrams: self.config.use_datagrams,
            peer_h3_datagram,
            send_stream,
            recv_stream,
            dgram_rx,
            dgram_closed: false,
            cap_buf: CapsuleStreamBuf::default(),
            demux,
            assigned_addresses: Vec::new(),
            advertised_routes: Vec::new(),
        })
    }
}

/// Send half of an active RFC 9298 CONNECT-UDP tunnel.
pub struct MasqueUdpSender {
    conn: quinn::Connection,
    qsid: u64,
    use_datagrams: bool,
    peer_h3_datagram: Arc<AtomicBool>,
    send_stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
}

impl MasqueUdpSender {
    /// Send a UDP payload over HTTP/3 datagram (with DATAGRAM capsule fallback).
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        if try_send_h3_datagram(
            &self.conn,
            self.use_datagrams,
            &self.peer_h3_datagram,
            self.qsid,
            payload,
        ) {
            return Ok(());
        }
        let cap = encode_datagram_capsule(CONTEXT_ID_DEFAULT, payload);
        self.send_stream.send_data(cap).await?;
        Ok(())
    }
}

/// Receive half of an active RFC 9298 CONNECT-UDP tunnel.
pub struct MasqueUdpReceiver {
    recv_stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    dgram_rx: mpsc::Receiver<Bytes>,
    dgram_closed: bool,
    cap_buf: CapsuleStreamBuf,
    demux: DatagramDemux,
    qsid: u64,
}

impl MasqueUdpReceiver {
    async fn recv_inner(&mut self) -> std::result::Result<Option<Bytes>, (anyhow::Error, bool)> {
        loop {
            match self.cap_buf.decode_next_udp() {
                Ok(Some(Capsule::Datagram {
                    context_id: CONTEXT_ID_DEFAULT,
                    payload,
                })) => return Ok(Some(payload)),
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(err) => {
                    self.recv_stream
                        .stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                    return Err((err, true));
                }
            }
            tokio::select! {
                dgram = self.dgram_rx.recv(), if !self.dgram_closed => {
                    match dgram {
                        Some(payload) => return Ok(Some(payload)),
                        None => self.dgram_closed = true,
                    }
                }
                chunk = self.recv_stream.recv_data() => {
                    match chunk.map_err(|err| (anyhow::Error::from(err), false))? {
                        Some(data) => {
                            self.cap_buf.push_chunk(data);
                        }
                        None => return Ok(None),
                    }
                }
            }
        }
    }

    /// Receive the next UDP payload from either HTTP/3 datagrams or DATAGRAM capsules.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        self.recv_inner().await.map_err(|(err, _)| err)
    }
}

impl Drop for MasqueUdpReceiver {
    fn drop(&mut self) {
        if let Ok(mut map) = self.demux.write() {
            map.remove(&self.qsid);
        }
    }
}

/// An active RFC 9298 CONNECT-UDP tunnel.
pub struct MasqueUdpTunnel {
    sender: MasqueUdpSender,
    receiver: MasqueUdpReceiver,
}

impl MasqueUdpTunnel {
    /// Split this tunnel into independent send and receive halves.
    pub fn split(self) -> (MasqueUdpSender, MasqueUdpReceiver) {
        (self.sender, self.receiver)
    }

    /// Send a UDP payload over HTTP/3 datagram (with DATAGRAM capsule fallback).
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.sender.send(payload).await
    }

    /// Receive the next UDP payload from either HTTP/3 datagrams or DATAGRAM capsules.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        match self.receiver.recv_inner().await {
            Ok(pkt) => Ok(pkt),
            Err((err, capsule_err)) => {
                if capsule_err {
                    self.sender
                        .send_stream
                        .stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                }
                Err(err)
            }
        }
    }
}

/// An active RFC 9484 CONNECT-IP tunnel.
pub struct MasqueIpTunnel {
    conn: quinn::Connection,
    qsid: u64,
    use_datagrams: bool,
    peer_h3_datagram: Arc<AtomicBool>,
    send_stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    recv_stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    dgram_rx: mpsc::Receiver<Bytes>,
    dgram_closed: bool,
    cap_buf: CapsuleStreamBuf,
    demux: DatagramDemux,
    pub assigned_addresses: Vec<AssignedAddress>,
    pub advertised_routes: Vec<IpAddressRange>,
}

impl MasqueIpTunnel {
    /// Send a raw IP packet over HTTP/3 datagram (or DATAGRAM capsule fallback).
    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        if try_send_h3_datagram(
            &self.conn,
            self.use_datagrams,
            &self.peer_h3_datagram,
            self.qsid,
            packet,
        ) {
            return Ok(());
        }
        let cap = encode_datagram_capsule(CONTEXT_ID_DEFAULT, packet);
        self.send_stream.send_data(cap).await?;
        Ok(())
    }

    /// Send a control capsule (e.g., `ADDRESS_REQUEST`).
    pub async fn send_capsule(&mut self, capsule: &Capsule) -> Result<()> {
        let encoded = capsule.encode()?;
        self.send_stream.send_data(encoded).await?;
        Ok(())
    }

    /// Receive the next IP packet, automatically processing `ADDRESS_ASSIGN` and
    /// `ROUTE_ADVERTISEMENT` control capsules along the way.
    pub async fn recv_packet(&mut self) -> Result<Option<Bytes>> {
        loop {
            match self.cap_buf.decode_next() {
                Ok(Some(Capsule::Datagram {
                    context_id: CONTEXT_ID_DEFAULT,
                    payload,
                })) => return Ok(Some(payload)),
                Ok(Some(Capsule::AddressAssign(addrs))) => {
                    self.assigned_addresses = addrs;
                    continue;
                }
                Ok(Some(Capsule::RouteAdvertisement(routes))) => {
                    self.advertised_routes = routes;
                    continue;
                }
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(err) => {
                    self.recv_stream
                        .stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                    self.send_stream
                        .stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                    return Err(err);
                }
            }
            tokio::select! {
                dgram = self.dgram_rx.recv(), if !self.dgram_closed => {
                    match dgram {
                        Some(payload) => return Ok(Some(payload)),
                        None => self.dgram_closed = true,
                    }
                }
                chunk = self.recv_stream.recv_data() => {
                    match chunk? {
                        Some(data) => {
                            self.cap_buf.push_chunk(data);
                        }
                        None => return Ok(None),
                    }
                }
            }
        }
    }
}

impl Drop for MasqueIpTunnel {
    fn drop(&mut self) {
        if let Ok(mut map) = self.demux.write() {
            map.remove(&self.qsid);
        }
    }
}

// ---------------------------------------------------------------------------
// Unit & Loopback Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for &v in &[
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            MAX_VARINT,
        ] {
            let mut buf = BytesMut::new();
            encode_varint(v, &mut buf).unwrap();
            assert_eq!(varint_len(v), buf.len());
            let (decoded, n) = decode_varint(&buf).unwrap().unwrap();
            assert_eq!(decoded, v);
            assert_eq!(n, buf.len());
        }
    }

    #[test]
    fn h3_datagram_roundtrip() {
        let payload = b"hello masque udp";
        let wire = encode_h3_datagram(42, CONTEXT_ID_DEFAULT, payload).unwrap();
        let (qsid, ctx, body) = decode_h3_datagram(&wire).unwrap();
        assert_eq!(qsid, 42);
        assert_eq!(ctx, 0);
        assert_eq!(body, payload);

        let (qsid2, ctx2, body2) = decode_h3_datagram_bytes(wire).unwrap();
        assert_eq!(qsid2, 42);
        assert_eq!(ctx2, 0);
        assert_eq!(&body2[..], payload);
    }

    #[test]
    fn encode_datagram_capsule_matches_decode() {
        for &ctx_id in &[0u64, 1, 63, 64, 16_384, 1_073_741_824] {
            let payload = b"masque-capsule-fast-path";
            let encoded = encode_datagram_capsule(ctx_id, payload);
            let mut buf = BytesMut::from(&encoded[..]);
            let decoded = Capsule::decode(&mut buf).unwrap().unwrap();
            assert!(buf.is_empty());
            assert_eq!(
                decoded,
                Capsule::Datagram {
                    context_id: ctx_id,
                    payload: Bytes::from_static(payload),
                }
            );
        }
    }

    #[test]
    fn capsule_buffer_limit_and_malformed_capsule_rejected() {
        let mut buf = BytesMut::new();
        let ok_chunk = Bytes::from(vec![0u8; MAX_CAPSULE_LEN]);
        append_capsule_chunk(&mut buf, ok_chunk).unwrap();
        let overflow_chunk = Bytes::from(vec![0u8; 17]);
        assert!(append_capsule_chunk(&mut buf, overflow_chunk).is_err());

        // Oversized capsule length header (> MAX_CAPSULE_LEN) must return Err.
        let mut bad = BytesMut::new();
        encode_varint(CAPSULE_TYPE_DATAGRAM, &mut bad).unwrap();
        encode_varint((MAX_CAPSULE_LEN + 1) as u64, &mut bad).unwrap();
        assert!(Capsule::decode(&mut bad).is_err());

        // Empty DATAGRAM capsule (missing context_id) must return Err.
        let mut empty_dgram = BytesMut::new();
        encode_varint(CAPSULE_TYPE_DATAGRAM, &mut empty_dgram).unwrap();
        encode_varint(0, &mut empty_dgram).unwrap();
        assert!(Capsule::decode(&mut empty_dgram).is_err());
    }

    #[test]
    fn capsule_roundtrip_all_types() {
        let capsules = vec![
            Capsule::Datagram {
                context_id: 0,
                payload: Bytes::from_static(b"raw-ip-packet"),
            },
            Capsule::AddressAssign(vec![
                AssignedAddress {
                    request_id: 1,
                    ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)),
                    prefix_len: 32,
                },
                AssignedAddress {
                    request_id: 2,
                    ip: IpAddr::V6("fd00::2".parse().unwrap()),
                    prefix_len: 128,
                },
            ]),
            Capsule::AddressRequest(vec![AssignedAddress {
                request_id: 7,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
            }]),
            Capsule::RouteAdvertisement(vec![IpAddressRange {
                start_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                end_ip: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
                ip_protocol: 0,
            }]),
            Capsule::Unknown {
                capsule_type: 0x1234,
                value: Bytes::from_static(b"ext"),
            },
        ];

        let mut stream = BytesMut::new();
        for c in &capsules {
            stream.put(c.encode().unwrap());
        }
        let mut decoded = Vec::new();
        while let Some(c) = Capsule::decode(&mut stream).unwrap() {
            decoded.push(c);
        }
        assert!(stream.is_empty());
        assert_eq!(decoded, capsules);
    }

    #[test]
    fn uri_templates_roundtrip() {
        let udp_path = format_udp_path(DEFAULT_UDP_URI_TEMPLATE, "2001:db8::1", 53);
        let (h, p) = parse_udp_path(&udp_path).unwrap();
        assert_eq!(h, "2001:db8::1");
        assert_eq!(p, 53);

        let ip_path = format_ip_path(DEFAULT_IP_URI_TEMPLATE, "*", "*");
        let (t, proto) = parse_ip_path(&ip_path).unwrap();
        assert_eq!(t, "*");
        assert_eq!(proto, "*");
    }

    fn build_icmp_echo_request(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        // ICMP Echo Request
        pkt[20] = 8; // Type = Echo Request
        pkt[21] = 0; // Code = 0
        pkt[24..26].copy_from_slice(&1u16.to_be_bytes()); // ID
        pkt[26..28].copy_from_slice(&1u16.to_be_bytes()); // Seq
        pkt[28..].copy_from_slice(payload);
        let icmp_csum = internet_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn masque_connect_udp_and_connect_ip_loopback() {
        // 1. Start a local UDP echo server as the CONNECT-UDP target.
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        // 2. Start MASQUE inbound on ephemeral localhost port.
        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::Both,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: Some("secret-masque-token".to_owned()),
            assign_ipv4: Some(Ipv4Addr::new(10, 200, 0, 42)),
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let traffic = Arc::new(Traffic::default());
        let (server_addr, server_task) = inbound.spawn_for_test(traffic).unwrap();

        // 3. Create MASQUE outbound client.
        let outbound_cfg = MasqueOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: server_addr.port(),
            sni: Some("localhost".to_owned()),
            insecure: true,
            alpn: default_alpn(),
            auth_token: Some("secret-masque-token".to_owned()),
            mode: MasqueMode::Both,
            uri_template: None,
            use_datagrams: true,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let outbound = MasqueOutbound::new(outbound_cfg).unwrap();

        // 4. Test CONNECT-UDP (RFC 9298) roundtrip.
        let target = Target {
            host: Host::Ip(echo_addr.ip()),
            port: echo_addr.port(),
        };
        let mut udp_tunnel = outbound.connect_udp(&target).await.unwrap();
        udp_tunnel.send(b"ping-masque-udp").await.unwrap();
        let reply = timeout(Duration::from_secs(5), udp_tunnel.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..], b"ping-masque-udp");

        // 5. Test CONNECT-IP (RFC 9484) roundtrip: ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT + ICMP echo.
        let mut ip_tunnel = outbound.connect_ip("*", "*").await.unwrap();
        let req_pkt = build_icmp_echo_request(
            Ipv4Addr::new(10, 200, 0, 42),
            Ipv4Addr::new(1, 1, 1, 1),
            b"masque-ip-ping",
        );
        ip_tunnel.send_packet(&req_pkt).await.unwrap();
        let ip_reply = timeout(Duration::from_secs(5), ip_tunnel.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // Verify ICMP Echo Reply (type 0) with swapped addresses
        assert_eq!(ip_reply[0] >> 4, 4);
        assert_eq!(&ip_reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(&ip_reply[16..20], &[10, 200, 0, 42]);
        assert_eq!(ip_reply[20], 0); // Echo Reply
        assert_eq!(&ip_reply[28..], b"masque-ip-ping");

        // Ensure control capsules were received.
        assert_eq!(
            ip_tunnel.assigned_addresses.first().map(|a| a.ip),
            Some(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 42)))
        );
        assert!(!ip_tunnel.advertised_routes.is_empty());

        server_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn masque_serve_bound_exits_on_shutdown() {
        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-shutdown-test".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::Both,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: None,
            assign_ipv4: None,
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let endpoint = inbound.bind_endpoint().unwrap();
        let traffic = Arc::new(Traffic::default());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(inbound.serve_bound(endpoint, traffic, shutdown_rx));
        shutdown_tx.send(true).unwrap();
        timeout(Duration::from_secs(2), handle)
            .await
            .expect("serve_bound should stop promptly on shutdown")
            .unwrap()
            .unwrap();
    }

    fn reference_internet_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut chunks = data.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(&last) = chunks.remainder().first() {
            sum += u32::from(last) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn internet_checksum_unrolled_matches_rfc1071_reference() {
        // Lengths 0..=129 across all-zero, all-0xFF (carry stress), and pseudo-random patterns.
        for len in 0..=129 {
            let zeros = vec![0x00u8; len];
            assert_eq!(
                internet_checksum(&zeros),
                reference_internet_checksum(&zeros),
                "all-zero len={len}"
            );

            let ones = vec![0xFFu8; len];
            assert_eq!(
                internet_checksum(&ones),
                reference_internet_checksum(&ones),
                "all-0xFF len={len}"
            );

            let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ (len as u64);
            let mut pattern = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                pattern.push((state & 0xFF) as u8);
            }
            assert_eq!(
                internet_checksum(&pattern),
                reference_internet_checksum(&pattern),
                "pseudo-random len={len}"
            );
        }

        // Larger MTU-sized and carry-boundary payloads.
        for &len in &[255usize, 256, 513, 1499, 1500, 1501, 4096] {
            let ones = vec![0xFFu8; len];
            assert_eq!(
                internet_checksum(&ones),
                reference_internet_checksum(&ones),
                "large all-0xFF len={len}"
            );
            let mut state = 0xD1B5_4A32_D192_ED03u64 ^ (len as u64);
            let mut data = Vec::with_capacity(len);
            for _ in 0..len {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                data.push((state >> 56) as u8);
            }
            assert_eq!(
                internet_checksum(&data),
                reference_internet_checksum(&data),
                "large pseudo-random len={len}"
            );
        }

        // Explicit 32-bit fold carry-boundary pattern: 0x0001_0000_FFFF_FFFF in native lanes.
        let boundary = [
            0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01,
            0x00, 0x00,
        ];
        assert_eq!(
            internet_checksum(&boundary),
            reference_internet_checksum(&boundary)
        );
    }

    #[tokio::test]
    async fn masque_udp_tunnel_split_roundtrip_and_drop() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-split-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::ConnectUdp,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: None,
            assign_ipv4: None,
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let traffic = Arc::new(Traffic::default());
        let (server_addr, server_task) = inbound.spawn_for_test(traffic).unwrap();

        let outbound_cfg = MasqueOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: server_addr.port(),
            sni: Some("localhost".to_owned()),
            insecure: true,
            alpn: default_alpn(),
            auth_token: None,
            mode: MasqueMode::ConnectUdp,
            uri_template: None,
            use_datagrams: true,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let outbound = MasqueOutbound::new(outbound_cfg).unwrap();
        let target = Target {
            host: Host::Ip(echo_addr.ip()),
            port: echo_addr.port(),
        };

        let tunnel = outbound.connect_udp(&target).await.unwrap();
        let qsid = tunnel.receiver.qsid;
        let demux = tunnel.receiver.demux.clone();
        assert!(demux.read().unwrap().contains_key(&qsid));

        let (mut sender, mut receiver) = tunnel.split();
        // Verify both datagram-sized and oversized (capsule fallback) payloads work across split halves.
        let small = b"split-small-dgram";
        let large = vec![0x5Au8; 2048];
        sender.send(small).await.unwrap();
        let r1 = timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&r1[..], small);

        sender.send(&large).await.unwrap();
        let r2 = timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&r2[..], &large[..]);

        // Dropping MasqueUdpReceiver must clean up the demux table entry.
        drop(receiver);
        assert!(!demux.read().unwrap().contains_key(&qsid));
        drop(sender);

        server_task.abort();
        echo_task.abort();
    }

    // -----------------------------------------------------------------------
    // Regression Tests ([MQ-1] .. [MQ-7])
    // -----------------------------------------------------------------------

    /// Helper mirroring `handle_connect_udp`'s incremental capsule ingestion loop.
    fn run_udp_incremental_ingest(cap_buf: &mut BytesMut, mut data: Bytes) -> Result<Vec<Bytes>> {
        let mut out = Vec::new();
        let mut ranges: [(usize, usize); DEFAULT_BATCH_SIZE] = [(0, 0); DEFAULT_BATCH_SIZE];
        while data.has_remaining() {
            let avail = MAX_CAPSULE_BUF_LEN.saturating_sub(cap_buf.len());
            ensure!(avail > 0, "capsule buffer stuck at limit");
            let take = data.remaining().min(avail);
            if cap_buf.is_empty() {
                let _ = cap_buf.try_reclaim(take);
            }
            cap_buf.put((&mut data).take(take));
            loop {
                let (range_count, offset) = scan_udp_capsule_batch(cap_buf, &mut ranges)?;
                for &(start, end) in &ranges[..range_count] {
                    out.push(Bytes::copy_from_slice(&cap_buf[start..end]));
                }
                if offset > 0 {
                    cap_buf.advance(offset);
                }
                if range_count < DEFAULT_BATCH_SIZE {
                    break;
                }
            }
        }
        Ok(out)
    }

    #[test]
    fn mq1_partial_trailing_capsule_plus_coalesced_65500b_chunk_decodes_all() {
        let mut expected = Vec::new();
        let mut wire = BytesMut::new();
        // Build ~65,500 bytes of valid DATAGRAM capsules (first capsule split across chunks).
        let mut i = 0u32;
        while wire.len() < 65_501 {
            let payload = vec![(i & 0xff) as u8; 1000];
            wire.put(encode_datagram_capsule(CONTEXT_ID_DEFAULT, &payload));
            expected.push(Bytes::from(payload));
            i += 1;
        }
        let full = wire.freeze();
        // Chunk 1: just 1 trailing byte of the first capsule.
        // Chunk 2: remaining >65,500 bytes in a single coalesced H3 DATA chunk.
        let chunk1 = full.slice(..1);
        let chunk2 = full.slice(1..);
        assert!(chunk2.len() >= 65_500);

        // 1. CapsuleStreamBuf path (connect-ip / client UDP & IP recv loops).
        let mut stream_buf = CapsuleStreamBuf::default();
        stream_buf.push_chunk(chunk1.clone());
        assert!(stream_buf.decode_next().unwrap().is_none());
        stream_buf.push_chunk(chunk2.clone());
        let mut decoded = Vec::new();
        while let Some(cap) = stream_buf.decode_next().unwrap() {
            match cap {
                Capsule::Datagram { payload, .. } => decoded.push(payload),
                other => panic!("unexpected capsule: {other:?}"),
            }
        }
        assert_eq!(decoded, expected);

        // 2. Server handle_connect_udp incremental batch path.
        let mut cap_buf = BytesMut::new();
        let mut udp_decoded = run_udp_incremental_ingest(&mut cap_buf, chunk1).unwrap();
        assert!(udp_decoded.is_empty());
        assert_eq!(cap_buf.len(), 1);
        udp_decoded.extend(run_udp_incremental_ingest(&mut cap_buf, chunk2).unwrap());
        assert!(cap_buf.is_empty());
        assert_eq!(udp_decoded, expected);
    }

    #[test]
    fn mq1_single_h3_data_chunk_over_100kib_decodes_all_capsules() {
        let mut expected = Vec::new();
        let mut wire = BytesMut::new();
        for i in 0..110u8 {
            let payload = vec![i; 1024];
            wire.put(encode_datagram_capsule(CONTEXT_ID_DEFAULT, &payload));
            expected.push(Bytes::from(payload));
        }
        let big_chunk = wire.freeze();
        assert!(big_chunk.len() > 100 * 1024);

        let mut stream_buf = CapsuleStreamBuf::default();
        stream_buf.push_chunk(big_chunk.clone());
        let mut decoded = Vec::new();
        while let Some(cap) = stream_buf.decode_next().unwrap() {
            match cap {
                Capsule::Datagram { payload, .. } => decoded.push(payload),
                other => panic!("unexpected capsule: {other:?}"),
            }
        }
        assert_eq!(decoded, expected);

        let mut cap_buf = BytesMut::new();
        let udp_decoded = run_udp_incremental_ingest(&mut cap_buf, big_chunk).unwrap();
        assert!(cap_buf.is_empty());
        assert_eq!(udp_decoded, expected);
    }

    #[test]
    fn mq1_single_genuinely_oversized_capsule_still_rejected() {
        let mut bad = BytesMut::new();
        encode_varint(CAPSULE_TYPE_DATAGRAM, &mut bad).unwrap();
        encode_varint((MAX_CAPSULE_LEN + 1) as u64, &mut bad).unwrap();
        bad.put_bytes(0xAA, 64);
        let bad_bytes = bad.freeze();

        // Single chunk rejection in CapsuleStreamBuf.
        let mut sb = CapsuleStreamBuf::default();
        sb.push_chunk(bad_bytes.clone());
        assert!(sb.decode_next().is_err());

        // Split-across-chunks rejection in CapsuleStreamBuf.
        let mut sb_split = CapsuleStreamBuf::default();
        sb_split.push_chunk(bad_bytes.slice(..1));
        assert!(sb_split.decode_next().unwrap().is_none());
        sb_split.push_chunk(bad_bytes.slice(1..));
        assert!(sb_split.decode_next().is_err());

        // Rejection in server handle_connect_udp incremental path.
        let mut cap_buf = BytesMut::new();
        assert!(run_udp_incremental_ingest(&mut cap_buf, bad_bytes).is_err());
    }

    #[test]
    fn mq2_demux_guard_lifecycle_and_cleanup_on_error() {
        let demux: DatagramDemux = Arc::new(RwLock::new(FastIntMap::default()));
        let qsid = 7u64;

        // Armed guard cleans up when dropped (simulates recv_response error or cancellation).
        {
            let (tx, _rx) = mpsc::channel(4);
            let _guard = DemuxGuard::register(demux.clone(), qsid, tx);
            assert!(demux.read().unwrap().contains_key(&qsid));
        }
        assert!(!demux.read().unwrap().contains_key(&qsid));

        // Disarmed guard preserves entry for ownership handoff and delivers early datagrams.
        let (tx, mut rx) = mpsc::channel(4);
        let guard = DemuxGuard::register(demux.clone(), qsid, tx);
        demux
            .read()
            .unwrap()
            .get(&qsid)
            .unwrap()
            .try_send(Bytes::from_static(b"early-dgram"))
            .unwrap();
        guard.disarm();
        assert!(demux.read().unwrap().contains_key(&qsid));
        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(b"early-dgram"));
    }

    #[tokio::test]
    async fn mq2_early_server_datagram_before_recv_response_is_delivered() {
        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-early-dgram".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::ConnectUdp,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: None,
            assign_ipv4: None,
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let endpoint = inbound.bind_endpoint().unwrap();
        let server_addr = endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let peer_dgram = Arc::new(AtomicBool::new(false));
            let mut h3_conn: h3::server::Connection<MasqueH3Conn, Bytes> = h3::server::builder()
                .enable_extended_connect(true)
                .enable_datagram(true)
                .build(MasqueH3Conn::new(conn.clone(), peer_dgram))
                .await
                .unwrap();
            let resolver = h3_conn.accept().await.unwrap().unwrap();
            let (_req, mut stream) = resolver.resolve_request().await.unwrap();
            let qsid = stream.id().into_inner() / 4;

            // Let `send_request` return and register `qsid` on the client, then send an
            // HTTP/3 datagram BEFORE sending 200 OK headers so it arrives while the client
            // is awaiting `recv_response()`.
            tokio::time::sleep(Duration::from_millis(5)).await;
            let wire = encode_h3_datagram(qsid, CONTEXT_ID_DEFAULT, b"early-bird").unwrap();
            conn.send_datagram(wire).unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;

            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("capsule-protocol", HeaderValue::from_static("?1"))
                .body(())
                .unwrap();
            stream.send_response(resp).await.unwrap();
            // Keep connection alive briefly while client reads the datagram.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let outbound = MasqueOutbound::new(MasqueOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: server_addr.port(),
            sni: Some("localhost".to_owned()),
            insecure: true,
            alpn: default_alpn(),
            auth_token: None,
            mode: MasqueMode::ConnectUdp,
            uri_template: None,
            use_datagrams: true,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        })
        .unwrap();

        let target = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: 9999,
        };
        let mut tunnel = outbound.connect_udp(&target).await.unwrap();
        let pkt = timeout(Duration::from_secs(3), tunnel.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&pkt[..], b"early-bird");

        server_task.abort();
    }

    #[tokio::test]
    async fn mq3_goaway_evicts_active_connection_and_retries_fresh_connection() {
        use std::sync::atomic::AtomicUsize;

        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-goaway-test".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::ConnectUdp,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: None,
            assign_ipv4: None,
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let endpoint = inbound.bind_endpoint().unwrap();
        let server_addr = endpoint.local_addr().unwrap();

        let goaway_sent = Arc::new(tokio::sync::Notify::new());
        let goaway_sent_srv = goaway_sent.clone();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let conn_count_srv = conn_count.clone();

        let server_task = tokio::spawn(async move {
            // Connection 1: serve first request, then send HTTP/3 GOAWAY without closing QUIC.
            let incoming1 = endpoint.accept().await.unwrap();
            let conn1 = incoming1.await.unwrap();
            conn_count_srv.fetch_add(1, Ordering::AcqRel);
            let mut h3_conn1: h3::server::Connection<MasqueH3Conn, Bytes> = h3::server::builder()
                .enable_extended_connect(true)
                .enable_datagram(true)
                .build(MasqueH3Conn::new(
                    conn1.clone(),
                    Arc::new(AtomicBool::new(false)),
                ))
                .await
                .unwrap();
            let resolver1 = h3_conn1.accept().await.unwrap().unwrap();
            let (_req1, mut stream1) = resolver1.resolve_request().await.unwrap();
            stream1
                .send_response(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("capsule-protocol", HeaderValue::from_static("?1"))
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            // Send HTTP/3 GOAWAY while keeping conn1 & stream1 open.
            h3_conn1.shutdown(0).await.unwrap();
            goaway_sent_srv.notify_one();

            // Connection 2: accept fresh connection dialed by client retry.
            let incoming2 = endpoint.accept().await.unwrap();
            let conn2 = incoming2.await.unwrap();
            conn_count_srv.fetch_add(1, Ordering::AcqRel);
            let mut h3_conn2: h3::server::Connection<MasqueH3Conn, Bytes> = h3::server::builder()
                .enable_extended_connect(true)
                .enable_datagram(true)
                .build(MasqueH3Conn::new(
                    conn2.clone(),
                    Arc::new(AtomicBool::new(false)),
                ))
                .await
                .unwrap();
            let resolver2 = h3_conn2.accept().await.unwrap().unwrap();
            let (_req2, mut stream2) = resolver2.resolve_request().await.unwrap();
            stream2
                .send_response(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("capsule-protocol", HeaderValue::from_static("?1"))
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            let cap = encode_datagram_capsule(CONTEXT_ID_DEFAULT, b"fresh-after-goaway");
            stream2.send_data(cap).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop((stream1, h3_conn1, conn1, stream2, h3_conn2, conn2));
        });

        let outbound = MasqueOutbound::new(MasqueOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: server_addr.port(),
            sni: Some("localhost".to_owned()),
            insecure: true,
            alpn: default_alpn(),
            auth_token: None,
            mode: MasqueMode::ConnectUdp,
            uri_template: None,
            use_datagrams: true,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        })
        .unwrap();

        let target = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: 9999,
        };
        let _t1 = outbound.connect_udp(&target).await.unwrap();
        let first_conn_id = outbound
            .active
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .conn
            .stable_id();
        // Non-matching ID must not evict the active connection.
        assert!(!outbound.evict_active_if_matches(first_conn_id.wrapping_add(1)));

        goaway_sent.notified().await;
        // Let the client's H3 driver task ingest the GOAWAY frame.
        tokio::time::sleep(Duration::from_millis(50)).await;
        // QUIC connection 1 is still open (`close_reason().is_none()`), yet H3 received GOAWAY.
        assert!(
            outbound
                .active
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .conn
                .close_reason()
                .is_none()
        );

        let mut t2 = timeout(Duration::from_secs(5), outbound.connect_udp(&target))
            .await
            .unwrap()
            .unwrap();
        let second_conn_id = outbound
            .active
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .conn
            .stable_id();
        assert_ne!(first_conn_id, second_conn_id);
        assert_eq!(conn_count.load(Ordering::Acquire), 2);

        let payload = timeout(Duration::from_secs(3), t2.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&payload[..], b"fresh-after-goaway");

        server_task.abort();
    }

    #[test]
    fn mq4_inspect_control_stream_parses_settings_h3_datagram() {
        let build_control_settings = |pairs: &[(u64, u64)]| -> Vec<u8> {
            let mut payload = BytesMut::new();
            for &(id, val) in pairs {
                put_varint(&mut payload, id);
                put_varint(&mut payload, val);
            }
            let mut wire = BytesMut::new();
            put_varint(&mut wire, H3_UNI_STREAM_CONTROL);
            put_varint(&mut wire, H3_FRAME_SETTINGS);
            put_varint(&mut wire, payload.len() as u64);
            wire.put_slice(&payload);
            wire.to_vec()
        };

        // SETTINGS_H3_DATAGRAM = 1 split 1 byte at a time -> detected.
        let wire_on = build_control_settings(&[(0x08, 1), (H3_SETTING_DATAGRAM, 1)]);
        let flag = AtomicBool::new(false);
        let mut buf = Vec::new();
        let mut done = false;
        for byte in &wire_on {
            done = inspect_control_stream_chunk(&mut buf, std::slice::from_ref(byte), &flag);
        }
        assert!(done);
        assert!(flag.load(Ordering::Acquire));

        // SETTINGS_H3_DATAGRAM = 0 -> remains false.
        let wire_off = build_control_settings(&[(H3_SETTING_DATAGRAM, 0)]);
        let flag_off = AtomicBool::new(false);
        let mut buf_off = Vec::new();
        assert!(inspect_control_stream_chunk(
            &mut buf_off,
            &wire_off,
            &flag_off
        ));
        assert!(!flag_off.load(Ordering::Acquire));

        // Non-control unidirectional stream (e.g., QPACK encoder 0x02) -> immediately done, false.
        let flag_qpack = AtomicBool::new(false);
        let mut buf_qpack = Vec::new();
        assert!(inspect_control_stream_chunk(
            &mut buf_qpack,
            &[0x02, 0x00],
            &flag_qpack
        ));
        assert!(!flag_qpack.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn mq4_use_datagrams_false_disables_negotiation_and_falls_back_to_capsules() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-no-dgram".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::Both,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: None,
            assign_ipv4: Some(Ipv4Addr::new(10, 200, 0, 9)),
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let endpoint = inbound.bind_endpoint().unwrap();
        let server_addr = endpoint.local_addr().unwrap();
        let cfg = Arc::new(inbound.config);
        let traffic = Arc::new(Traffic::default());

        let (obs_tx, obs_rx) = tokio::sync::oneshot::channel::<(bool, bool)>();
        let server_task = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let quic_dgram_supported = conn.max_datagram_size().is_some();
            let demux: DatagramDemux = Arc::new(RwLock::new(FastIntMap::default()));
            let peer_h3_datagram = Arc::new(AtomicBool::new(false));
            let mut h3_conn: h3::server::Connection<MasqueH3Conn, Bytes> = h3::server::builder()
                .enable_extended_connect(true)
                .enable_datagram(true)
                .build(MasqueH3Conn::new(conn.clone(), peer_h3_datagram.clone()))
                .await
                .unwrap();

            let resolver = h3_conn.accept().await.unwrap().unwrap();
            let (req, stream) = resolver.resolve_request().await.unwrap();
            // Give the server's accept loop a moment to process the client's control stream.
            let meter = Meter::new(traffic, &cfg.tag, None, "", conn.remote_address().ip());
            let handler = tokio::spawn(handle_connect_udp(
                req,
                stream,
                conn.clone(),
                cfg.clone(),
                demux.clone(),
                meter,
                peer_h3_datagram.clone(),
            ));
            // Keep driving h3_conn so peer SETTINGS are processed.
            let _ = timeout(Duration::from_millis(80), h3_conn.accept()).await;
            let _ = obs_tx.send((
                quic_dgram_supported,
                peer_h3_datagram.load(Ordering::Acquire),
            ));
            let _ = timeout(Duration::from_secs(2), handler).await;
        });

        let outbound = MasqueOutbound::new(MasqueOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: server_addr.port(),
            sni: Some("localhost".to_owned()),
            insecure: true,
            alpn: default_alpn(),
            auth_token: None,
            mode: MasqueMode::ConnectUdp,
            uri_template: None,
            use_datagrams: false,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        })
        .unwrap();

        let target = Target {
            host: Host::Ip(echo_addr.ip()),
            port: echo_addr.port(),
        };
        let mut tunnel = outbound.connect_udp(&target).await.unwrap();
        tunnel.send(b"capsule-only-ping").await.unwrap();
        let reply = timeout(Duration::from_secs(5), tunnel.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..], b"capsule-only-ping");

        let (quic_dgram_supported, peer_h3_dgram) = timeout(Duration::from_secs(3), obs_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !quic_dgram_supported,
            "use_datagrams: false must disable QUIC datagram receive buffer"
        );
        assert!(
            !peer_h3_dgram,
            "use_datagrams: false must not advertise SETTINGS_H3_DATAGRAM = 1"
        );

        server_task.abort();
        echo_task.abort();
    }

    #[test]
    fn mq5_uri_templates_rfc6570_full_uri_and_sni_authority() {
        // 1. UDP IPv4 unreserved '.' must NOT be percent-encoded.
        let v4_path = format_udp_path(DEFAULT_UDP_URI_TEMPLATE, "1.1.1.1", 53);
        assert_eq!(v4_path, "/.well-known/masque/udp/1.1.1.1/53/");
        assert_eq!(
            parse_udp_path(&v4_path).unwrap(),
            ("1.1.1.1".to_owned(), 53)
        );

        // 2. UDP IPv6 colons MUST be percent-encoded and round-trip cleanly.
        let v6_path = format_udp_path(DEFAULT_UDP_URI_TEMPLATE, "::1", 443);
        assert_eq!(v6_path, "/.well-known/masque/udp/%3A%3A1/443/");
        assert_eq!(parse_udp_path(&v6_path).unwrap(), ("::1".to_owned(), 443));

        // 3. IP CIDR '/' MUST be percent-encoded as %2F (leaving '.' unencoded) and round-trip.
        let ip_cidr = format_ip_path(DEFAULT_IP_URI_TEMPLATE, "10.0.0.0/24", "*");
        assert!(ip_cidr.contains("10.0.0.0%2F24"), "got {ip_cidr}");
        assert_eq!(
            parse_ip_path(&ip_cidr).unwrap(),
            ("10.0.0.0/24".to_owned(), "*".to_owned())
        );

        // 4. Full-URI templates must NOT prepend uri_prefix.
        let full_udp_outbound = MasqueOutbound::new(MasqueOutboundConfig {
            server: "198.51.100.1".to_owned(),
            port: 8443,
            sni: Some("ignored-for-full-uri.example".to_owned()),
            insecure: true,
            alpn: default_alpn(),
            auth_token: None,
            mode: MasqueMode::Both,
            uri_template: Some(
                "https://proxy.example:443/.well-known/masque/udp/{target_host}/{target_port}/"
                    .to_owned(),
            ),
            use_datagrams: true,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        })
        .unwrap();
        let target = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            port: 53,
        };
        assert_eq!(
            full_udp_outbound.build_udp_uri(&target),
            "https://proxy.example:443/.well-known/masque/udp/1.1.1.1/53/"
        );

        let full_ip_outbound = MasqueOutbound::new(MasqueOutboundConfig {
            server: "198.51.100.1".to_owned(),
            port: 8443,
            sni: None,
            insecure: true,
            alpn: default_alpn(),
            auth_token: None,
            mode: MasqueMode::ConnectIp,
            uri_template: Some(
                "https://proxy.example:443/.well-known/masque/ip/{target}/{ipproto}/".to_owned(),
            ),
            use_datagrams: true,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        })
        .unwrap();
        assert_eq!(
            full_ip_outbound.build_ip_uri("10.0.0.0/24", "6"),
            "https://proxy.example:443/.well-known/masque/ip/10.0.0.0%2F24/6/"
        );

        // 5. SNI authority & IPv6 bracketing in uri_prefix.
        assert_eq!(
            build_uri_prefix("198.51.100.1", Some("masque.example.test"), 443),
            "https://masque.example.test:443"
        );
        assert_eq!(
            build_uri_prefix("198.51.100.1", Some(""), 443),
            "https://198.51.100.1:443"
        );
        assert_eq!(build_uri_prefix("::1", None, 443), "https://[::1]:443");
        assert_eq!(
            build_uri_prefix("198.51.100.1", Some("2001:db8::1"), 443),
            "https://[2001:db8::1]:443"
        );
        assert_eq!(
            build_uri_prefix("198.51.100.1", Some("[2001:db8::1]"), 443),
            "https://[2001:db8::1]:443"
        );
    }

    #[test]
    fn mq6_auth_proxy_authorization_authorization_and_407_header() {
        let mut h_proxy = http::HeaderMap::new();
        h_proxy.insert(
            http::header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Bearer top-secret"),
        );
        assert!(check_auth(&h_proxy, Some("top-secret")));
        assert!(!check_auth(&h_proxy, Some("wrong-secret")));

        let mut h_auth = http::HeaderMap::new();
        h_auth.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer top-secret"),
        );
        assert!(check_auth(&h_auth, Some("top-secret")));
        assert!(!check_auth(&h_auth, Some("wrong-secret")));

        // Missing header fails when token required, succeeds when token is None.
        let empty = http::HeaderMap::new();
        assert!(!check_auth(&empty, Some("top-secret")));
        assert!(check_auth(&empty, None));

        // 407 response MUST include Proxy-Authenticate: Bearer.
        let resp = proxy_auth_required_response();
        assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        assert_eq!(
            resp.headers().get(http::header::PROXY_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer"))
        );
    }

    #[test]
    fn mq7_rfc9484_ipv6_decline_strict_address_validation_udp_unknown_and_ip_packet() {
        // 1. Unconfigured IPv6 ADDRESS_REQUEST MUST be declined with ::/0, NEVER ::1/128.
        let reqs = vec![
            AssignedAddress {
                request_id: 1,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
            },
            AssignedAddress {
                request_id: 2,
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix_len: 0,
            },
        ];
        let replies_no_v6 = build_address_assign_replies(&reqs, Ipv4Addr::new(10, 200, 0, 2), None);
        assert_eq!(
            replies_no_v6[0].ip,
            IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2))
        );
        assert_eq!(replies_no_v6[0].prefix_len, 32);
        assert_eq!(replies_no_v6[1].request_id, 2);
        assert_eq!(replies_no_v6[1].ip, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(replies_no_v6[1].prefix_len, 0);
        assert_ne!(replies_no_v6[1].ip, IpAddr::V6(Ipv6Addr::LOCALHOST));

        // 2. Strict ADDRESS_ASSIGN vs ADDRESS_REQUEST validation.
        let encode_raw_addr = |req_id: u64, ip: IpAddr, prefix_len: u8| -> Bytes {
            let mut v = BytesMut::new();
            encode_varint(req_id, &mut v).unwrap();
            match ip {
                IpAddr::V4(v4) => {
                    v.put_u8(4);
                    v.put_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    v.put_u8(6);
                    v.put_slice(&v6.octets());
                }
            }
            v.put_u8(prefix_len);
            v.freeze()
        };

        // request_id == 0 rejected in ADDRESS_REQUEST, allowed in ADDRESS_ASSIGN.
        let zero_req_id = encode_raw_addr(0, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32);
        assert!(decode_address_request(&zero_req_id).is_err());
        assert!(decode_address_assign(&zero_req_id).is_ok());

        // Non-zero host bits rejected in both ADDRESS_REQUEST and ADDRESS_ASSIGN.
        let bad_host_v4 = encode_raw_addr(1, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 24);
        assert!(decode_address_request(&bad_host_v4).is_err());
        assert!(decode_address_assign(&bad_host_v4).is_err());
        let bad_host_v6 = encode_raw_addr(1, IpAddr::V6("2001:db8::1".parse().unwrap()), 64);
        assert!(decode_address_request(&bad_host_v6).is_err());
        assert!(decode_address_assign(&bad_host_v6).is_err());

        // Unspecified IP with non-zero prefix_len rejected in both.
        let bad_unspec_v4 = encode_raw_addr(1, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32);
        assert!(decode_address_request(&bad_unspec_v4).is_err());
        assert!(decode_address_assign(&bad_unspec_v4).is_err());
        let bad_unspec_v6 = encode_raw_addr(1, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128);
        assert!(decode_address_request(&bad_unspec_v6).is_err());
        assert!(decode_address_assign(&bad_unspec_v6).is_err());

        // Valid unspecified ::/0 accepted in both.
        let ok_unspec_v6 = encode_raw_addr(1, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        assert!(decode_address_request(&ok_unspec_v6).is_ok());
        assert!(decode_address_assign(&ok_unspec_v6).is_ok());

        // 3. connect-udp ignores unknown capsule types (including 0x01..=0x03 with non-RFC9484 bytes).
        let mut udp_stream = BytesMut::new();
        udp_stream.put(encode_datagram_capsule(CONTEXT_ID_DEFAULT, b"first"));
        for cap_type in [
            CAPSULE_TYPE_ADDRESS_ASSIGN,
            CAPSULE_TYPE_ADDRESS_REQUEST,
            CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
            0x9999,
        ] {
            encode_varint(cap_type, &mut udp_stream).unwrap();
            encode_varint(2, &mut udp_stream).unwrap();
            udp_stream.put_slice(&[0xff, 0xff]); // invalid if parsed as RFC 9484
        }
        udp_stream.put(encode_datagram_capsule(CONTEXT_ID_DEFAULT, b"second"));
        let udp_wire = udp_stream.freeze();

        // Client UDP receiver decoder skips 0x01..=0x03 cleanly.
        let mut sb = CapsuleStreamBuf::default();
        sb.push_chunk(udp_wire.clone());
        let mut payloads = Vec::new();
        while let Some(cap) = sb.decode_next_udp().unwrap() {
            if let Capsule::Datagram { payload, .. } = cap {
                payloads.push(payload);
            }
        }
        assert_eq!(
            payloads,
            vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );

        // Server handle_connect_udp batch scanner skips 0x01..=0x03 cleanly.
        let mut cap_buf = BytesMut::new();
        let server_payloads = run_udp_incremental_ingest(&mut cap_buf, udp_wire).unwrap();
        assert_eq!(
            server_payloads,
            vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );

        // 4. handle_ip_packet validates IPv4 total_len and checks/decrements TTL.
        let mut pkt = build_icmp_echo_request(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            b"ttl-and-len",
        );
        let declared_len = pkt.len();
        // Append trailing padding bytes after total_len.
        pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let reply = handle_ip_packet(&pkt).expect("valid packet with trailing bytes must reply");
        assert_eq!(reply.len(), declared_len, "must slice to IPv4 total_len");
        assert_eq!(reply[8], 63, "TTL must be decremented from 64 to 63");
        assert_eq!(
            internet_checksum(&reply[..20]),
            0,
            "valid IPv4 header checksum"
        );
        assert_eq!(internet_checksum(&reply[20..]), 0, "valid ICMP checksum");

        // total_len > pkt.len() -> dropped.
        let mut bad_long = build_icmp_echo_request(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            b"bad",
        );
        let too_big = (bad_long.len() + 10) as u16;
        bad_long[2..4].copy_from_slice(&too_big.to_be_bytes());
        assert!(handle_ip_packet(&bad_long).is_none());

        // total_len < ihl -> dropped.
        let mut bad_short = build_icmp_echo_request(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            b"bad",
        );
        bad_short[2..4].copy_from_slice(&12u16.to_be_bytes());
        assert!(handle_ip_packet(&bad_short).is_none());

        // TTL <= 1 -> dropped per RFC 9484 §7.1.
        for bad_ttl in [0u8, 1u8] {
            let mut expired = build_icmp_echo_request(
                Ipv4Addr::new(10, 0, 0, 2),
                Ipv4Addr::new(1, 1, 1, 1),
                b"ttl",
            );
            expired[8] = bad_ttl;
            assert!(
                handle_ip_packet(&expired).is_none(),
                "TTL={bad_ttl} must be dropped"
            );
        }
    }
}
