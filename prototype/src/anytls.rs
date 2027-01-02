//! AnyTLS protocol implementation (inbound + outbound) for `xrust`.
//!
//! Implements the AnyTLS wire protocol:
//! - Password SHA-256 authentication header with initial padding
//! - Configurable traffic-shaping padding scheme (`stop`, ranges, checkmarks)
//! - Framed session multiplexing (`CMD_WASTE`, `CMD_SYN`, `CMD_PSH`, `CMD_FIN`,
//!   `CMD_SETTINGS`, `CMD_ALERT`, `CMD_UPDATE_PADDING_SCHEME`, `CMD_SYNACK`,
//!   `CMD_HEART_REQUEST`, `CMD_HEART_RESPONSE`, `CMD_SERVER_SETTINGS`)
//! - Inbound session acceptor (`AnyTlsInbound`)
//! - Outbound reusable TLS session pool (`AnyTlsClientPool`)

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest::{SHA256, digest};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::PollSender;

use crate::routing::{Host, Target, validate_domain};

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// Protocol version advertised in `CMD_SETTINGS` / `CMD_SERVER_SETTINGS`.
pub const PROTOCOL_VERSION: u8 = 2;

/// Fixed frame header size: `cmd (1) + stream_id (4) + len (2)`.
pub const FRAME_HEADER_LEN: usize = 7;

/// Maximum payload per single frame (`u16::MAX`).
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;

/// Default maximum chunk size when fragmenting writes into `CMD_PSH` frames.
/// Aligned so `FRAME_HEADER_LEN + DEFAULT_CHUNK_SIZE == 32_768` (two exact
/// 16 KiB TLS records and 8 exact frames per 256 KiB TX slab with 0 tail waste).
const DEFAULT_CHUNK_SIZE: usize = 32 * 1024 - FRAME_HEADER_LEN;

/// Channel capacity for per-stream inbound data buffering.
const STREAM_CHANNEL_CAP: usize = 64;

/// Channel capacity for outbound frames queued to the session writer.
const WRITER_CHANNEL_CAP: usize = 256;

/// Channel capacity for newly accepted inbound streams.
const ACCEPT_CHANNEL_CAP: usize = 128;

/// Target batch size for the session writer task.
const WRITER_BATCH_CAP: usize = 64 * 1024;

/// Maximum pre-framed chunks coalesced into one `poll_write_vectored` call.
const WRITER_BATCH_IOV: usize = 32;

/// Streaming read buffer capacity for the session reader task.
const READER_BUF_CAP: usize = 128 * 1024;

/// Static pre-encoded 7-byte `CMD_HEART_REQUEST` frame (zero heap allocation).
const HEART_REQUEST_FRAME: Bytes = Bytes::from_static(&[CMD_HEART_REQUEST, 0, 0, 0, 0, 0, 0]);

/// Static pre-encoded 7-byte `CMD_HEART_RESPONSE` frame (zero heap allocation).
const HEART_RESPONSE_FRAME: Bytes = Bytes::from_static(&[CMD_HEART_RESPONSE, 0, 0, 0, 0, 0, 0]);

/// Maximum queued driver-generated control frames before read polling pauses
/// until write readiness drains `ctrl_out`.
const MAX_CTRL_OUT: usize = 256;

/// Upper bounds for parsed padding schemes (protects against remote OOM / CPU abuse).
const MAX_PADDING_STOP: usize = 64;
const MAX_PADDING_RULES: usize = 64;
const MAX_PADDING_ELEMENTS_PER_RULE: usize = 64;
const MAX_PADDING_RANGE_HI: usize = MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN;

// Command byte values (AnyTLS v2 wire spec).
pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

// SOCKS5 address types used in `CMD_SYN` payload.
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

// ---------------------------------------------------------------------------
// Configuration structs
// ---------------------------------------------------------------------------

/// An authorized AnyTLS user.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsUser {
    #[serde(default)]
    pub name: String,
    pub password: String,
}

impl AnyTlsUser {
    /// Returns the 32-byte SHA-256 digest of the user's password.
    pub fn password_hash(&self) -> [u8; 32] {
        sha256_password(&self.password)
    }
}

/// Configuration for an AnyTLS inbound listener.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsInboundConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub users: Vec<AnyTlsUser>,
    #[serde(default)]
    pub padding_scheme: Vec<String>,
}

fn default_idle_check_interval() -> u64 {
    30
}

fn default_idle_timeout() -> u64 {
    30
}

/// Configuration for an AnyTLS outbound client & session pool.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsOutboundConfig {
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default = "default_idle_check_interval")]
    pub idle_session_check_interval: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_session_timeout: u64,
    #[serde(default)]
    pub min_idle_session: usize,
}

impl AnyTlsOutboundConfig {
    pub fn idle_check_interval(&self) -> Duration {
        Duration::from_secs(self.idle_session_check_interval.max(1))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_session_timeout.max(1))
    }
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

/// Computes `SHA-256(password)`.
pub fn sha256_password(password: &str) -> [u8; 32] {
    let d = digest(&SHA256, password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Encodes the AnyTLS client authentication header:
/// `[sha256(password): 32 bytes][padding_len: u16 BE][padding: padding_len bytes]`.
pub fn encode_auth_header(password: &str, padding_len: u16) -> Vec<u8> {
    let hash = sha256_password(password);
    let mut buf = Vec::with_capacity(32 + 2 + padding_len as usize);
    buf.extend_from_slice(&hash);
    buf.extend_from_slice(&padding_len.to_be_bytes());
    buf.resize(32 + 2 + padding_len as usize, 0u8);
    buf
}

/// Writes the AnyTLS authentication header to `writer`.
pub async fn write_auth_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password: &str,
    padding_len: u16,
) -> Result<()> {
    let header = encode_auth_header(password, padding_len);
    writer
        .write_all(&header)
        .await
        .context("write AnyTLS auth header")?;
    Ok(())
}

/// Reads the AnyTLS authentication header (`[sha256: 32][pad_len: u16 BE][pad: pad_len]`)
/// in a single 34-byte prefix read and drains padding using a stack buffer (zero heap allocations).
async fn read_auth_hash<R: AsyncRead + Unpin>(reader: &mut R) -> Result<[u8; 32]> {
    let mut prefix = [0u8; 34];
    reader
        .read_exact(&mut prefix)
        .await
        .context("read AnyTLS auth header")?;

    let mut hash = [0u8; 32];
    hash.copy_from_slice(&prefix[..32]);
    let mut remaining = u16::from_be_bytes([prefix[32], prefix[33]]) as usize;

    if remaining > 0 {
        let mut discard = [0u8; 1024];
        while remaining > 0 {
            let chunk = remaining.min(discard.len());
            reader
                .read_exact(&mut discard[..chunk])
                .await
                .context("read AnyTLS auth padding")?;
            remaining -= chunk;
        }
    }

    Ok(hash)
}

/// Reads the AnyTLS authentication header from `reader` and verifies the password
/// hash against `users` in constant time.
pub async fn read_and_verify_auth<'a, R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &'a [AnyTlsUser],
) -> Result<&'a AnyTlsUser> {
    let hash = read_auth_hash(reader).await?;

    let mut matched: Option<&'a AnyTlsUser> = None;
    for user in users {
        let expected = user.password_hash();
        if bool::from(hash.ct_eq(&expected)) && matched.is_none() {
            matched = Some(user);
        }
    }

    matched.ok_or_else(|| anyhow::anyhow!("AnyTLS authentication failed: unknown password"))
}

/// Reads the AnyTLS authentication header from `reader` and verifies the password
/// hash against precomputed `(sha256_hash, user_name)` entries in constant time.
async fn read_and_verify_auth_hashed<'a, R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &'a [([u8; 32], String)],
) -> Result<&'a str> {
    let hash = read_auth_hash(reader).await?;

    let mut matched: Option<&'a str> = None;
    for (expected, name) in users {
        if bool::from(hash.ct_eq(expected)) && matched.is_none() {
            matched = Some(name.as_str());
        }
    }

    matched.ok_or_else(|| anyhow::anyhow!("AnyTLS authentication failed: unknown password"))
}

// ---------------------------------------------------------------------------
// Padding scheme
// ---------------------------------------------------------------------------

/// A single element in a padding rule line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingElement {
    /// `c` — check mark: stop padding if no more payload remains.
    CheckMark,
    /// `min-max` — target packet/record size range (inclusive).
    Range(usize, usize),
}

/// A concrete action produced by evaluating a padding rule for one packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingAction {
    CheckMark,
    TargetSize(usize),
}

/// Parsed AnyTLS padding scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaddingScheme {
    pub stop: usize,
    pub rules: HashMap<usize, Vec<PaddingElement>>,
    pub raw: Vec<String>,
    wire_bytes: Bytes,
    md5_hex: String,
}

/// Standard AnyTLS default padding scheme lines.
pub const DEFAULT_PADDING_SCHEME: &[&str] = &[
    "stop=8",
    "0=30-30",
    "1=100-400",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
    "3=9-9,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000",
];

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::default_scheme()
    }
}

impl PaddingScheme {
    /// Returns the built-in default AnyTLS padding scheme.
    pub fn default_scheme() -> Self {
        let lines: Vec<String> = DEFAULT_PADDING_SCHEME
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        Self::parse(&lines).expect("default padding scheme must be valid")
    }

    /// Parses a padding scheme from newline-delimited text.
    pub fn parse_str(input: &str) -> Result<Self> {
        let lines: Vec<String> = input
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Self::parse(&lines)
    }

    /// Parses a padding scheme from a slice of `key=value` lines.
    pub fn parse(lines: &[String]) -> Result<Self> {
        if lines.is_empty() {
            return Ok(Self::default_scheme());
        }
        let mut stop: Option<usize> = None;
        let mut rules: HashMap<usize, Vec<PaddingElement>> = HashMap::new();
        let mut raw = Vec::with_capacity(lines.len());

        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            raw.push(trimmed.to_owned());
            let (k, v) = trimmed
                .split_once('=')
                .with_context(|| format!("invalid padding scheme line (missing '='): {trimmed}"))?;
            let k = k.trim();
            let v = v.trim();
            if k == "stop" {
                let n: usize = v
                    .parse()
                    .with_context(|| format!("invalid stop value in padding scheme: {v}"))?;
                ensure!(
                    n <= MAX_PADDING_STOP,
                    "padding scheme stop {n} exceeds maximum {MAX_PADDING_STOP}"
                );
                stop = Some(n);
            } else {
                let pkt_idx: usize = k
                    .parse()
                    .with_context(|| format!("invalid packet index in padding scheme: {k}"))?;
                let mut elements = Vec::new();
                for token in v.split(',') {
                    let tok = token.trim();
                    if tok.is_empty() {
                        continue;
                    }
                    ensure!(
                        elements.len() < MAX_PADDING_ELEMENTS_PER_RULE,
                        "padding rule for packet {pkt_idx} exceeds maximum {MAX_PADDING_ELEMENTS_PER_RULE} elements"
                    );
                    if tok == "c" {
                        elements.push(PaddingElement::CheckMark);
                    } else if let Some((lo_s, hi_s)) = tok.split_once('-') {
                        let lo: usize = lo_s
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid range start: {tok}"))?;
                        let hi: usize = hi_s
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid range end: {tok}"))?;
                        ensure!(lo <= hi, "padding range start > end: {tok}");
                        ensure!(
                            hi <= MAX_PADDING_RANGE_HI,
                            "padding range end {hi} exceeds maximum {MAX_PADDING_RANGE_HI}: {tok}"
                        );
                        elements.push(PaddingElement::Range(lo, hi));
                    } else {
                        let exact: usize = tok
                            .parse()
                            .with_context(|| format!("invalid padding element: {tok}"))?;
                        ensure!(
                            exact <= MAX_PADDING_RANGE_HI,
                            "padding target size {exact} exceeds maximum {MAX_PADDING_RANGE_HI}: {tok}"
                        );
                        elements.push(PaddingElement::Range(exact, exact));
                    }
                }
                if !rules.contains_key(&pkt_idx) && rules.len() >= MAX_PADDING_RULES {
                    bail!("padding scheme rule count exceeds maximum {MAX_PADDING_RULES}");
                }
                rules.insert(pkt_idx, elements);
            }
        }

        let stop = match stop {
            Some(n) => n,
            None => rules
                .keys()
                .copied()
                .max()
                .map_or(0, |m| m.saturating_add(1)),
        };
        ensure!(
            stop <= MAX_PADDING_STOP,
            "padding scheme stop {stop} exceeds maximum {MAX_PADDING_STOP}"
        );
        let wire_string = raw.join("\n");
        let digest = md5::compute(wire_string.as_bytes());
        let md5_hex = format!("{digest:x}");
        let wire_bytes = Bytes::from(wire_string);
        Ok(Self {
            stop,
            rules,
            raw,
            wire_bytes,
            md5_hex,
        })
    }

    /// Serializes the scheme back to newline-delimited text for `CMD_UPDATE_PADDING_SCHEME`.
    pub fn to_wire_string(&self) -> String {
        String::from_utf8_lossy(&self.wire_bytes).into_owned()
    }

    /// Returns the precomputed wire representation as a cheaply cloneable `Bytes`.
    #[inline]
    fn wire_bytes(&self) -> Bytes {
        self.wire_bytes.clone()
    }

    /// Returns the precomputed lowercase hex MD5 of the wire representation (`padding-md5`).
    pub fn md5_hex(&self) -> String {
        self.md5_hex.clone()
    }

    /// Borrows the precomputed lowercase hex MD5 without allocating.
    #[inline]
    fn md5_hex_str(&self) -> &str {
        &self.md5_hex
    }

    /// Generates concrete padding actions for packet `pkt_index` using `rng`.
    /// Returns `None` once `pkt_index >= self.stop` or no rule exists for `pkt_index`.
    pub fn generate_actions(
        &self,
        pkt_index: usize,
        rng: &mut FastRng,
    ) -> Option<Vec<PaddingAction>> {
        if pkt_index >= self.stop {
            return None;
        }
        let elements = self.rules.get(&pkt_index)?;
        let actions = elements
            .iter()
            .map(|el| match *el {
                PaddingElement::CheckMark => PaddingAction::CheckMark,
                PaddingElement::Range(lo, hi) => {
                    PaddingAction::TargetSize(rng.range_inclusive(lo, hi))
                }
            })
            .collect();
        Some(actions)
    }
}

/// Appends a zero-filled `CMD_WASTE` frame directly into `out` without
/// intermediate `Bytes` or `Vec` allocations.
fn encode_waste_into(waste_payload_len: usize, out: &mut Vec<u8>) {
    let len = waste_payload_len.min(MAX_FRAME_PAYLOAD);
    out.reserve(FRAME_HEADER_LEN + len);
    out.push(CMD_WASTE);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.resize(out.len() + len, 0u8);
}

/// Applies padding actions to an outgoing raw frame buffer, returning a sequence
/// of `(is_waste, bytes)` chunks to write to the underlying TLS stream.
///
/// - Data chunks (`is_waste == false`) contain slices of `data`.
/// - Waste chunks (`is_waste == true`) contain `CMD_WASTE` frames whose total
///   wire length fills the remaining target size for that segment.
pub fn apply_padding(data: &[u8], actions: &[PaddingAction]) -> Vec<(bool, Vec<u8>)> {
    let mut out = Vec::with_capacity(actions.len() + 1);
    let mut offset = 0usize;

    for &action in actions {
        match action {
            PaddingAction::CheckMark => {
                if offset >= data.len() {
                    break;
                }
            }
            PaddingAction::TargetSize(target) => {
                let remaining = data.len().saturating_sub(offset);
                if remaining >= target {
                    if target > 0 {
                        out.push((false, data[offset..offset + target].to_vec()));
                        offset += target;
                    }
                } else {
                    if remaining > 0 {
                        out.push((false, data[offset..].to_vec()));
                        offset = data.len();
                    }
                    let pad_needed = target - remaining;
                    if pad_needed >= FRAME_HEADER_LEN {
                        let waste_payload_len =
                            (pad_needed - FRAME_HEADER_LEN).min(MAX_FRAME_PAYLOAD);
                        let mut waste = Vec::with_capacity(FRAME_HEADER_LEN + waste_payload_len);
                        encode_waste_into(waste_payload_len, &mut waste);
                        out.push((true, waste));
                    } else if pad_needed > 0 {
                        // Minimum CMD_WASTE frame is 7 bytes; emit a zero-payload waste frame.
                        let mut waste = Vec::with_capacity(FRAME_HEADER_LEN);
                        encode_waste_into(0, &mut waste);
                        out.push((true, waste));
                    }
                }
            }
        }
    }

    if offset < data.len() {
        out.push((false, data[offset..].to_vec()));
    }

    out
}

/// Lightweight deterministic/seeded SplitMix64 PRNG for padding size selection.
#[derive(Clone, Debug)]
pub struct FastRng {
    state: u64,
}

impl FastRng {
    pub fn from_seed(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    pub fn from_entropy() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x517c_c1b7_2722_0a95);
        Self::from_seed(nanos ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn range_inclusive(&mut self, lo: usize, hi: usize) -> usize {
        if lo >= hi {
            return lo;
        }
        match ((hi - lo) as u64).checked_add(1) {
            Some(span) => lo + (self.next_u64() % span) as usize,
            None => lo.wrapping_add(self.next_u64() as usize),
        }
    }
}

// ---------------------------------------------------------------------------
// Protocol frames
// ---------------------------------------------------------------------------

/// AnyTLS frame command type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameCommand {
    Waste = CMD_WASTE,
    Syn = CMD_SYN,
    Psh = CMD_PSH,
    Fin = CMD_FIN,
    Settings = CMD_SETTINGS,
    Alert = CMD_ALERT,
    UpdatePaddingScheme = CMD_UPDATE_PADDING_SCHEME,
    SynAck = CMD_SYNACK,
    HeartRequest = CMD_HEART_REQUEST,
    HeartResponse = CMD_HEART_RESPONSE,
    ServerSettings = CMD_SERVER_SETTINGS,
}

impl FrameCommand {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            CMD_WASTE => Ok(Self::Waste),
            CMD_SYN => Ok(Self::Syn),
            CMD_PSH => Ok(Self::Psh),
            CMD_FIN => Ok(Self::Fin),
            CMD_SETTINGS => Ok(Self::Settings),
            CMD_ALERT => Ok(Self::Alert),
            CMD_UPDATE_PADDING_SCHEME => Ok(Self::UpdatePaddingScheme),
            CMD_SYNACK => Ok(Self::SynAck),
            CMD_HEART_REQUEST => Ok(Self::HeartRequest),
            CMD_HEART_RESPONSE => Ok(Self::HeartResponse),
            CMD_SERVER_SETTINGS => Ok(Self::ServerSettings),
            _ => bail!("unknown AnyTLS frame command: {v}"),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A single AnyTLS protocol frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub cmd: FrameCommand,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(cmd: FrameCommand, stream_id: u32, payload: impl Into<Bytes>) -> Self {
        Self {
            cmd,
            stream_id,
            payload: payload.into(),
        }
    }

    pub fn waste(len: usize) -> Self {
        let len = len.min(MAX_FRAME_PAYLOAD);
        Self::new(FrameCommand::Waste, 0, Bytes::from(vec![0u8; len]))
    }

    pub fn syn(stream_id: u32, addr_payload: impl Into<Bytes>) -> Self {
        Self::new(FrameCommand::Syn, stream_id, addr_payload)
    }

    pub fn syn_ack(stream_id: u32, err_msg: Option<&str>) -> Self {
        let payload = match err_msg {
            Some(msg) => Bytes::copy_from_slice(msg.as_bytes()),
            None => Bytes::new(),
        };
        Self::new(FrameCommand::SynAck, stream_id, payload)
    }

    pub fn psh(stream_id: u32, data: impl Into<Bytes>) -> Self {
        Self::new(FrameCommand::Psh, stream_id, data)
    }

    pub fn fin(stream_id: u32) -> Self {
        Self::new(FrameCommand::Fin, stream_id, Bytes::new())
    }

    pub fn settings(map: &[(&str, &str)]) -> Self {
        let mut s = String::new();
        for (k, v) in map {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        Self::new(FrameCommand::Settings, 0, Bytes::from(s))
    }

    pub fn server_settings(map: &[(&str, &str)]) -> Self {
        let mut s = String::new();
        for (k, v) in map {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        Self::new(FrameCommand::ServerSettings, 0, Bytes::from(s))
    }

    pub fn alert(message: &str) -> Self {
        Self::new(
            FrameCommand::Alert,
            0,
            Bytes::copy_from_slice(message.as_bytes()),
        )
    }

    pub fn update_padding_scheme(scheme: &PaddingScheme) -> Self {
        Self::new(FrameCommand::UpdatePaddingScheme, 0, scheme.wire_bytes())
    }

    pub fn heart_request() -> Self {
        Self::new(FrameCommand::HeartRequest, 0, Bytes::new())
    }

    pub fn heart_response() -> Self {
        Self::new(FrameCommand::HeartResponse, 0, Bytes::new())
    }

    /// Appends the encoded wire bytes of this frame into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let len = self.payload.len().min(MAX_FRAME_PAYLOAD);
        out.reserve(FRAME_HEADER_LEN + len);
        out.push(self.cmd.as_u8());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&self.payload[..len]);
    }

    /// Encodes the frame into wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let len = self.payload.len().min(MAX_FRAME_PAYLOAD);
        let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + len);
        self.encode_into(&mut buf);
        buf
    }

    /// Encodes the frame directly into an immutable `Bytes` buffer.
    fn encode_bytes(&self) -> Bytes {
        let len = self.payload.len().min(MAX_FRAME_PAYLOAD);
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + len);
        buf.put_u8(self.cmd.as_u8());
        buf.put_u32(self.stream_id);
        buf.put_u16(len as u16);
        buf.put_slice(&self.payload[..len]);
        buf.freeze()
    }

    /// Writes the frame directly to an async writer.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        ensure!(
            self.payload.len() <= MAX_FRAME_PAYLOAD,
            "AnyTLS frame payload exceeds u16::MAX ({})",
            self.payload.len()
        );
        if self.payload.is_empty() {
            let mut header = [0u8; FRAME_HEADER_LEN];
            header[0] = self.cmd.as_u8();
            header[1..5].copy_from_slice(&self.stream_id.to_be_bytes());
            writer.write_all(&header).await?;
        } else {
            let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
            self.encode_into(&mut buf);
            writer.write_all(&buf).await?;
        }
        Ok(())
    }

    /// Reads a single frame from an async reader without over-reading past the frame boundary.
    /// Returns `Ok(None)` on clean EOF at a frame boundary.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Self>> {
        let mut header = [0u8; FRAME_HEADER_LEN];
        let mut read_so_far = 0usize;
        while read_so_far < FRAME_HEADER_LEN {
            let n = reader.read(&mut header[read_so_far..]).await?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated AnyTLS frame header",
                )
                .into());
            }
            read_so_far += n;
        }

        let cmd = FrameCommand::from_u8(header[0])?;
        let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;

        let payload = if len > 0 {
            let mut payload_buf = BytesMut::with_capacity(len);
            let mut limited = (&mut *reader).take(len as u64);
            while limited.limit() > 0 {
                let n = limited
                    .read_buf(&mut payload_buf)
                    .await
                    .context("read AnyTLS frame payload")?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated AnyTLS frame payload",
                    )
                    .into());
                }
            }
            payload_buf.freeze()
        } else {
            Bytes::new()
        };

        Ok(Some(Self {
            cmd,
            stream_id,
            payload,
        }))
    }
}

/// Encodes a 7-byte `CMD_FIN` frame directly into the shared TX slab.
#[inline]
fn encode_fin_bytes(stream_id: u32) -> Bytes {
    crate::quic::with_tx_slab(FRAME_HEADER_LEN, |slab| {
        slab.put_u8(CMD_FIN);
        slab.put_u32(stream_id);
        slab.put_u16(0);
        slab.split().freeze()
    })
}

/// Encodes a 7-byte empty `CMD_SYNACK` frame directly into the shared TX slab.
#[inline]
fn encode_syn_ack_ok(stream_id: u32) -> Bytes {
    crate::quic::with_tx_slab(FRAME_HEADER_LEN, |slab| {
        slab.put_u8(CMD_SYNACK);
        slab.put_u32(stream_id);
        slab.put_u16(0);
        slab.split().freeze()
    })
}

/// Encodes a `CMD_SYN` frame with its SOCKS5 address payload directly into a
/// single shared TX-slab `Bytes` buffer with zero intermediate `Vec` allocation.
fn encode_syn_frame(stream_id: u32, target: &Target) -> Result<Bytes> {
    match &target.host {
        Host::Ip(IpAddr::V4(v4)) => {
            let payload_len = 1 + 4 + 2;
            Ok(crate::quic::with_tx_slab(
                FRAME_HEADER_LEN + payload_len,
                |slab| {
                    slab.put_u8(CMD_SYN);
                    slab.put_u32(stream_id);
                    slab.put_u16(payload_len as u16);
                    slab.put_u8(ATYP_IPV4);
                    slab.put_slice(&v4.octets());
                    slab.put_u16(target.port);
                    slab.split().freeze()
                },
            ))
        }
        Host::Ip(IpAddr::V6(v6)) => {
            let payload_len = 1 + 16 + 2;
            Ok(crate::quic::with_tx_slab(
                FRAME_HEADER_LEN + payload_len,
                |slab| {
                    slab.put_u8(CMD_SYN);
                    slab.put_u32(stream_id);
                    slab.put_u16(payload_len as u16);
                    slab.put_u8(ATYP_IPV6);
                    slab.put_slice(&v6.octets());
                    slab.put_u16(target.port);
                    slab.split().freeze()
                },
            ))
        }
        Host::Name(domain) => {
            let domain = validate_domain(domain)?;
            ensure!(
                domain.len() <= 255,
                "domain name too long for SOCKS5 address"
            );
            let payload_len = 1 + 1 + domain.len() + 2;
            Ok(crate::quic::with_tx_slab(
                FRAME_HEADER_LEN + payload_len,
                |slab| {
                    slab.put_u8(CMD_SYN);
                    slab.put_u32(stream_id);
                    slab.put_u16(payload_len as u16);
                    slab.put_u8(ATYP_DOMAIN);
                    slab.put_u8(domain.len() as u8);
                    slab.put_slice(domain.as_bytes());
                    slab.put_u16(target.port);
                    slab.split().freeze()
                },
            ))
        }
    }
}

/// Parses `key=value\n` settings payload used by `CMD_SETTINGS` / `CMD_SERVER_SETTINGS`.
pub fn parse_settings_map(payload: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let text = String::from_utf8_lossy(payload);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    map
}

// ---------------------------------------------------------------------------
// SOCKS5 address encoding/decoding (CMD_SYN payload)
// ---------------------------------------------------------------------------

/// Encodes a `Target` into SOCKS5 address wire format:
/// `[atyp: u8][addr...][port: u16 BE]`.
pub fn encode_socks_addr(target: &Target) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    match &target.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
        Host::Name(domain) => {
            let domain = validate_domain(domain)?;
            ensure!(
                domain.len() <= 255,
                "domain name too long for SOCKS5 address"
            );
            buf.push(ATYP_DOMAIN);
            buf.push(domain.len() as u8);
            buf.extend_from_slice(domain.as_bytes());
        }
    }
    buf.extend_from_slice(&target.port.to_be_bytes());
    Ok(buf)
}

/// Decodes a SOCKS5 address from `buf`, returning `(Target, bytes_consumed)`.
pub fn decode_socks_addr(buf: &[u8]) -> Result<(Target, usize)> {
    ensure!(!buf.is_empty(), "empty SOCKS5 address in CMD_SYN");
    let atyp = buf[0];
    match atyp {
        ATYP_IPV4 => {
            ensure!(buf.len() >= 1 + 4 + 2, "truncated IPv4 address in CMD_SYN");
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            ensure!(port != 0, "invalid port 0 in CMD_SYN");
            Ok((
                Target {
                    host: Host::Ip(IpAddr::V4(ip)),
                    port,
                },
                7,
            ))
        }
        ATYP_IPV6 => {
            ensure!(buf.len() >= 1 + 16 + 2, "truncated IPv6 address in CMD_SYN");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            ensure!(port != 0, "invalid port 0 in CMD_SYN");
            Ok((
                Target {
                    host: Host::Ip(IpAddr::V6(ip)),
                    port,
                },
                19,
            ))
        }
        ATYP_DOMAIN => {
            ensure!(buf.len() >= 2, "truncated domain length in CMD_SYN");
            let len = buf[1] as usize;
            ensure!(
                buf.len() >= 2 + len + 2,
                "truncated domain address in CMD_SYN"
            );
            let raw_domain =
                std::str::from_utf8(&buf[2..2 + len]).context("non-UTF8 domain in CMD_SYN")?;
            let domain = validate_domain(raw_domain)?.to_ascii_lowercase();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            ensure!(port != 0, "invalid port 0 in CMD_SYN");
            Ok((
                Target {
                    host: Host::Name(domain),
                    port,
                },
                2 + len + 2,
            ))
        }
        other => bail!("unsupported SOCKS5 address type in CMD_SYN: {other:#x}"),
    }
}

// ---------------------------------------------------------------------------
// Multiplexed stream (AsyncRead + AsyncWrite)
// ---------------------------------------------------------------------------

/// A single multiplexed stream inside an `AnyTlsSession`.
pub struct AnyTlsStream {
    stream_id: u32,
    read_rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    write_tx: PollSender<Bytes>,
    shared: Arc<SessionShared>,
    syn_ack_err: Arc<OnceLock<String>>,
    closed: bool,
}

impl AnyTlsStream {
    fn new(
        stream_id: u32,
        read_rx: mpsc::Receiver<Bytes>,
        write_tx: mpsc::Sender<Bytes>,
        shared: Arc<SessionShared>,
        syn_ack_err: Arc<OnceLock<String>>,
    ) -> Self {
        Self {
            stream_id,
            read_rx,
            read_buf: Bytes::new(),
            write_tx: PollSender::new(write_tx),
            shared,
            syn_ack_err,
            closed: false,
        }
    }

    #[inline]
    fn syn_ack_io_error(&self) -> Option<io::Error> {
        self.syn_ack_err
            .get()
            .map(|msg| io::Error::other(format!("AnyTLS SYNACK error: {msg}")))
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(n));
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        } else {
            // Loop past any 0-length `CMD_PSH` chunks so we never report spurious EOF.
            loop {
                match self.read_rx.poll_recv(cx) {
                    Poll::Ready(Some(mut chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let n = chunk.len().min(buf.remaining());
                        buf.put_slice(&chunk.split_to(n));
                        if !chunk.is_empty() {
                            self.read_buf = chunk;
                            return Poll::Ready(Ok(()));
                        }
                        break;
                    }
                    Poll::Ready(None) => {
                        if let Some(err) = self.syn_ack_io_error() {
                            return Poll::Ready(Err(err));
                        }
                        return Poll::Ready(Ok(())); // True EOF
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }

        // Opportunistically drain any additional immediately-ready chunks while `buf` has space.
        while buf.remaining() > 0 {
            match self.read_rx.try_recv() {
                Ok(mut chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk.split_to(n));
                    if !chunk.is_empty() {
                        self.read_buf = chunk;
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(err) = this.syn_ack_io_error() {
            this.closed = true;
            return Poll::Ready(Err(err));
        }
        if this.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.write_tx.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session closed",
                )));
            }
        }

        let n = buf.len().min(DEFAULT_CHUNK_SIZE);
        let stream_id = this.stream_id;
        let encoded = crate::quic::with_tx_slab(FRAME_HEADER_LEN + n, |slab| {
            slab.put_u8(CMD_PSH);
            slab.put_u32(stream_id);
            slab.put_u16(n as u16);
            slab.put_slice(&buf[..n]);
            slab.split().freeze()
        });

        if this.write_tx.send_item(encoded).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(err) = this.syn_ack_io_error() {
            this.closed = true;
            return Poll::Ready(Err(err));
        }
        if this.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream is closed",
            )));
        }
        let mut total = 0usize;
        for slice in bufs {
            let rem = DEFAULT_CHUNK_SIZE - total;
            if rem == 0 {
                break;
            }
            total += slice.len().min(rem);
        }
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        match this.write_tx.poll_reserve(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session closed",
                )));
            }
        }

        let stream_id = this.stream_id;
        let encoded = crate::quic::with_tx_slab(FRAME_HEADER_LEN + total, |slab| {
            slab.put_u8(CMD_PSH);
            slab.put_u32(stream_id);
            slab.put_u16(total as u16);
            let mut left = total;
            for slice in bufs {
                if left == 0 {
                    break;
                }
                let take = slice.len().min(left);
                if take > 0 {
                    slab.put_slice(&slice[..take]);
                    left -= take;
                }
            }
            slab.split().freeze()
        });

        if this.write_tx.send_item(encoded).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        Poll::Ready(Ok(total))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_tx.abort_send();
        if let Some(err) = this.syn_ack_io_error() {
            this.closed = true;
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        match this.write_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.closed = true;
                let _ = this.write_tx.send_item(encode_fin_bytes(this.stream_id));
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.closed = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.write_tx.abort_send();
        if !self.closed && self.syn_ack_err.get().is_none() {
            self.closed = true;
            if let Some(tx) = self.write_tx.get_ref() {
                let _ = tx.try_send(encode_fin_bytes(self.stream_id));
            }
        }
        self.shared.remove_stream(self.stream_id);
    }
}

// ---------------------------------------------------------------------------
// Multiplexed session
// ---------------------------------------------------------------------------

struct StreamEntry {
    tx: mpsc::Sender<Bytes>,
    syn_ack_err: Arc<OnceLock<String>>,
}

struct SessionShared {
    streams: Mutex<crate::quic::FastIntMap<u32, StreamEntry>>,
    syn_acks: Mutex<crate::quic::FastIntMap<u32, oneshot::Sender<Result<()>>>>,
    active_stream_count: AtomicUsize,
    padding: RwLock<Arc<PaddingScheme>>,
    peer_version: AtomicU32,
    closed: AtomicBool,
    /// Set lazily on hot-path frame I/O (no `clock_gettime` per batch) and
    /// sampled by `idle_duration()` on reaper ticks.
    active: AtomicBool,
    last_active_ms: AtomicU64,
    created_at: Instant,
}

impl SessionShared {
    fn new(padding: Arc<PaddingScheme>) -> Self {
        Self {
            streams: Mutex::new(crate::quic::FastIntMap::default()),
            syn_acks: Mutex::new(crate::quic::FastIntMap::default()),
            active_stream_count: AtomicUsize::new(0),
            padding: RwLock::new(padding),
            peer_version: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            active: AtomicBool::new(false),
            last_active_ms: AtomicU64::new(0),
            created_at: Instant::now(),
        }
    }

    #[inline]
    fn has_stream(&self, stream_id: u32) -> bool {
        self.streams.lock().unwrap().contains_key(&stream_id)
    }

    #[inline]
    fn try_insert_stream(
        &self,
        stream_id: u32,
        entry: StreamEntry,
    ) -> std::result::Result<(), StreamEntry> {
        let mut streams = self.streams.lock().unwrap();
        if streams.contains_key(&stream_id) {
            return Err(entry);
        }
        streams.insert(stream_id, entry);
        self.active_stream_count
            .store(streams.len(), Ordering::Relaxed);
        Ok(())
    }

    #[inline]
    fn fail_stream_syn_ack(&self, stream_id: u32, msg: String) {
        if let Ok(mut streams) = self.streams.lock() {
            if let Some(entry) = streams.remove(&stream_id) {
                let _ = entry.syn_ack_err.set(msg);
                self.active_stream_count
                    .store(streams.len(), Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn remove_stream(&self, stream_id: u32) {
        if let Ok(mut streams) = self.streams.lock() {
            streams.remove(&stream_id);
            self.active_stream_count
                .store(streams.len(), Ordering::Relaxed);
        }
    }

    #[inline]
    fn mark_active(&self) {
        if !self.active.load(Ordering::Relaxed) {
            self.active.store(true, Ordering::Relaxed);
        }
    }

    fn idle_duration(&self) -> Duration {
        let now_ms = self.created_at.elapsed().as_millis() as u64;
        if self.active.swap(false, Ordering::AcqRel) {
            self.last_active_ms.store(now_ms, Ordering::Relaxed);
            return Duration::ZERO;
        }
        let last_ms = self.last_active_ms.load(Ordering::Relaxed);
        Duration::from_millis(now_ms.saturating_sub(last_ms))
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut streams) = self.streams.lock() {
            streams.clear();
        }
        self.active_stream_count.store(0, Ordering::Relaxed);
        if let Ok(mut acks) = self.syn_acks.lock() {
            for (_, tx) in acks.drain() {
                let _ = tx.send(Err(anyhow::anyhow!("AnyTLS session closed")));
            }
        }
    }
}

const MRU_SLOTS: usize = 4;
const DRIVER_MAX_WRITE_BATCHES: usize = 8;
const DRIVER_MAX_READ_STEPS: usize = 64;

enum DriverStep {
    Pending,
    HitFairnessCap,
    Closed,
}

#[inline]
fn poll_read_into_bytes_mut<S: AsyncRead + Unpin>(
    transport: &mut S,
    cx: &mut TaskContext<'_>,
    buf: &mut BytesMut,
) -> Poll<io::Result<usize>> {
    let dst = buf.spare_capacity_mut();
    let mut read_buf = ReadBuf::uninit(dst);
    match Pin::new(transport).poll_read(cx, &mut read_buf) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => {
            let n = read_buf.filled().len();
            // SAFETY: `ReadBuf::filled().len()` bytes were initialized by `poll_read`.
            unsafe {
                buf.advance_mut(n);
            }
            Poll::Ready(Ok(n))
        }
    }
}

/// Splits `frame` into exact AnyTLS padded segments (data slices + `CMD_WASTE`
/// frames) pushed onto `padded_out` so each segment is written with its own
/// `poll_write`, preserving exact TLS record boundaries.
fn enqueue_padded_frame(
    padded_out: &mut VecDeque<(Bytes, usize)>,
    frame: Bytes,
    elements: &[PaddingElement],
    rng: &mut FastRng,
) {
    let mut offset = 0usize;
    for &el in elements {
        match el {
            PaddingElement::CheckMark => {
                if offset >= frame.len() {
                    break;
                }
            }
            PaddingElement::Range(lo, hi) => {
                let target = rng.range_inclusive(lo, hi);
                let remaining = frame.len().saturating_sub(offset);
                if remaining >= target {
                    if target > 0 {
                        padded_out.push_back((frame.slice(offset..offset + target), 0));
                        offset += target;
                    }
                } else {
                    if remaining > 0 {
                        padded_out.push_back((frame.slice(offset..), 0));
                        offset = frame.len();
                    }
                    let pad_needed = target - remaining;
                    if pad_needed >= FRAME_HEADER_LEN {
                        let waste_payload_len =
                            (pad_needed - FRAME_HEADER_LEN).min(MAX_FRAME_PAYLOAD);
                        let waste = crate::quic::with_tx_slab(
                            FRAME_HEADER_LEN + waste_payload_len,
                            |slab| {
                                slab.put_u8(CMD_WASTE);
                                slab.put_u32(0);
                                slab.put_u16(waste_payload_len as u16);
                                slab.put_bytes(0u8, waste_payload_len);
                                slab.split().freeze()
                            },
                        );
                        padded_out.push_back((waste, 0));
                    } else if pad_needed > 0 {
                        padded_out
                            .push_back((Bytes::from_static(&[CMD_WASTE, 0, 0, 0, 0, 0, 0]), 0));
                    }
                }
            }
        }
    }
    if offset < frame.len() {
        padded_out.push_back((frame.slice(offset..), 0));
    }
}

/// Single-task full-duplex driver owning `transport` directly without
/// `tokio::io::split`'s blocking `std::sync::Mutex`.
struct AnyTlsDriver<S> {
    transport: S,
    is_client: bool,
    shared: Arc<SessionShared>,
    write_tx_weak: mpsc::WeakSender<Bytes>,
    write_rx: mpsc::Receiver<Bytes>,
    write_rx_closed: bool,

    // Write half state:
    pkt_index: usize,
    padding_done: bool,
    rng: FastRng,
    ctrl_out: VecDeque<Bytes>,
    padded_out: VecDeque<(Bytes, usize)>,
    batch: Vec<Bytes>,
    batch_idx: usize,
    batch_off: usize,
    fallback_buf: Vec<u8>,
    fallback_off: usize,
    need_flush: bool,
    shutting_down: bool,

    // Read half state:
    read_buf: BytesMut,
    mru: [Option<(u32, mpsc::Sender<Bytes>)>; MRU_SLOTS],
    pending_psh: Option<(u32, PollSender<Bytes>, Bytes)>,
    accept_tx: Option<PollSender<(Target, AnyTlsStream)>>,
    pending_accept: Option<(Target, AnyTlsStream)>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AnyTlsDriver<S> {
    #[inline]
    fn mru_remove(&mut self, stream_id: u32) {
        for slot in &mut self.mru {
            if slot.as_ref().is_some_and(|(id, _)| *id == stream_id) {
                *slot = None;
            }
        }
    }

    #[inline]
    fn mru_insert(&mut self, stream_id: u32, tx: mpsc::Sender<Bytes>) {
        // Check if already present or find an empty slot / evict LRU (slot 3).
        if let Some(pos) = self
            .mru
            .iter()
            .position(|s| s.as_ref().is_some_and(|(id, _)| *id == stream_id))
        {
            self.mru[pos] = Some((stream_id, tx));
            if pos > 0 {
                self.mru[..=pos].rotate_right(1);
            }
            return;
        }
        self.mru.rotate_right(1);
        self.mru[0] = Some((stream_id, tx));
    }

    fn refill_write_queue(&mut self, first: Bytes) {
        self.shared.mark_active();
        let mut frame = first;
        let mut batch_bytes = 0usize;

        loop {
            if self.padding_done {
                batch_bytes += frame.len();
                self.batch.push(frame);
            } else {
                let scheme = self.shared.padding.read().unwrap().clone();
                if self.pkt_index >= scheme.stop {
                    self.padding_done = true;
                    batch_bytes += frame.len();
                    self.batch.push(frame);
                } else if let Some(elements) = scheme.rules.get(&self.pkt_index) {
                    if !self.batch.is_empty() {
                        // Flush already-accumulated unpadded batch before this padded frame.
                        self.ctrl_out.push_front(frame);
                        break;
                    }
                    self.pkt_index += 1;
                    if self.pkt_index >= scheme.stop {
                        self.padding_done = true;
                    }
                    enqueue_padded_frame(&mut self.padded_out, frame, elements, &mut self.rng);
                    break;
                } else {
                    self.pkt_index += 1;
                    if self.pkt_index >= scheme.stop {
                        self.padding_done = true;
                    }
                    batch_bytes += frame.len();
                    self.batch.push(frame);
                }
            }

            if batch_bytes >= WRITER_BATCH_CAP || self.batch.len() >= WRITER_BATCH_IOV {
                break;
            }
            if let Some(next) = self.ctrl_out.pop_front() {
                frame = next;
            } else if !self.write_rx_closed {
                match self.write_rx.try_recv() {
                    Ok(next) => frame = next,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.write_rx_closed = true;
                        break;
                    }
                }
            } else {
                break;
            }
        }

        if self.batch.len() > 1 && !self.transport.is_write_vectored() {
            self.fallback_buf.clear();
            self.fallback_buf.reserve(batch_bytes);
            for chunk in self.batch.drain(..) {
                self.fallback_buf.extend_from_slice(&chunk);
            }
            self.fallback_off = 0;
        }
    }

    fn poll_writes(&mut self, cx: &mut TaskContext<'_>) -> DriverStep {
        let mut refill_rounds = 0usize;
        loop {
            if self.shutting_down {
                return match Pin::new(&mut self.transport).poll_shutdown(cx) {
                    Poll::Pending => DriverStep::Pending,
                    Poll::Ready(_) => DriverStep::Closed,
                };
            }

            if let Some((chunk, off)) = self.padded_out.front_mut() {
                match Pin::new(&mut self.transport).poll_write(cx, &chunk[*off..]) {
                    Poll::Pending => return DriverStep::Pending,
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return DriverStep::Closed,
                    Poll::Ready(Ok(n)) => {
                        *off += n;
                        self.need_flush = true;
                        if *off >= chunk.len() {
                            self.padded_out.pop_front();
                        }
                        continue;
                    }
                }
            }

            if self.fallback_off < self.fallback_buf.len() {
                match Pin::new(&mut self.transport)
                    .poll_write(cx, &self.fallback_buf[self.fallback_off..])
                {
                    Poll::Pending => return DriverStep::Pending,
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return DriverStep::Closed,
                    Poll::Ready(Ok(n)) => {
                        self.fallback_off += n;
                        self.need_flush = true;
                        if self.fallback_off >= self.fallback_buf.len() {
                            self.fallback_buf.clear();
                            self.fallback_off = 0;
                        }
                        continue;
                    }
                }
            }

            if self.batch_idx < self.batch.len() {
                let remaining_chunks = self.batch.len() - self.batch_idx;
                let write_res = if remaining_chunks == 1 {
                    let slice = &self.batch[self.batch_idx][self.batch_off..];
                    Pin::new(&mut self.transport).poll_write(cx, slice)
                } else {
                    let mut slices = [io::IoSlice::new(&[]); WRITER_BATCH_IOV];
                    let mut count = 0usize;
                    let mut i = self.batch_idx;
                    let mut o = self.batch_off;
                    while i < self.batch.len() && count < slices.len() {
                        let part = &self.batch[i][o..];
                        if !part.is_empty() {
                            slices[count] = io::IoSlice::new(part);
                            count += 1;
                        }
                        i += 1;
                        o = 0;
                    }
                    if count == 0 {
                        self.batch.clear();
                        self.batch_idx = 0;
                        self.batch_off = 0;
                        continue;
                    }
                    Pin::new(&mut self.transport).poll_write_vectored(cx, &slices[..count])
                };
                match write_res {
                    Poll::Pending => return DriverStep::Pending,
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return DriverStep::Closed,
                    Poll::Ready(Ok(mut n)) => {
                        self.need_flush = true;
                        while n > 0 && self.batch_idx < self.batch.len() {
                            let rem = self.batch[self.batch_idx].len() - self.batch_off;
                            if n >= rem {
                                n -= rem;
                                self.batch_idx += 1;
                                self.batch_off = 0;
                            } else {
                                self.batch_off += n;
                                n = 0;
                            }
                        }
                        if self.batch_idx >= self.batch.len() {
                            self.batch.clear();
                            self.batch_idx = 0;
                            self.batch_off = 0;
                        }
                        continue;
                    }
                }
            }

            // All active write buffers are drained; try to pull the next frame.
            if refill_rounds >= DRIVER_MAX_WRITE_BATCHES {
                return DriverStep::HitFairnessCap;
            }
            let next_frame = if let Some(ctrl) = self.ctrl_out.pop_front() {
                Some(ctrl)
            } else if !self.write_rx_closed {
                match self.write_rx.poll_recv(cx) {
                    Poll::Ready(Some(frame)) => Some(frame),
                    Poll::Ready(None) => {
                        self.write_rx_closed = true;
                        None
                    }
                    Poll::Pending => None,
                }
            } else {
                None
            };

            if let Some(first) = next_frame {
                refill_rounds += 1;
                self.refill_write_queue(first);
                continue;
            }

            // Write queue is completely drained: flush transport only now [A5].
            if self.need_flush {
                match Pin::new(&mut self.transport).poll_flush(cx) {
                    Poll::Pending => return DriverStep::Pending,
                    Poll::Ready(Err(_)) => return DriverStep::Closed,
                    Poll::Ready(Ok(())) => {
                        self.need_flush = false;
                    }
                }
            }

            if self.write_rx_closed && self.ctrl_out.is_empty() && !self.need_flush {
                self.shutting_down = true;
                continue;
            }

            return DriverStep::Pending;
        }
    }

    fn poll_reads(&mut self, cx: &mut TaskContext<'_>) -> DriverStep {
        // 1. Drain any backpressured `CMD_PSH` delivery before reading more frames.
        if let Some((_, ref mut poll_tx, _)) = self.pending_psh {
            match poll_tx.poll_reserve(cx) {
                Poll::Pending => return DriverStep::Pending,
                Poll::Ready(Ok(())) => {
                    let (stream_id, mut poll_tx, payload) = self.pending_psh.take().unwrap();
                    if poll_tx.send_item(payload).is_err() {
                        self.mru_remove(stream_id);
                        self.shared.remove_stream(stream_id);
                    }
                }
                Poll::Ready(Err(_)) => {
                    let (stream_id, _, _) = self.pending_psh.take().unwrap();
                    self.mru_remove(stream_id);
                    self.shared.remove_stream(stream_id);
                }
            }
        }

        // 2. Drain any backpressured server accept delivery before reading more frames.
        if self.pending_accept.is_some() {
            let Some(ref mut accept_tx) = self.accept_tx else {
                self.pending_accept = None;
                return DriverStep::Closed;
            };
            match accept_tx.poll_reserve(cx) {
                Poll::Pending => return DriverStep::Pending,
                Poll::Ready(Ok(())) => {
                    let item = self.pending_accept.take().unwrap();
                    if accept_tx.send_item(item).is_err() {
                        return DriverStep::Closed;
                    }
                }
                Poll::Ready(Err(_)) => {
                    self.pending_accept = None;
                    return DriverStep::Closed;
                }
            }
        }

        let mut steps = 0usize;
        loop {
            if self.ctrl_out.len() >= MAX_CTRL_OUT {
                return DriverStep::Pending;
            }
            if steps >= DRIVER_MAX_READ_STEPS {
                return DriverStep::HitFairnessCap;
            }

            if self.read_buf.len() >= FRAME_HEADER_LEN {
                let Ok(cmd) = FrameCommand::from_u8(self.read_buf[0]) else {
                    return DriverStep::Closed;
                };
                let stream_id = u32::from_be_bytes([
                    self.read_buf[1],
                    self.read_buf[2],
                    self.read_buf[3],
                    self.read_buf[4],
                ]);
                let len = u16::from_be_bytes([self.read_buf[5], self.read_buf[6]]) as usize;
                let total = FRAME_HEADER_LEN + len;
                if self.read_buf.len() >= total {
                    steps += 1;
                    self.shared.mark_active();
                    if cmd == FrameCommand::Waste {
                        self.read_buf.advance(total);
                        continue;
                    }
                    self.read_buf.advance(FRAME_HEADER_LEN);
                    let payload = if len > 0 {
                        self.read_buf.split_to(len).freeze()
                    } else {
                        Bytes::new()
                    };

                    match cmd {
                        FrameCommand::Waste => {}
                        FrameCommand::Syn => {
                            if self.is_client {
                                continue;
                            }
                            let Some(strong_tx) = self.write_tx_weak.upgrade() else {
                                return DriverStep::Closed;
                            };
                            if stream_id == 0 {
                                if self.shared.peer_version.load(Ordering::Acquire) >= 2 {
                                    self.ctrl_out.push_back(
                                        Frame::syn_ack(0, Some("invalid stream id 0"))
                                            .encode_bytes(),
                                    );
                                }
                                continue;
                            }
                            if self.shared.has_stream(stream_id) {
                                if self.shared.peer_version.load(Ordering::Acquire) >= 2 {
                                    self.ctrl_out.push_back(
                                        Frame::syn_ack(stream_id, Some("duplicate stream id"))
                                            .encode_bytes(),
                                    );
                                }
                                continue;
                            }
                            match decode_socks_addr(&payload) {
                                Ok((target, consumed)) => {
                                    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAP);
                                    if consumed < payload.len() {
                                        let _ = tx.try_send(payload.slice(consumed..));
                                    }
                                    let syn_ack_err = Arc::new(OnceLock::new());
                                    if self
                                        .shared
                                        .try_insert_stream(
                                            stream_id,
                                            StreamEntry {
                                                tx,
                                                syn_ack_err: Arc::clone(&syn_ack_err),
                                            },
                                        )
                                        .is_err()
                                    {
                                        if self.shared.peer_version.load(Ordering::Acquire) >= 2 {
                                            self.ctrl_out.push_back(
                                                Frame::syn_ack(
                                                    stream_id,
                                                    Some("duplicate stream id"),
                                                )
                                                .encode_bytes(),
                                            );
                                        }
                                        continue;
                                    }
                                    self.mru_remove(stream_id);

                                    let stream = AnyTlsStream::new(
                                        stream_id,
                                        rx,
                                        strong_tx,
                                        Arc::clone(&self.shared),
                                        syn_ack_err,
                                    );

                                    if self.shared.peer_version.load(Ordering::Acquire) >= 2 {
                                        self.ctrl_out.push_back(encode_syn_ack_ok(stream_id));
                                    }

                                    if let Some(ref mut atx) = self.accept_tx {
                                        let send_res = atx
                                            .get_ref()
                                            .expect("accept_tx unreserved")
                                            .try_send((target, stream));
                                        match send_res {
                                            Ok(()) => {}
                                            Err(mpsc::error::TrySendError::Full(item)) => {
                                                match atx.poll_reserve(cx) {
                                                    Poll::Ready(Ok(())) => {
                                                        if atx.send_item(item).is_err() {
                                                            return DriverStep::Closed;
                                                        }
                                                    }
                                                    Poll::Pending => {
                                                        self.pending_accept = Some(item);
                                                        return DriverStep::Pending;
                                                    }
                                                    Poll::Ready(Err(_)) => {
                                                        return DriverStep::Closed;
                                                    }
                                                }
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                                return DriverStep::Closed;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if self.shared.peer_version.load(Ordering::Acquire) >= 2 {
                                        self.ctrl_out.push_back(
                                            Frame::syn_ack(stream_id, Some(&e.to_string()))
                                                .encode_bytes(),
                                        );
                                    }
                                    self.ctrl_out.push_back(encode_fin_bytes(stream_id));
                                }
                            }
                        }
                        FrameCommand::SynAck => {
                            if !self.is_client {
                                continue;
                            }
                            if let Some(tx) =
                                self.shared.syn_acks.lock().unwrap().remove(&stream_id)
                            {
                                if payload.is_empty() {
                                    let _ = tx.send(Ok(()));
                                } else {
                                    let msg = String::from_utf8_lossy(&payload).into_owned();
                                    let _ =
                                        tx.send(Err(anyhow::anyhow!("AnyTLS SYNACK error: {msg}")));
                                }
                            } else if !payload.is_empty() {
                                let msg = String::from_utf8_lossy(&payload).into_owned();
                                self.shared.fail_stream_syn_ack(stream_id, msg);
                                self.mru_remove(stream_id);
                            }
                        }
                        FrameCommand::Psh => {
                            if payload.is_empty() {
                                continue;
                            }
                            let hit_pos = self
                                .mru
                                .iter()
                                .position(|s| s.as_ref().is_some_and(|(id, _)| *id == stream_id));
                            if let Some(pos) = hit_pos {
                                if pos > 0 {
                                    self.mru[..=pos].rotate_right(1);
                                }
                                let try_res = self.mru[0].as_ref().unwrap().1.try_send(payload);
                                match try_res {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(payload)) => {
                                        let tx = self.mru[0].as_ref().unwrap().1.clone();
                                        let mut ptx = PollSender::new(tx);
                                        match ptx.poll_reserve(cx) {
                                            Poll::Ready(Ok(())) => {
                                                if ptx.send_item(payload).is_err() {
                                                    self.mru_remove(stream_id);
                                                    self.shared.remove_stream(stream_id);
                                                }
                                            }
                                            Poll::Pending => {
                                                self.pending_psh = Some((stream_id, ptx, payload));
                                                return DriverStep::Pending;
                                            }
                                            Poll::Ready(Err(_)) => {
                                                self.mru_remove(stream_id);
                                                self.shared.remove_stream(stream_id);
                                            }
                                        }
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        self.mru_remove(stream_id);
                                        self.shared.remove_stream(stream_id);
                                    }
                                }
                            } else {
                                let tx = self
                                    .shared
                                    .streams
                                    .lock()
                                    .unwrap()
                                    .get(&stream_id)
                                    .map(|entry| entry.tx.clone());
                                if let Some(tx) = tx {
                                    match tx.try_send(payload) {
                                        Ok(()) => {
                                            self.mru_insert(stream_id, tx);
                                        }
                                        Err(mpsc::error::TrySendError::Full(payload)) => {
                                            self.mru_insert(stream_id, tx.clone());
                                            let mut ptx = PollSender::new(tx);
                                            match ptx.poll_reserve(cx) {
                                                Poll::Ready(Ok(())) => {
                                                    if ptx.send_item(payload).is_err() {
                                                        self.mru_remove(stream_id);
                                                        self.shared.remove_stream(stream_id);
                                                    }
                                                }
                                                Poll::Pending => {
                                                    self.pending_psh =
                                                        Some((stream_id, ptx, payload));
                                                    return DriverStep::Pending;
                                                }
                                                Poll::Ready(Err(_)) => {
                                                    self.mru_remove(stream_id);
                                                    self.shared.remove_stream(stream_id);
                                                }
                                            }
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            self.shared.remove_stream(stream_id);
                                        }
                                    }
                                }
                            }
                        }
                        FrameCommand::Fin => {
                            self.mru_remove(stream_id);
                            self.shared.remove_stream(stream_id);
                        }
                        FrameCommand::Settings => {
                            if !self.is_client {
                                let settings = parse_settings_map(&payload);
                                let v = settings
                                    .get("v")
                                    .and_then(|s| s.parse::<u32>().ok())
                                    .unwrap_or(1);
                                self.shared.peer_version.store(v, Ordering::Release);
                                if !self.write_rx_closed {
                                    let server_scheme = self.shared.padding.read().unwrap().clone();
                                    let client_md5 = settings
                                        .get("padding-md5")
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    if client_md5 != server_scheme.md5_hex_str() {
                                        self.ctrl_out.push_back(
                                            Frame::update_padding_scheme(&server_scheme)
                                                .encode_bytes(),
                                        );
                                    }
                                    if v >= 2 {
                                        let v_str = PROTOCOL_VERSION.to_string();
                                        self.ctrl_out.push_back(
                                            Frame::server_settings(&[("v", &v_str)]).encode_bytes(),
                                        );
                                    }
                                }
                            }
                        }
                        FrameCommand::ServerSettings => {
                            if self.is_client {
                                let settings = parse_settings_map(&payload);
                                let v = settings
                                    .get("v")
                                    .and_then(|s| s.parse::<u32>().ok())
                                    .unwrap_or(1);
                                self.shared.peer_version.store(v, Ordering::Release);
                                if v < 2 {
                                    if let Ok(mut acks) = self.shared.syn_acks.lock() {
                                        for (_, tx) in acks.drain() {
                                            let _ = tx.send(Ok(()));
                                        }
                                    }
                                }
                            }
                        }
                        FrameCommand::UpdatePaddingScheme => {
                            if self.is_client {
                                if let Ok(text) = std::str::from_utf8(&payload) {
                                    if let Ok(new_scheme) = PaddingScheme::parse_str(text) {
                                        self.padding_done = self.pkt_index >= new_scheme.stop;
                                        *self.shared.padding.write().unwrap() =
                                            Arc::new(new_scheme);
                                    }
                                }
                            }
                        }
                        FrameCommand::HeartRequest => {
                            if !self.write_rx_closed {
                                self.ctrl_out.push_back(HEART_RESPONSE_FRAME.clone());
                            }
                        }
                        FrameCommand::HeartResponse => {}
                        FrameCommand::Alert => {
                            let msg = String::from_utf8_lossy(&payload);
                            crate::log::warn("proxy/anytls", &format!("received alert: {msg}"));
                            return DriverStep::Closed;
                        }
                    }
                    continue;
                }
                let needed = total - self.read_buf.len();
                if self.read_buf.capacity() - self.read_buf.len() < needed.max(4096) {
                    self.read_buf.reserve(needed.max(READER_BUF_CAP));
                }
            } else if self.read_buf.capacity() - self.read_buf.len() < 4096 {
                self.read_buf.reserve(READER_BUF_CAP);
            }

            match poll_read_into_bytes_mut(&mut self.transport, cx, &mut self.read_buf) {
                Poll::Pending => return DriverStep::Pending,
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return DriverStep::Closed,
                Poll::Ready(Ok(_)) => {
                    steps += 1;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for AnyTlsDriver<S> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let this = self.get_mut();

        let mut need_rewake = false;

        match this.poll_writes(cx) {
            DriverStep::Closed => {
                this.mru = [None, None, None, None];
                this.pending_psh = None;
                this.pending_accept = None;
                this.shared.mark_closed();
                return Poll::Ready(());
            }
            DriverStep::HitFairnessCap => need_rewake = true,
            DriverStep::Pending => {}
        }

        let reads_paused_on_ctrl = match this.poll_reads(cx) {
            DriverStep::Closed => {
                this.mru = [None, None, None, None];
                this.pending_psh = None;
                this.pending_accept = None;
                this.shared.mark_closed();
                return Poll::Ready(());
            }
            DriverStep::HitFairnessCap => {
                need_rewake = true;
                false
            }
            DriverStep::Pending => this.ctrl_out.len() >= MAX_CTRL_OUT,
        };

        // If the read half enqueued control frames (SYNACK, ServerSettings,
        // HeartResponse, etc.), drive writes immediately so they are flushed without
        // waiting for an external wakeup.
        if !this.ctrl_out.is_empty() {
            match this.poll_writes(cx) {
                DriverStep::Closed => {
                    this.mru = [None, None, None, None];
                    this.pending_psh = None;
                    this.pending_accept = None;
                    this.shared.mark_closed();
                    return Poll::Ready(());
                }
                DriverStep::HitFairnessCap => need_rewake = true,
                DriverStep::Pending => {}
            }
            // If read polling paused on the `ctrl_out` watermark and the write
            // pass just freed space, re-schedule so buffered/pending reads resume.
            if reads_paused_on_ctrl && this.ctrl_out.len() < MAX_CTRL_OUT {
                need_rewake = true;
            }
        }

        if need_rewake {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl<S> Drop for AnyTlsDriver<S> {
    fn drop(&mut self) {
        self.mru = [None, None, None, None];
        self.pending_psh = None;
        self.pending_accept = None;
        self.shared.mark_closed();
    }
}

/// A multiplexed AnyTLS session running over an underlying TLS (or duplex) stream.
pub struct AnyTlsSession {
    is_client: bool,
    next_stream_id: AtomicU32,
    write_tx: mpsc::Sender<Bytes>,
    accept_rx: Mutex<Option<mpsc::Receiver<(Target, AnyTlsStream)>>>,
    shared: Arc<SessionShared>,
}

impl AnyTlsSession {
    /// Spawns a new client-side AnyTLS session over `transport`.
    pub fn new_client<S>(transport: S, padding: Arc<PaddingScheme>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(transport, true, padding, None)
    }

    /// Spawns a new server-side AnyTLS session over `transport`.
    pub fn new_server<S>(transport: S, padding: Arc<PaddingScheme>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_CHANNEL_CAP);
        Self::spawn(transport, false, padding, Some((accept_tx, accept_rx)))
    }

    fn spawn<S>(
        transport: S,
        is_client: bool,
        padding: Arc<PaddingScheme>,
        accept_pair: Option<(
            mpsc::Sender<(Target, AnyTlsStream)>,
            mpsc::Receiver<(Target, AnyTlsStream)>,
        )>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (write_tx, write_rx) = mpsc::channel::<Bytes>(WRITER_CHANNEL_CAP);
        let shared = Arc::new(SessionShared::new(padding));

        let (accept_tx, accept_rx) = match accept_pair {
            Some((tx, rx)) => (Some(PollSender::new(tx)), Some(rx)),
            None => (None, None),
        };

        let driver = AnyTlsDriver {
            transport,
            is_client,
            shared: Arc::clone(&shared),
            write_tx_weak: write_tx.downgrade(),
            write_rx,
            write_rx_closed: false,
            pkt_index: 0,
            padding_done: false,
            rng: FastRng::from_entropy(),
            ctrl_out: VecDeque::new(),
            padded_out: VecDeque::new(),
            batch: Vec::with_capacity(WRITER_BATCH_IOV),
            batch_idx: 0,
            batch_off: 0,
            fallback_buf: Vec::new(),
            fallback_off: 0,
            need_flush: false,
            shutting_down: false,
            read_buf: BytesMut::with_capacity(READER_BUF_CAP),
            mru: [None, None, None, None],
            pending_psh: None,
            accept_tx,
            pending_accept: None,
        };
        tokio::spawn(driver);

        Self {
            is_client,
            next_stream_id: AtomicU32::new(1),
            write_tx,
            accept_rx: Mutex::new(accept_rx),
            shared,
        }
    }

    /// Sends the initial client `CMD_SETTINGS` frame.
    pub async fn send_client_settings(&self) -> Result<()> {
        let scheme = self.shared.padding.read().unwrap().clone();
        let v_str = PROTOCOL_VERSION.to_string();
        let frame = Frame::settings(&[
            ("v", &v_str),
            ("client", "xrust"),
            ("padding-md5", scheme.md5_hex_str()),
        ]);
        self.write_tx
            .send(frame.encode_bytes())
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS session closed"))
    }

    /// Sends a `CMD_HEART_REQUEST` frame to keep the session alive.
    pub async fn send_heartbeat(&self) -> Result<()> {
        self.write_tx
            .send(HEART_REQUEST_FRAME.clone())
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS session closed"))
    }

    #[inline]
    fn alloc_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Opens a new outbound multiplexed stream to `target` (client-side).
    pub async fn open_stream(&self, target: &Target) -> Result<AnyTlsStream> {
        struct PendingStreamGuard<'a> {
            shared: &'a SessionShared,
            write_tx: &'a mpsc::Sender<Bytes>,
            stream_id: u32,
            has_syn_ack: bool,
            syn_sent: bool,
            armed: bool,
        }

        impl Drop for PendingStreamGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.shared.remove_stream(self.stream_id);
                    if self.has_syn_ack {
                        if let Ok(mut acks) = self.shared.syn_acks.lock() {
                            acks.remove(&self.stream_id);
                        }
                    }
                    if self.syn_sent {
                        let _ = self.write_tx.try_send(encode_fin_bytes(self.stream_id));
                    }
                }
            }
        }

        ensure!(
            self.is_client,
            "open_stream is only valid on client sessions"
        );
        ensure!(!self.is_closed(), "AnyTLS session is closed");

        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAP);
        let syn_ack_err = Arc::new(OnceLock::new());
        let mut entry_opt = Some(StreamEntry {
            tx,
            syn_ack_err: Arc::clone(&syn_ack_err),
        });
        let mut stream_id = 0u32;
        for _ in 0..1024 {
            let candidate = self.alloc_stream_id();
            match self
                .shared
                .try_insert_stream(candidate, entry_opt.take().unwrap())
            {
                Ok(()) => {
                    stream_id = candidate;
                    break;
                }
                Err(returned_entry) => {
                    entry_opt = Some(returned_entry);
                }
            }
        }
        ensure!(
            stream_id != 0,
            "AnyTLS session exhausted available stream IDs"
        );

        let mut guard = PendingStreamGuard {
            shared: &self.shared,
            write_tx: &self.write_tx,
            stream_id,
            has_syn_ack: false,
            syn_sent: false,
            armed: true,
        };

        let syn_bytes = encode_syn_frame(stream_id, target)?;

        let ack_rx = if self.shared.peer_version.load(Ordering::Acquire) >= 2 {
            let mut acks = self.shared.syn_acks.lock().unwrap();
            if self.shared.peer_version.load(Ordering::Acquire) >= 2 && !self.is_closed() {
                let (ack_tx, ack_rx) = oneshot::channel();
                acks.insert(stream_id, ack_tx);
                guard.has_syn_ack = true;
                Some(ack_rx)
            } else {
                None
            }
        } else {
            None
        };

        if self.write_tx.send(syn_bytes).await.is_err() {
            bail!("AnyTLS session closed before SYN could be sent");
        }
        guard.syn_sent = true;

        // Wait for SYNACK when talking to a v2+ server.
        if let Some(ack_rx) = ack_rx {
            if self.shared.peer_version.load(Ordering::Acquire) >= 2 {
                match ack_rx.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        guard.syn_sent = false;
                        return Err(e);
                    }
                    Err(_) => {
                        guard.syn_sent = false;
                        bail!("AnyTLS session closed while waiting for SYNACK");
                    }
                }
            } else {
                // Peer downgraded to v1 while SYN was queued; remove unused entry.
                self.shared.syn_acks.lock().unwrap().remove(&stream_id);
            }
        }

        guard.armed = false;
        Ok(AnyTlsStream::new(
            stream_id,
            rx,
            self.write_tx.clone(),
            Arc::clone(&self.shared),
            syn_ack_err,
        ))
    }

    /// Takes the server-side stream acceptor channel (can be called once).
    pub fn take_accept_rx(&self) -> Option<mpsc::Receiver<(Target, AnyTlsStream)>> {
        self.accept_rx.lock().unwrap().take()
    }

    /// Returns true if the underlying session has terminated.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns the number of currently active multiplexed streams.
    #[inline]
    pub fn active_streams(&self) -> usize {
        self.shared.active_stream_count.load(Ordering::Relaxed)
    }

    /// Returns how long since the last frame was sent or received.
    pub fn idle_duration(&self) -> Duration {
        self.shared.idle_duration()
    }

    /// Returns the currently active padding scheme.
    pub fn padding_scheme(&self) -> Arc<PaddingScheme> {
        self.shared.padding.read().unwrap().clone()
    }
}

// ---------------------------------------------------------------------------
// Inbound handler
// ---------------------------------------------------------------------------

/// AnyTLS inbound authenticator and session factory.
pub struct AnyTlsInbound {
    config: Arc<AnyTlsInboundConfig>,
    user_hashes: Vec<([u8; 32], String)>,
    padding: Arc<PaddingScheme>,
}

impl AnyTlsInbound {
    pub fn new(config: AnyTlsInboundConfig) -> Result<Self> {
        let padding = if config.padding_scheme.is_empty() {
            PaddingScheme::default_scheme()
        } else {
            PaddingScheme::parse(&config.padding_scheme)?
        };
        let user_hashes = config
            .users
            .iter()
            .map(|u| (u.password_hash(), u.name.clone()))
            .collect();
        Ok(Self {
            config: Arc::new(config),
            user_hashes,
            padding: Arc::new(padding),
        })
    }

    pub fn config(&self) -> &AnyTlsInboundConfig {
        &self.config
    }

    pub fn padding_scheme(&self) -> &Arc<PaddingScheme> {
        &self.padding
    }

    /// Authenticates an incoming TLS-terminated stream and upgrades it into
    /// a multiplexed server-side `AnyTlsSession`.
    ///
    /// Returns `(authenticated_user_name, session)`.
    pub async fn accept<S>(&self, mut stream: S) -> Result<(String, AnyTlsSession)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let user_name = read_and_verify_auth_hashed(&mut stream, &self.user_hashes)
            .await?
            .to_owned();
        let session = AnyTlsSession::new_server(stream, self.padding.clone());
        Ok((user_name, session))
    }
}

// ---------------------------------------------------------------------------
// Outbound client session pool
// ---------------------------------------------------------------------------

struct PoolInner {
    config: AnyTlsOutboundConfig,
    sessions: Mutex<Vec<Arc<AnyTlsSession>>>,
    reaper_running: AtomicBool,
}

impl PoolInner {
    fn cleanup_locked(config: &AnyTlsOutboundConfig, sessions: &mut Vec<Arc<AnyTlsSession>>) {
        let timeout = config.idle_timeout();
        let min_idle = config.min_idle_session;

        // First drop all closed sessions.
        sessions.retain(|s| !s.is_closed());

        // Count idle sessions and evict expired ones beyond min_idle.
        let mut kept_idle = 0usize;
        sessions.retain(|s| {
            if s.active_streams() > 0 {
                return true;
            }
            if s.idle_duration() < timeout || kept_idle < min_idle {
                kept_idle += 1;
                true
            } else {
                false
            }
        });
    }

    fn cleanup_idle(&self) {
        let mut sessions = self.sessions.lock().unwrap();
        Self::cleanup_locked(&self.config, &mut sessions);
    }

    /// Runs idle cleanup under `sessions.lock()` and clears `reaper_running`
    /// atomically under the same lock when the pool becomes empty, preventing
    /// any lost-wakeup race with concurrent `acquire_or_dial()` insertions.
    fn cleanup_idle_and_stop_if_empty(&self) -> bool {
        let mut sessions = self.sessions.lock().unwrap();
        Self::cleanup_locked(&self.config, &mut sessions);
        if sessions.is_empty() {
            self.reaper_running.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }

    fn pick_best_session_pruning_closed(&self) -> Option<Arc<AnyTlsSession>> {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|s| !s.is_closed());
        sessions.iter().min_by_key(|s| s.active_streams()).cloned()
    }
}

/// Reusable AnyTLS client session pool with idle timeout & eviction.
pub struct AnyTlsClientPool {
    inner: Arc<PoolInner>,
    padding: Arc<PaddingScheme>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl AnyTlsClientPool {
    pub fn new(config: AnyTlsOutboundConfig) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                config,
                sessions: Mutex::new(Vec::new()),
                reaper_running: AtomicBool::new(false),
            }),
            padding: Arc::new(PaddingScheme::default_scheme()),
            dial_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn config(&self) -> &AnyTlsOutboundConfig {
        &self.inner.config
    }

    fn spawn_reaper_on(weak: Weak<PoolInner>, period: Duration, handle: &tokio::runtime::Handle) {
        handle.spawn(async move {
            let mut interval = tokio::time::interval_at(Instant::now() + period, period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let empty = inner.cleanup_idle_and_stop_if_empty();
                drop(inner);
                if empty {
                    break;
                }
            }
        });
    }

    /// Evicts closed sessions and idle sessions older than `idle_session_timeout`,
    /// preserving at least `min_idle_session` healthy idle sessions.
    pub fn cleanup_idle(&self) {
        self.inner.cleanup_idle();
    }

    /// Returns the number of live sessions currently held in the pool.
    pub fn pool_size(&self) -> usize {
        let mut sessions = self.inner.sessions.lock().unwrap();
        sessions.retain(|s| !s.is_closed());
        sessions.len()
    }

    /// Acquires an existing healthy session from the pool or dials a new one
    /// using `dial`, performing the AnyTLS auth handshake and `CMD_SETTINGS`.
    pub async fn acquire_or_dial<F, Fut, S>(&self, dial: F) -> Result<Arc<AnyTlsSession>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<S>>,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Fast path: prune dead sessions and select least-loaded live session
        // in a single `sessions` lock pass (background reaper handles idle expiry).
        if let Some(best) = self.inner.pick_best_session_pruning_closed() {
            return Ok(best);
        }

        // Single-flight cold-start dial gate so N concurrent callers on an empty
        // pool do not stampede N separate TLS connections.
        let _dial_guard = self.dial_lock.lock().await;

        // Re-check after acquiring the dial gate in case another caller just
        // established a healthy session.
        if let Some(best) = self.inner.pick_best_session_pruning_closed() {
            return Ok(best);
        }

        // Dial a fresh TLS transport and perform the AnyTLS handshake.
        let mut transport = dial().await?;
        let mut rng = FastRng::from_entropy();
        let pad_len = rng.range_inclusive(30, 60) as u16;
        write_auth_header(&mut transport, &self.inner.config.password, pad_len).await?;
        transport.flush().await?;

        let session = Arc::new(AnyTlsSession::new_client(transport, self.padding.clone()));
        session.send_client_settings().await?;

        let handle = tokio::runtime::Handle::try_current().ok();
        let should_spawn_reaper = {
            let mut sessions = self.inner.sessions.lock().unwrap();
            sessions.push(session.clone());
            handle.is_some() && !self.inner.reaper_running.swap(true, Ordering::AcqRel)
        };
        if should_spawn_reaper {
            if let Some(handle) = handle {
                Self::spawn_reaper_on(
                    Arc::downgrade(&self.inner),
                    self.inner.config.idle_check_interval(),
                    &handle,
                );
            }
        }
        Ok(session)
    }

    /// Opens a multiplexed stream to `target`, reusing a pooled session when
    /// available or dialling a new TLS transport via `dial`.
    pub async fn open_stream<F, Fut, S>(&self, target: &Target, dial: F) -> Result<AnyTlsStream>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<S>>,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = self.acquire_or_dial(dial).await?;
        session.open_stream(target).await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn auth_header_encode_decode_and_verify() {
        let users = vec![
            AnyTlsUser {
                name: "alice".into(),
                password: "secret-password-1".into(),
            },
            AnyTlsUser {
                name: "bob".into(),
                password: "secret-password-2".into(),
            },
        ];

        // Valid user
        let encoded = encode_auth_header("secret-password-2", 42);
        assert_eq!(encoded.len(), 32 + 2 + 42);
        let mut cursor = io::Cursor::new(encoded);
        let matched = read_and_verify_auth(&mut cursor, &users).await.unwrap();
        assert_eq!(matched.name, "bob");

        // Wrong password
        let bad = encode_auth_header("wrong-password", 10);
        let mut cursor = io::Cursor::new(bad);
        assert!(read_and_verify_auth(&mut cursor, &users).await.is_err());

        // Truncated header
        let mut cursor = io::Cursor::new(vec![0u8; 20]);
        assert!(read_and_verify_auth(&mut cursor, &users).await.is_err());
    }

    #[test]
    fn padding_scheme_parse_and_execute() {
        let scheme = PaddingScheme::default_scheme();
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.md5_hex().len(), 32);

        let custom = PaddingScheme::parse_str("stop=2\n0=30-30\n1=100-100,c,200-200\n").unwrap();
        assert_eq!(custom.stop, 2);
        assert_eq!(custom.rules.len(), 2);

        let mut rng = FastRng::from_seed(12345);
        let actions0 = custom.generate_actions(0, &mut rng).unwrap();
        assert_eq!(actions0, vec![PaddingAction::TargetSize(30)]);
        let actions1 = custom.generate_actions(1, &mut rng).unwrap();
        assert_eq!(
            actions1,
            vec![
                PaddingAction::TargetSize(100),
                PaddingAction::CheckMark,
                PaddingAction::TargetSize(200),
            ]
        );
        assert!(custom.generate_actions(2, &mut rng).is_none());

        // Apply padding: 40 bytes of data with TargetSize(100), CheckMark, TargetSize(200).
        // Should emit 40 bytes data + 60 bytes waste frame, then stop at CheckMark.
        let data = vec![0xABu8; 40];
        let chunks = apply_padding(&data, &actions1);
        assert_eq!(chunks.len(), 2);
        assert!(!chunks[0].0);
        assert_eq!(chunks[0].1.len(), 40);
        assert!(chunks[1].0);
        assert_eq!(chunks[1].1.len(), 60);
        assert_eq!(chunks[1].1[0], CMD_WASTE);

        // Invalid range start > end
        assert!(PaddingScheme::parse_str("stop=1\n0=500-100\n").is_err());
    }

    #[tokio::test]
    async fn frame_roundtrip_all_commands() {
        assert_eq!(CMD_HEART_REQUEST, 8);
        assert_eq!(CMD_HEART_RESPONSE, 9);
        assert_eq!(CMD_SERVER_SETTINGS, 10);
        assert_eq!(
            FrameCommand::from_u8(8).unwrap(),
            FrameCommand::HeartRequest
        );
        assert_eq!(
            FrameCommand::from_u8(9).unwrap(),
            FrameCommand::HeartResponse
        );
        assert_eq!(
            FrameCommand::from_u8(10).unwrap(),
            FrameCommand::ServerSettings
        );
        assert!(FrameCommand::from_u8(11).is_err());

        let frames = vec![
            Frame::waste(12),
            Frame::syn(1, b"\x01\x7f\x00\x00\x01\x01\xbb".as_slice()),
            Frame::psh(1, b"hello world".as_slice()),
            Frame::fin(1),
            Frame::settings(&[("v", "2"), ("client", "xrust")]),
            Frame::alert("test alert"),
            Frame::update_padding_scheme(&PaddingScheme::default_scheme()),
            Frame::syn_ack(1, None),
            Frame::heart_request(),
            Frame::heart_response(),
            Frame::server_settings(&[("v", "2")]),
        ];

        let mut wire = Vec::new();
        for f in &frames {
            f.write_to(&mut wire).await.unwrap();
        }

        let mut cursor = io::Cursor::new(wire);
        for expected in &frames {
            let decoded = Frame::read_from(&mut cursor).await.unwrap().unwrap();
            assert_eq!(&decoded, expected);
        }
        assert!(Frame::read_from(&mut cursor).await.unwrap().is_none());
    }

    #[test]
    fn socks_addr_encode_decode_roundtrip() {
        let targets = vec![
            Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                port: 443,
            },
            Target {
                host: Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                port: 8443,
            },
            Target {
                host: Host::Name("example.com".into()),
                port: 80,
            },
        ];

        for target in targets {
            let encoded = encode_socks_addr(&target).unwrap();
            let (decoded, consumed) = decode_socks_addr(&encoded).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(consumed, encoded.len());
        }
    }

    #[tokio::test]
    async fn roundtrip_stream_mux_over_duplex() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let inbound = AnyTlsInbound::new(AnyTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![AnyTlsUser {
                name: "tester".into(),
                password: "mux-password".into(),
            }],
            padding_scheme: vec!["stop=2".into(), "0=30-30".into(), "1=64-128".into()],
        })
        .unwrap();

        let server_task = tokio::spawn(async move {
            let (user_name, session) = inbound.accept(server_io).await.unwrap();
            assert_eq!(user_name, "tester");
            let mut accept_rx = session.take_accept_rx().unwrap();

            // Echo two concurrent streams.
            for _ in 0..2 {
                let (target, mut stream) = accept_rx.recv().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap();
                    let mut reply = format!("{}:", target.port).into_bytes();
                    reply.extend_from_slice(&buf[..n]);
                    stream.write_all(&reply).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
            // Keep session alive until client closes.
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let pool = AnyTlsClientPool::new(AnyTlsOutboundConfig {
            server: "127.0.0.1".into(),
            port: 443,
            password: "mux-password".into(),
            idle_session_check_interval: 30,
            idle_session_timeout: 30,
            min_idle_session: 1,
        });

        let mut client_io_opt = Some(client_io);

        let target1 = Target {
            host: Host::Name("one.example.com".into()),
            port: 8080,
        };
        let mut s1 = pool
            .open_stream(&target1, || {
                let io = client_io_opt.take().unwrap();
                async move { Ok(io) }
            })
            .await
            .unwrap();

        // Second stream should reuse the pooled session without calling dial.
        let target2 = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            port: 9090,
        };
        let mut s2 = pool
            .open_stream(&target2, || async move {
                Err::<tokio::io::DuplexStream, _>(anyhow::anyhow!("should reuse pooled session"))
            })
            .await
            .unwrap();

        assert_eq!(pool.pool_size(), 1);

        s1.write_all(b"ping-1").await.unwrap();
        s2.write_all(b"ping-2").await.unwrap();

        let mut out1 = Vec::new();
        s1.read_to_end(&mut out1).await.unwrap();
        assert_eq!(out1, b"8080:ping-1");

        let mut out2 = Vec::new();
        s2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"9090:ping-2");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn bulk_transfer_backpressure_and_encode_into() {
        fn assert_send_unpin<T: Send + Unpin + 'static>() {}
        assert_send_unpin::<AnyTlsStream>();

        let frame = Frame::psh(7, b"batch-test".as_slice());
        let mut encoded = Vec::new();
        frame.encode_into(&mut encoded);
        assert_eq!(encoded, frame.encode());

        // Small duplex buffer forces writer channel backpressure (slow-path reserve_owned).
        let (client_io, server_io) = tokio::io::duplex(8 * 1024);
        let inbound = AnyTlsInbound::new(AnyTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![AnyTlsUser {
                name: "bulk".into(),
                password: "bulk-password".into(),
            }],
            padding_scheme: vec!["stop=2".into(), "0=30-30".into(), "1=64-128".into()],
        })
        .unwrap();

        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let server_task = tokio::spawn(async move {
            let (_user, session) = inbound.accept(server_io).await.unwrap();
            let mut accept_rx = session.take_accept_rx().unwrap();
            let (_target, mut stream) = accept_rx.recv().await.unwrap();
            let mut received = Vec::with_capacity(expected.len());
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
        });

        let pool = AnyTlsClientPool::new(AnyTlsOutboundConfig {
            server: "127.0.0.1".into(),
            port: 443,
            password: "bulk-password".into(),
            idle_session_check_interval: 30,
            idle_session_timeout: 30,
            min_idle_session: 1,
        });
        let mut client_io_opt = Some(client_io);
        let target = Target {
            host: Host::Name("bulk.example.com".into()),
            port: 443,
        };
        let mut stream = pool
            .open_stream(&target, || {
                let io = client_io_opt.take().unwrap();
                async move { Ok(io) }
            })
            .await
            .unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn auth_header_stack_drain_handles_zero_and_large_padding() {
        let users = vec![AnyTlsUser {
            name: "alice".into(),
            password: "pad-password".into(),
        }];

        // Zero padding.
        let zero = encode_auth_header("pad-password", 0);
        let mut cursor = io::Cursor::new(zero);
        assert_eq!(
            read_and_verify_auth(&mut cursor, &users)
                .await
                .unwrap()
                .name,
            "alice"
        );

        // Large padding (> 1024-byte stack chunk) exercises the multi-chunk loop.
        let large = encode_auth_header("pad-password", 4096);
        assert_eq!(large.len(), 34 + 4096);
        let mut cursor = io::Cursor::new(large);
        assert_eq!(
            read_and_verify_auth(&mut cursor, &users)
                .await
                .unwrap()
                .name,
            "alice"
        );

        // Truncated padding fails cleanly.
        let mut truncated = encode_auth_header("pad-password", 2048);
        truncated.truncate(34 + 1500);
        let mut cursor = io::Cursor::new(truncated);
        assert!(read_and_verify_auth(&mut cursor, &users).await.is_err());
    }

    #[tokio::test]
    async fn stream_drop_cleans_session_streams_without_peer_fin() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let client_session =
            AnyTlsSession::new_client(client_io, Arc::new(PaddingScheme::default_scheme()));
        let server_session =
            AnyTlsSession::new_server(server_io, Arc::new(PaddingScheme::default_scheme()));
        let mut accept_rx = server_session.take_accept_rx().unwrap();

        let target = Target {
            host: Host::Name("drop-test.example".into()),
            port: 443,
        };
        let stream = client_session.open_stream(&target).await.unwrap();
        let (_t, _server_stream) = accept_rx.recv().await.unwrap();
        assert_eq!(client_session.active_streams(), 1);

        // Dropping client stream must remove its entry immediately even before
        // any peer FIN arrives.
        drop(stream);
        assert_eq!(client_session.active_streams(), 0);
    }

    #[tokio::test]
    async fn open_stream_v1_no_syn_ack_leak_and_v2_cancellation_cleans_maps() {
        // v1 peer (default before ServerSettings(v>=2)): open_stream must never
        // block for SYNACK or insert into syn_acks.
        let (client_io, _server_io) = tokio::io::duplex(16 * 1024);
        let v1_session =
            AnyTlsSession::new_client(client_io, Arc::new(PaddingScheme::default_scheme()));
        let target = Target {
            host: Host::Name("v1.example".into()),
            port: 80,
        };
        let stream = v1_session.open_stream(&target).await.unwrap();
        assert!(v1_session.shared.syn_acks.lock().unwrap().is_empty());
        assert_eq!(v1_session.active_streams(), 1);
        drop(stream);
        assert_eq!(v1_session.active_streams(), 0);

        // v2 peer that never replies with SYNACK: cancelling open_stream must
        // clean both `streams` and `syn_acks` and send CMD_FIN on the wire.
        let (client_io2, mut silent_server_io) = tokio::io::duplex(16 * 1024);
        let v2_session = AnyTlsSession::new_client(
            client_io2,
            Arc::new(PaddingScheme::parse_str("stop=0").unwrap()),
        );
        v2_session.shared.peer_version.store(2, Ordering::Release);
        let res =
            tokio::time::timeout(Duration::from_millis(25), v2_session.open_stream(&target)).await;
        assert!(
            res.is_err(),
            "open_stream should time out waiting for SYNACK"
        );
        assert_eq!(v2_session.active_streams(), 0);
        assert!(v2_session.shared.syn_acks.lock().unwrap().is_empty());

        // Peer must receive CMD_SYN followed by CMD_FIN from PendingStreamGuard::drop.
        let f1 = tokio::time::timeout(
            Duration::from_secs(1),
            Frame::read_from(&mut silent_server_io),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(f1.cmd, FrameCommand::Syn);
        assert_eq!(f1.stream_id, 1);

        let f2 = tokio::time::timeout(
            Duration::from_secs(1),
            Frame::read_from(&mut silent_server_io),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(f2.cmd, FrameCommand::Fin);
        assert_eq!(f2.stream_id, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn pool_reaper_evicts_idle_sessions_and_single_flight_dials() {
        let pool = Arc::new(AnyTlsClientPool::new(AnyTlsOutboundConfig {
            server: "127.0.0.1".into(),
            port: 443,
            password: "pool-password".into(),
            idle_session_check_interval: 5,
            idle_session_timeout: 10,
            min_idle_session: 0,
        }));

        let dial_count = Arc::new(AtomicU32::new(0));
        let peer_holders = Arc::new(Mutex::new(Vec::new()));
        let barrier = Arc::new(tokio::sync::Barrier::new(4));

        // Concurrent cold-start callers should coalesce into a single dial.
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&pool);
            let count = Arc::clone(&dial_count);
            let peers = Arc::clone(&peer_holders);
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                p.acquire_or_dial(|| async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
                    peers.lock().unwrap().push(server_io);
                    Ok(client_io)
                })
                .await
                .unwrap()
            }));
        }

        let mut sessions = Vec::with_capacity(4);
        for task in tasks {
            sessions.push(task.await.unwrap());
        }
        assert_eq!(dial_count.load(Ordering::Relaxed), 1);
        for s in &sessions[1..] {
            assert!(Arc::ptr_eq(&sessions[0], s));
        }
        drop(sessions);
        assert_eq!(pool.pool_size(), 1);
        assert!(pool.inner.reaper_running.load(Ordering::Acquire));

        // Advance past idle_session_timeout + reaper tick without calling cleanup_idle().
        tokio::time::sleep(Duration::from_secs(16)).await;
        tokio::task::yield_now().await;
        assert_eq!(pool.pool_size(), 0);
        assert!(!pool.inner.reaper_running.load(Ordering::Acquire));

        // Keep peer halves alive until the end so the session wasn't closed by EOF.
        drop(peer_holders);
    }

    #[tokio::test]
    async fn zero_length_psh_does_not_cause_spurious_eof_and_drains_multi_chunks() {
        // 1. Direct `AnyTlsStream::poll_read`: empty chunks must never return 0 (EOF),
        //    and multiple ready chunks must coalesce into a single read().
        let (read_tx, read_rx) = mpsc::channel(16);
        let (write_tx, _write_rx) = mpsc::channel(16);
        let shared = Arc::new(SessionShared::new(
            Arc::new(PaddingScheme::default_scheme()),
        ));
        let mut direct = AnyTlsStream::new(1, read_rx, write_tx, shared, Arc::new(OnceLock::new()));

        read_tx.send(Bytes::new()).await.unwrap();
        read_tx.send(Bytes::new()).await.unwrap();
        read_tx.send(Bytes::from_static(b"hello-")).await.unwrap();
        read_tx.send(Bytes::new()).await.unwrap();
        read_tx.send(Bytes::from_static(b"world")).await.unwrap();
        drop(read_tx);

        let mut buf = [0u8; 64];
        let n = direct.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-world");
        // Subsequent read after channel closes returns true EOF (0).
        let eof = direct.read(&mut buf).await.unwrap();
        assert_eq!(eof, 0);

        // 2. Wire-level 0-length `CMD_PSH` frame followed by non-empty `CMD_PSH`
        //    over a live `AnyTlsSession`.
        let (mut client_wire, server_io) = tokio::io::duplex(16 * 1024);
        let server_session =
            AnyTlsSession::new_server(server_io, Arc::new(PaddingScheme::default_scheme()));
        let mut accept_rx = server_session.take_accept_rx().unwrap();

        let target = Target {
            host: Host::Name("zero-psh.example".into()),
            port: 443,
        };
        let syn_payload = encode_socks_addr(&target).unwrap();
        Frame::syn(1, syn_payload)
            .write_to(&mut client_wire)
            .await
            .unwrap();
        Frame::psh(1, Bytes::new())
            .write_to(&mut client_wire)
            .await
            .unwrap();
        Frame::psh(1, Bytes::from_static(b"after-empty-psh"))
            .write_to(&mut client_wire)
            .await
            .unwrap();
        Frame::fin(1).write_to(&mut client_wire).await.unwrap();
        client_wire.flush().await.unwrap();

        let (_target, mut stream) = accept_rx.recv().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"after-empty-psh");
    }

    #[tokio::test]
    async fn full_duplex_multiplexed_vectored_write_and_4way_mru() {
        // Small duplex buffer verifies the single-task driver never deadlocks
        // when multiple streams read and write concurrently in both directions.
        let (client_io, server_io) = tokio::io::duplex(4 * 1024);
        let padding = Arc::new(PaddingScheme::default_scheme());
        let client = Arc::new(AnyTlsSession::new_client(client_io, Arc::clone(&padding)));
        let server = AnyTlsSession::new_server(server_io, padding);
        let mut accept_rx = server.take_accept_rx().unwrap();

        let server_task = tokio::spawn(async move {
            let mut handlers = Vec::new();
            for _ in 0..4 {
                let (_target, mut stream) = accept_rx.recv().await.unwrap();
                handlers.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    loop {
                        let n = stream.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        stream.write_all(&buf[..n]).await.unwrap();
                    }
                    stream.shutdown().await.unwrap();
                }));
            }
            for h in handlers {
                h.await.unwrap();
            }
            drop(server);
        });

        let mut client_tasks = Vec::new();
        for idx in 0..4u8 {
            let c = Arc::clone(&client);
            client_tasks.push(tokio::spawn(async move {
                let target = Target {
                    host: Host::Name(format!("s{idx}.example.test")),
                    port: 443,
                };
                let mut stream = c.open_stream(&target).await.unwrap();
                assert!(stream.is_write_vectored());

                // Exercise `poll_write_vectored` coalescing multiple IoSlices into one frame.
                let part_a = vec![idx.wrapping_add(1); 12_000];
                let part_b = vec![idx.wrapping_add(11); 24_000];
                let mut expected = Vec::with_capacity(part_a.len() + part_b.len());
                expected.extend_from_slice(&part_a);
                expected.extend_from_slice(&part_b);

                let mut written = 0usize;
                while written < expected.len() {
                    let (s1, s2) = if written < part_a.len() {
                        (&part_a[written..], &part_b[..])
                    } else {
                        (&[][..], &part_b[written - part_a.len()..])
                    };
                    let bufs = [io::IoSlice::new(s1), io::IoSlice::new(s2)];
                    let n = stream.write_vectored(&bufs).await.unwrap();
                    assert!(n > 0);
                    written += n;
                }
                stream.shutdown().await.unwrap();

                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, expected);
            }));
        }

        for t in client_tasks {
            t.await.unwrap();
        }
        assert_eq!(client.active_streams(), 0);
        drop(client);
        server_task.await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Regression tests for C6, C7, H3, H4, M8, M12
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn c6_heartbeat_wire_ids_and_bidirectional_roundtrip() {
        let no_pad = Arc::new(PaddingScheme::parse_str("stop=0").unwrap());

        // 1. Client -> Server: CMD_HEART_REQUEST (8) replies with CMD_HEART_RESPONSE (9).
        let (mut client_wire, server_io) = tokio::io::duplex(16 * 1024);
        let server = AnyTlsSession::new_server(server_io, Arc::clone(&no_pad));

        client_wire
            .write_all(&[CMD_HEART_REQUEST, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        client_wire.flush().await.unwrap();

        let mut resp = [0u8; FRAME_HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(1), client_wire.read_exact(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp, [CMD_HEART_RESPONSE, 0, 0, 0, 0, 0, 0]);

        // Server handles HeartResponse cleanly without closing the session.
        client_wire
            .write_all(&[CMD_HEART_RESPONSE, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        client_wire.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!server.is_closed());
        drop(server);

        // 2. Server -> Client: CMD_HEART_REQUEST (8) replies with CMD_HEART_RESPONSE (9).
        let (client_io, mut server_wire) = tokio::io::duplex(16 * 1024);
        let client = AnyTlsSession::new_client(client_io, Arc::clone(&no_pad));

        server_wire
            .write_all(&[CMD_HEART_REQUEST, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        server_wire.flush().await.unwrap();

        let mut resp2 = [0u8; FRAME_HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(1), server_wire.read_exact(&mut resp2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp2, [CMD_HEART_RESPONSE, 0, 0, 0, 0, 0, 0]);

        // Client send_heartbeat() emits CMD_HEART_REQUEST (8) and handles HeartResponse (9).
        client.send_heartbeat().await.unwrap();
        let mut req = [0u8; FRAME_HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(1), server_wire.read_exact(&mut req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req, [CMD_HEART_REQUEST, 0, 0, 0, 0, 0, 0]);

        server_wire
            .write_all(&[CMD_HEART_RESPONSE, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        server_wire.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!client.is_closed());
    }

    #[test]
    fn c7_fast_rng_range_inclusive_full_usize_and_padding_bounds() {
        let mut rng = FastRng::from_seed(42);
        // Must never overflow or divide by zero for (0, usize::MAX).
        for _ in 0..16 {
            let _ = rng.range_inclusive(0, usize::MAX);
        }
        assert_eq!(rng.range_inclusive(7, 7), 7);
        assert_eq!(rng.range_inclusive(10, 5), 10);
        let v = rng.range_inclusive(usize::MAX - 1, usize::MAX);
        assert!(v == usize::MAX - 1 || v == usize::MAX);

        // Excessive `hi` in range and exact value must be rejected.
        let too_large = MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN + 1;
        assert!(PaddingScheme::parse_str(&format!("stop=1\n0=0-{too_large}\n")).is_err());
        assert!(PaddingScheme::parse_str(&format!("stop=1\n0={too_large}\n")).is_err());
        // Exact boundary `MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN` is allowed.
        let max_ok = MAX_FRAME_PAYLOAD + FRAME_HEADER_LEN;
        assert!(PaddingScheme::parse_str(&format!("stop=1\n0=0-{max_ok}\n")).is_ok());

        // Excessive `stop` (> 64) explicit and inferred must be rejected.
        assert!(PaddingScheme::parse_str("stop=65\n0=10-20\n").is_err());
        assert!(PaddingScheme::parse_str("64=10-20\n").is_err());
        assert!(PaddingScheme::parse_str("stop=64\n0=10-20\n").is_ok());

        // Excessive rule count (> 64) must be rejected.
        let mut too_many_rules = String::from("stop=64\n");
        for i in 0..65 {
            too_many_rules.push_str(&format!("{i}=10-20\n"));
        }
        assert!(PaddingScheme::parse_str(&too_many_rules).is_err());

        // Boundary 64 rules is accepted.
        let mut ok_rules = String::from("stop=64\n");
        for i in 0..64 {
            ok_rules.push_str(&format!("{i}=10-20\n"));
        }
        assert!(PaddingScheme::parse_str(&ok_rules).is_ok());

        // Excessive elements per rule (> 64) must be rejected.
        let too_many_elems = format!("stop=1\n0={}\n", vec!["10-20"; 65].join(","));
        assert!(PaddingScheme::parse_str(&too_many_elems).is_err());
        let ok_elems = format!("stop=1\n0={}\n", vec!["10-20"; 64].join(","));
        assert!(PaddingScheme::parse_str(&ok_elems).is_ok());
    }

    #[tokio::test]
    async fn c7_server_ignores_client_update_padding_scheme() {
        let initial = Arc::new(PaddingScheme::parse_str("stop=2\n0=30-30\n1=64-128\n").unwrap());
        let (mut client_wire, server_io) = tokio::io::duplex(16 * 1024);
        let server = AnyTlsSession::new_server(server_io, Arc::clone(&initial));

        let attacker_scheme = PaddingScheme::parse_str("stop=64\n0=1000-2000\n").unwrap();
        Frame::update_padding_scheme(&attacker_scheme)
            .write_to(&mut client_wire)
            .await
            .unwrap();
        // Follow with a HeartRequest to synchronize until server has processed the preceding frame.
        Frame::heart_request()
            .write_to(&mut client_wire)
            .await
            .unwrap();
        client_wire.flush().await.unwrap();

        let reply =
            tokio::time::timeout(Duration::from_secs(1), Frame::read_from(&mut client_wire))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(reply.cmd, FrameCommand::HeartResponse);
        assert_eq!(server.padding_scheme().as_ref(), initial.as_ref());
    }

    #[tokio::test]
    async fn h3_ctrl_out_bounded_under_flood_and_resumes_on_drain() {
        // 1. Direct driver test: stalled writer with 1,000 queued HeartRequest frames
        //    must pause read polling at MAX_CTRL_OUT without unbounded growth, then
        //    drain all responses cleanly once writes unblock.
        struct GatedTransport {
            in_buf: VecDeque<u8>,
            out_buf: Vec<u8>,
            write_open: bool,
        }

        impl AsyncRead for GatedTransport {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.in_buf.is_empty() {
                    return Poll::Pending;
                }
                let n = self.in_buf.len().min(buf.remaining());
                for _ in 0..n {
                    buf.put_slice(&[self.in_buf.pop_front().unwrap()]);
                }
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for GatedTransport {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if !self.write_open {
                    return Poll::Pending;
                }
                self.out_buf.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                if !self.write_open {
                    return Poll::Pending;
                }
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let total_reqs = 1000usize;
        let mut in_buf = VecDeque::with_capacity(total_reqs * FRAME_HEADER_LEN);
        for _ in 0..total_reqs {
            in_buf.extend([CMD_HEART_REQUEST, 0, 0, 0, 0, 0, 0]);
        }

        let (write_tx, write_rx) = mpsc::channel(WRITER_CHANNEL_CAP);
        let shared = Arc::new(SessionShared::new(Arc::new(
            PaddingScheme::parse_str("stop=0").unwrap(),
        )));
        let mut driver = AnyTlsDriver {
            transport: GatedTransport {
                in_buf,
                out_buf: Vec::new(),
                write_open: false,
            },
            is_client: false,
            shared,
            write_tx_weak: write_tx.downgrade(),
            write_rx,
            write_rx_closed: false,
            pkt_index: 0,
            padding_done: true,
            rng: FastRng::from_seed(1),
            ctrl_out: VecDeque::new(),
            padded_out: VecDeque::new(),
            batch: Vec::with_capacity(WRITER_BATCH_IOV),
            batch_idx: 0,
            batch_off: 0,
            fallback_buf: Vec::new(),
            fallback_off: 0,
            need_flush: false,
            shutting_down: false,
            read_buf: BytesMut::with_capacity(READER_BUF_CAP),
            mru: [None, None, None, None],
            pending_psh: None,
            accept_tx: None,
            pending_accept: None,
        };

        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);

        // Poll repeatedly while writes are stalled: ctrl_out must never exceed MAX_CTRL_OUT.
        for _ in 0..32 {
            assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
            assert!(
                driver.ctrl_out.len() <= MAX_CTRL_OUT,
                "ctrl_out grew beyond MAX_CTRL_OUT: {}",
                driver.ctrl_out.len()
            );
        }
        assert_eq!(driver.ctrl_out.len(), MAX_CTRL_OUT);

        // Unblock writes and poll until all 1,000 responses drain.
        driver.transport.write_open = true;
        for _ in 0..64 {
            assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
            if driver.transport.out_buf.len() == total_reqs * FRAME_HEADER_LEN {
                break;
            }
        }
        assert_eq!(
            driver.transport.out_buf.len(),
            total_reqs * FRAME_HEADER_LEN
        );
        assert!(driver.ctrl_out.is_empty());
        assert!(driver.transport.in_buf.is_empty());

        // 2. End-to-end duplex test: flood with tiny duplex buffer while peer
        //    doesn't read (backpressures writer), then drain concurrently without deadlock.
        let (client_wire, server_io) = tokio::io::duplex(256);
        let _server = AnyTlsSession::new_server(
            server_io,
            Arc::new(PaddingScheme::parse_str("stop=0").unwrap()),
        );
        let (mut cr, mut cw) = tokio::io::split(client_wire);

        let flood_count = 600usize;
        let mut payload = Vec::with_capacity(flood_count * FRAME_HEADER_LEN);
        for _ in 0..flood_count {
            payload.extend_from_slice(&[CMD_HEART_REQUEST, 0, 0, 0, 0, 0, 0]);
        }

        // Start flooding without reading: must stall once server pauses reads on MAX_CTRL_OUT.
        let write_task = tokio::spawn(async move {
            cw.write_all(&payload).await.unwrap();
            cw.flush().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !write_task.is_finished(),
            "flood writer should block once server pauses reads on MAX_CTRL_OUT"
        );

        // Once client drains responses, both reader and writer finish cleanly with zero deadlock.
        let mut received = vec![0u8; flood_count * FRAME_HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(5), async {
            cr.read_exact(&mut received).await.unwrap();
            write_task.await.unwrap();
        })
        .await
        .expect("draining ctrl_out must wake driver and complete without deadlock");
        for chunk in received.chunks_exact(FRAME_HEADER_LEN) {
            assert_eq!(chunk, &[CMD_HEART_RESPONSE, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[tokio::test]
    async fn h4_v1_client_server_no_server_settings_or_synack_and_downgrade_unblocks() {
        let no_pad = Arc::new(PaddingScheme::parse_str("stop=0").unwrap());

        // 1. v1 client with explicit v=1 AND with missing v: server must NOT send
        //    CMD_SERVER_SETTINGS and must NOT send CMD_SYNACK.
        for settings_frame in [
            Frame::settings(&[("v", "1"), ("padding-md5", no_pad.md5_hex_str())]),
            Frame::settings(&[("padding-md5", no_pad.md5_hex_str())]),
        ] {
            let (mut client_wire, server_io) = tokio::io::duplex(16 * 1024);
            let server = AnyTlsSession::new_server(server_io, Arc::clone(&no_pad));
            let mut accept_rx = server.take_accept_rx().unwrap();

            settings_frame.write_to(&mut client_wire).await.unwrap();
            let target = Target {
                host: Host::Name("v1-client.example".into()),
                port: 443,
            };
            Frame::syn(1, encode_socks_addr(&target).unwrap())
                .write_to(&mut client_wire)
                .await
                .unwrap();
            // Send a HeartRequest after SYN so we know server processed both Settings and Syn.
            Frame::heart_request()
                .write_to(&mut client_wire)
                .await
                .unwrap();
            client_wire.flush().await.unwrap();

            let (accepted_target, _server_stream) =
                tokio::time::timeout(Duration::from_secs(1), accept_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(accepted_target, target);

            // The ONLY frame server should emit is HeartResponse (no ServerSettings, no SynAck).
            let frame =
                tokio::time::timeout(Duration::from_secs(1), Frame::read_from(&mut client_wire))
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
            assert_eq!(
                frame.cmd,
                FrameCommand::HeartResponse,
                "v1 server must not send ServerSettings or SynAck before HeartResponse"
            );
        }

        // 2. Client talking to v1 server that never sends ServerSettings/SynAck:
        //    open_stream succeeds without deadlocking.
        let (client_io, mut v1_server_wire) = tokio::io::duplex(16 * 1024);
        let client = AnyTlsSession::new_client(client_io, Arc::clone(&no_pad));
        client.send_client_settings().await.unwrap();

        let target = Target {
            host: Host::Name("v1-server.example".into()),
            port: 80,
        };
        let mut s = tokio::time::timeout(Duration::from_secs(1), client.open_stream(&target))
            .await
            .expect("open_stream must not deadlock against v1 server")
            .unwrap();
        s.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();

        let f_settings = Frame::read_from(&mut v1_server_wire)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f_settings.cmd, FrameCommand::Settings);
        let f_syn = Frame::read_from(&mut v1_server_wire)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f_syn.cmd, FrameCommand::Syn);
        let f_psh = Frame::read_from(&mut v1_server_wire)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f_psh.cmd, FrameCommand::Psh);
        assert_eq!(f_psh.payload.as_ref(), b"GET / HTTP/1.0\r\n\r\n");

        // 3. Client awaiting SYNACK on v2 receives ServerSettings(v=1):
        //    in-flight open_stream resolves cleanly without deadlocking.
        let (client_io2, mut server_wire2) = tokio::io::duplex(16 * 1024);
        let client2 = Arc::new(AnyTlsSession::new_client(client_io2, Arc::clone(&no_pad)));

        // First negotiate v2 so open_stream awaits SYNACK.
        Frame::server_settings(&[("v", "2")])
            .write_to(&mut server_wire2)
            .await
            .unwrap();
        server_wire2.flush().await.unwrap();
        // Synchronize via HeartRequest -> HeartResponse so client2 has applied ServerSettings(v=2).
        Frame::heart_request()
            .write_to(&mut server_wire2)
            .await
            .unwrap();
        server_wire2.flush().await.unwrap();
        let hr = Frame::read_from(&mut server_wire2).await.unwrap().unwrap();
        assert_eq!(hr.cmd, FrameCommand::HeartResponse);
        assert_eq!(client2.shared.peer_version.load(Ordering::Acquire), 2);

        let c2 = Arc::clone(&client2);
        let t2 = target.clone();
        let open_task = tokio::spawn(async move { c2.open_stream(&t2).await });

        // Wait for SYN on the wire (proving open_stream is now awaiting syn_ack).
        let syn = tokio::time::timeout(Duration::from_secs(1), Frame::read_from(&mut server_wire2))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(syn.cmd, FrameCommand::Syn);

        // Downgrade to v1 mid-flight without sending SYNACK.
        Frame::server_settings(&[("v", "1")])
            .write_to(&mut server_wire2)
            .await
            .unwrap();
        server_wire2.flush().await.unwrap();

        let stream = tokio::time::timeout(Duration::from_secs(1), open_task)
            .await
            .expect("open_stream must unblock on mid-flight ServerSettings(v=1)")
            .unwrap()
            .unwrap();
        assert_eq!(stream.stream_id(), syn.stream_id);
        assert!(client2.shared.syn_acks.lock().unwrap().is_empty());

        // 4. v2 SYNACK error propagation still works when negotiated v2.
        Frame::server_settings(&[("v", "2")])
            .write_to(&mut server_wire2)
            .await
            .unwrap();
        Frame::heart_request()
            .write_to(&mut server_wire2)
            .await
            .unwrap();
        server_wire2.flush().await.unwrap();
        let hr2 = Frame::read_from(&mut server_wire2).await.unwrap().unwrap();
        assert_eq!(hr2.cmd, FrameCommand::HeartResponse);

        let c2_err = Arc::clone(&client2);
        let t2_err = target.clone();
        let err_task = tokio::spawn(async move { c2_err.open_stream(&t2_err).await });
        let syn_err = Frame::read_from(&mut server_wire2).await.unwrap().unwrap();
        assert_eq!(syn_err.cmd, FrameCommand::Syn);
        Frame::syn_ack(syn_err.stream_id, Some("connection refused"))
            .write_to(&mut server_wire2)
            .await
            .unwrap();
        server_wire2.flush().await.unwrap();
        let err = err_task
            .await
            .unwrap()
            .err()
            .expect("expected SYNACK error");
        assert!(err.to_string().contains("connection refused"));
    }

    #[tokio::test]
    async fn m8_update_padding_scheme_resumes_padding_after_padding_done() {
        let initial = Arc::new(PaddingScheme::parse_str("stop=1\n0=40-40\n").unwrap());
        let (client_io, mut server_wire) = tokio::io::duplex(16 * 1024);
        let client = AnyTlsSession::new_client(client_io, initial);

        // Packet 0: padded to 40 bytes (7-byte HeartRequest + 33-byte CMD_WASTE),
        // which advances pkt_index to 1 and sets padding_done = true.
        client.send_heartbeat().await.unwrap();
        let f0 = Frame::read_from(&mut server_wire).await.unwrap().unwrap();
        assert_eq!(f0.cmd, FrameCommand::HeartRequest);
        let w0 = Frame::read_from(&mut server_wire).await.unwrap().unwrap();
        assert_eq!(w0.cmd, FrameCommand::Waste);
        assert_eq!(FRAME_HEADER_LEN + w0.payload.len(), 33);

        // Packet while padding_done == true: emitted with NO waste frame.
        client.send_heartbeat().await.unwrap();
        let f1 = Frame::read_from(&mut server_wire).await.unwrap().unwrap();
        assert_eq!(f1.cmd, FrameCommand::HeartRequest);

        // Server pushes a new scheme with stop=3 and rule for pkt_index=1.
        let updated = PaddingScheme::parse_str("stop=3\n1=120-120\n2=120-120\n").unwrap();
        Frame::update_padding_scheme(&updated)
            .write_to(&mut server_wire)
            .await
            .unwrap();
        // Synchronize via HeartRequest -> HeartResponse so client has applied the update.
        Frame::heart_request()
            .write_to(&mut server_wire)
            .await
            .unwrap();
        server_wire.flush().await.unwrap();

        // Client's HeartResponse itself is packet 1 under the resumed scheme!
        // Read frames until we see both HeartResponse and the resumed CMD_WASTE padding.
        let r1 = tokio::time::timeout(Duration::from_secs(1), Frame::read_from(&mut server_wire))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(r1.cmd, FrameCommand::HeartResponse);
        let w1 = tokio::time::timeout(Duration::from_secs(1), Frame::read_from(&mut server_wire))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(w1.cmd, FrameCommand::Waste);
        assert_eq!(FRAME_HEADER_LEN + w1.payload.len(), 120 - FRAME_HEADER_LEN);
    }

    #[tokio::test]
    async fn m12_syn_zero_duplicate_id_wrap_and_socks_addr_validation() {
        // 1. decode_socks_addr rejects port == 0 for IPv4, IPv6, and Domain,
        //    and lowercases Host::Name.
        let ipv4_port0 = [ATYP_IPV4, 127, 0, 0, 1, 0, 0];
        assert!(decode_socks_addr(&ipv4_port0).is_err());

        let mut ipv6_port0 = vec![ATYP_IPV6];
        ipv6_port0.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6_port0.extend_from_slice(&0u16.to_be_bytes());
        assert!(decode_socks_addr(&ipv6_port0).is_err());

        let mut dom_port0 = vec![ATYP_DOMAIN, 11];
        dom_port0.extend_from_slice(b"Example.COM");
        dom_port0.extend_from_slice(&0u16.to_be_bytes());
        assert!(decode_socks_addr(&dom_port0).is_err());

        let mut mixed_case_dom = vec![ATYP_DOMAIN, 11];
        mixed_case_dom.extend_from_slice(b"ExAmPlE.CoM");
        mixed_case_dom.extend_from_slice(&443u16.to_be_bytes());
        let (decoded, consumed) = decode_socks_addr(&mixed_case_dom).unwrap();
        assert_eq!(consumed, mixed_case_dom.len());
        assert_eq!(
            decoded,
            Target {
                host: Host::Name("example.com".into()),
                port: 443,
            }
        );

        // 2. Server rejects stream_id == 0 and duplicate active stream_id without
        //    corrupting the active stream.
        let no_pad = Arc::new(PaddingScheme::parse_str("stop=0").unwrap());
        let (mut client_wire, server_io) = tokio::io::duplex(16 * 1024);
        let server = AnyTlsSession::new_server(server_io, Arc::clone(&no_pad));
        let mut accept_rx = server.take_accept_rx().unwrap();

        // Negotiate v2 so server sends SYNACK responses we can inspect.
        Frame::settings(&[("v", "2"), ("padding-md5", no_pad.md5_hex_str())])
            .write_to(&mut client_wire)
            .await
            .unwrap();
        client_wire.flush().await.unwrap();
        let ss = Frame::read_from(&mut client_wire).await.unwrap().unwrap();
        assert_eq!(ss.cmd, FrameCommand::ServerSettings);

        let target = Target {
            host: Host::Name("valid.example".into()),
            port: 443,
        };
        let addr_bytes = encode_socks_addr(&target).unwrap();

        // stream_id == 0 must be rejected with SYNACK error and not accepted.
        Frame::syn(0, addr_bytes.clone())
            .write_to(&mut client_wire)
            .await
            .unwrap();
        client_wire.flush().await.unwrap();
        let sa0 = Frame::read_from(&mut client_wire).await.unwrap().unwrap();
        assert_eq!(sa0.cmd, FrameCommand::SynAck);
        assert_eq!(sa0.stream_id, 0);
        assert!(!sa0.payload.is_empty());
        assert_eq!(server.active_streams(), 0);
        assert!(accept_rx.try_recv().is_err());

        // Open legitimate stream 7.
        Frame::syn(7, addr_bytes.clone())
            .write_to(&mut client_wire)
            .await
            .unwrap();
        client_wire.flush().await.unwrap();
        let sa7 = Frame::read_from(&mut client_wire).await.unwrap().unwrap();
        assert_eq!(sa7.cmd, FrameCommand::SynAck);
        assert_eq!(sa7.stream_id, 7);
        assert!(sa7.payload.is_empty());
        let (_t7, mut stream7) = accept_rx.recv().await.unwrap();
        assert_eq!(server.active_streams(), 1);

        // Duplicate SYN for active stream 7 must return SYNACK error and NOT
        // overwrite stream 7 or send FIN.
        Frame::syn(7, addr_bytes)
            .write_to(&mut client_wire)
            .await
            .unwrap();
        Frame::psh(7, Bytes::from_static(b"still-alive"))
            .write_to(&mut client_wire)
            .await
            .unwrap();
        client_wire.flush().await.unwrap();

        let sa7_dup = Frame::read_from(&mut client_wire).await.unwrap().unwrap();
        assert_eq!(sa7_dup.cmd, FrameCommand::SynAck);
        assert_eq!(sa7_dup.stream_id, 7);
        assert!(!sa7_dup.payload.is_empty());
        assert_eq!(server.active_streams(), 1);
        assert!(accept_rx.try_recv().is_err());

        // Original stream 7 still receives subsequent PSH data cleanly.
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(1), stream7.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"still-alive");

        // 3. Client next_stream_id wrap skips 0.
        let (c_io, _s_io) = tokio::io::duplex(4 * 1024);
        let c_sess = AnyTlsSession::new_client(c_io, no_pad);
        c_sess.next_stream_id.store(u32::MAX, Ordering::Relaxed);
        assert_eq!(c_sess.alloc_stream_id(), u32::MAX);
        assert_eq!(c_sess.alloc_stream_id(), 1);
    }

    #[tokio::test]
    async fn h4_pipelined_first_stream_propagates_v2_synack_error_on_read_and_write() {
        let no_pad = Arc::new(PaddingScheme::parse_str("stop=0").unwrap());
        let (client_io, mut server_wire) = tokio::io::duplex(16 * 1024);
        let client = AnyTlsSession::new_client(client_io, Arc::clone(&no_pad));

        // Pipeline send_client_settings + open_stream before ServerSettings(v=2) arrives
        // (mirrors AnyTlsClientPool::acquire_or_dial 0-RTT behavior).
        client.send_client_settings().await.unwrap();
        let target = Target {
            host: Host::Name("unreachable.example".into()),
            port: 443,
        };
        let mut stream = client.open_stream(&target).await.unwrap();

        // Server receives Settings + SYN, then responds with ServerSettings(v=2)
        // and rejects stream 1 with a SYNACK error.
        let f_settings = Frame::read_from(&mut server_wire).await.unwrap().unwrap();
        assert_eq!(f_settings.cmd, FrameCommand::Settings);
        let f_syn = Frame::read_from(&mut server_wire).await.unwrap().unwrap();
        assert_eq!(f_syn.cmd, FrameCommand::Syn);
        assert_eq!(f_syn.stream_id, stream.stream_id());

        Frame::server_settings(&[("v", "2")])
            .write_to(&mut server_wire)
            .await
            .unwrap();
        Frame::syn_ack(f_syn.stream_id, Some("target unreachable"))
            .write_to(&mut server_wire)
            .await
            .unwrap();
        server_wire.flush().await.unwrap();

        // Read must surface the SYNACK error instead of returning clean Ok(0) EOF.
        let mut buf = [0u8; 64];
        let read_err = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .unwrap()
            .expect_err("expected SYNACK error from read, not clean EOF");
        assert!(
            read_err.to_string().contains("target unreachable"),
            "unexpected read error: {read_err}"
        );

        // Write, write_vectored, and flush must all return the SYNACK error and not
        // send further CMD_PSH frames.
        let write_err = stream
            .write(b"should-not-send")
            .await
            .expect_err("expected SYNACK error from write");
        assert!(write_err.to_string().contains("target unreachable"));

        let bufs = [io::IoSlice::new(b"vec-should-not-send")];
        let vec_err = stream
            .write_vectored(&bufs)
            .await
            .expect_err("expected SYNACK error from write_vectored");
        assert!(vec_err.to_string().contains("target unreachable"));

        let flush_err = stream
            .flush()
            .await
            .expect_err("expected SYNACK error from flush");
        assert!(flush_err.to_string().contains("target unreachable"));

        // Verify no CMD_PSH frame was transmitted on the wire.
        Frame::heart_request()
            .write_to(&mut server_wire)
            .await
            .unwrap();
        server_wire.flush().await.unwrap();
        let next_frame =
            tokio::time::timeout(Duration::from_secs(1), Frame::read_from(&mut server_wire))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(
            next_frame.cmd,
            FrameCommand::HeartResponse,
            "stream must not send CMD_PSH after SYNACK error"
        );
    }
}
