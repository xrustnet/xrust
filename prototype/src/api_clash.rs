//! Optional Clash / sing-box compatible REST + WebSocket API for `xrust`.
//!
//! Switchable via a single config string (`ApiMode`), defaulting to Xray gRPC
//! (`ApiMode::XrayGrpc`) so existing Xray/Remnawave deployments remain unchanged.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    AUTHORIZATION, CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue, ORIGIN, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_KEY, UPGRADE,
};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha1::{Digest as _, Sha1};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_util::sync::CancellationToken;

use crate::metrics::{MetricsRegistry, resident_memory_bytes};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_BODY_BYTES: usize = 1024 * 1024;
const LOG_CHANNEL_CAPACITY: usize = 256;
const MAX_CLASH_CONNECTIONS: usize = 128;
const CLASH_BYTE_SHARDS: usize = 32;
const CONNECTION_SHARDS: usize = 16;
const MEMORY_CACHE_TTL_MS: u64 = 500;

/// Cache-line-padded wrapper (128 bytes) to prevent false sharing and
/// adjacent-line prefetcher contention across hot atomics and sharded locks.
#[repr(align(128))]
struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    #[inline]
    const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

type ConnShard = CachePadded<RwLock<HashMap<u64, TrackedConnection>>>;

/// Per-thread striped `[upload, download]` byte counters isolated on 128-byte boundaries
/// to prevent cache-line bouncing and adjacent-line prefetcher false sharing.
#[repr(align(128))]
#[derive(Default)]
struct ClashByteShard([AtomicU64; 2]);

static NEXT_CLASH_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static CLASH_SHARD: usize =
        NEXT_CLASH_SHARD.fetch_add(1, Ordering::Relaxed) & (CLASH_BYTE_SHARDS - 1);
}

#[inline]
fn current_clash_shard() -> usize {
    CLASH_SHARD.with(|&s| s)
}

#[inline]
fn connection_shard(id: u64) -> usize {
    (id as usize) & (CONNECTION_SHARDS - 1)
}

/// Lock-free fast-path gate indicating whether the Clash API is currently active.
/// Checked with `Ordering::Relaxed` on every TCP/UDP connection so disabled
/// deployments never acquire the global `CLASH_API` `RwLock`.
static CLASH_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Returns `true` if the Clash API is currently active.
#[inline]
pub fn is_clash_active() -> bool {
    CLASH_ACTIVE.load(Ordering::Relaxed)
}

/// Updates the global Clash API active flag.
#[inline]
pub(crate) fn set_clash_active(active: bool) {
    CLASH_ACTIVE.store(active, Ordering::Release);
}

/// Selects which management API server(s) `xrust` exposes.
///
/// Defaults to [`ApiMode::XrayGrpc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApiMode {
    /// Standard Xray-core gRPC API (default).
    #[default]
    XrayGrpc,
    /// Clash / sing-box compatible HTTP REST + WebSocket API.
    ClashRest,
    /// Run both Xray gRPC and Clash REST/WS APIs concurrently.
    Both,
}

impl ApiMode {
    pub fn enable_xray_grpc(self) -> bool {
        matches!(self, Self::XrayGrpc | Self::Both)
    }

    pub fn enable_clash_rest(self) -> bool {
        matches!(self, Self::ClashRest | Self::Both)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::XrayGrpc => "xray",
            Self::ClashRest => "clash",
            Self::Both => "both",
        }
    }
}

impl fmt::Display for ApiMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "xray" | "grpc" | "xray-grpc" | "xray_grpc" => Ok(Self::XrayGrpc),
            "clash" | "rest" | "clash-rest" | "clash_rest" | "sing-box" | "singbox" => {
                Ok(Self::ClashRest)
            }
            "both" | "all" | "xray+clash" | "grpc+rest" => Ok(Self::Both),
            other => anyhow::bail!(
                "unknown api mode {other:?}: expected \"xray\" (default), \"clash\", or \"both\""
            ),
        }
    }
}

impl Serialize for ApiMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ApiMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        match raw {
            None => Ok(Self::default()),
            Some(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}

/// Configuration for the optional Clash / sing-box REST + WebSocket API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClashApiConfig {
    /// Listen address, e.g. `"127.0.0.1:9090"`.
    pub listen: String,
    /// Optional Bearer / `?token=` secret. Empty disables authentication.
    pub secret: String,
    /// Optional path to external dashboard UI assets.
    #[serde(rename = "externalUi", alias = "external_ui", alias = "external-ui")]
    pub external_ui: Option<String>,
    /// Allowed CORS origins (defaults to `["*"]`).
    #[serde(
        rename = "corsAllowOrigins",
        alias = "cors_allow_origins",
        alias = "access_control_allow_origin"
    )]
    pub cors_allow_origins: Vec<String>,
}

impl Default for ClashApiConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:9090".to_owned(),
            secret: String::new(),
            external_ui: None,
            cors_allow_origins: vec!["*".to_owned()],
        }
    }
}

/// Runtime configuration exposed by `GET /configs` and updated by `PATCH /configs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ClashRuntimeConfig {
    pub port: u16,
    pub socks_port: u16,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind_address: String,
    pub mode: String,
    pub log_level: String,
    pub ipv6: bool,
}

impl Default for ClashRuntimeConfig {
    fn default() -> Self {
        Self {
            port: 0,
            socks_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            mode: "rule".to_owned(),
            log_level: "info".to_owned(),
            ipv6: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct ClashConfigPatch {
    port: Option<u16>,
    socks_port: Option<u16>,
    mixed_port: Option<u16>,
    allow_lan: Option<bool>,
    bind_address: Option<String>,
    mode: Option<String>,
    log_level: Option<String>,
    ipv6: Option<bool>,
}

/// Delay measurement entry for a proxy node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayHistory {
    pub time: String,
    pub delay: u32,
}

/// Proxy or selector group exposed by `GET /proxies` and `GET /proxies/:name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(default)]
    pub history: Vec<DelayHistory>,
}

impl ProxyNode {
    pub fn outbound(name: impl Into<String>, kind: impl Into<String>, udp: bool) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            udp,
            all: Vec::new(),
            now: None,
            history: Vec::new(),
        }
    }

    pub fn selector(name: impl Into<String>, all: Vec<String>, now: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: "Selector".to_owned(),
            udp: true,
            all,
            now: Some(now.into()),
            history: Vec::new(),
        }
    }
}

/// Routing rule exposed by `GET /rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashRule {
    #[serde(rename = "type")]
    pub kind: String,
    pub payload: String,
    pub proxy: String,
}

/// Connection metadata matching Clash / sing-box `/connections` schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub source_port: String,
    pub destination_port: String,
    pub host: String,
    pub dns_mode: String,
}

/// Snapshot of a single active connection returned by `GET /connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub id: String,
    pub metadata: ConnectionMetadata,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
}

#[derive(Clone)]
enum StoredMetadata {
    Raw {
        network: &'static str,
        kind: Arc<str>,
        source: SocketAddr,
        dest_ip: Option<IpAddr>,
        dest_port: u16,
        host: Arc<str>,
        dns_mode: &'static str,
    },
    Owned(Arc<ConnectionMetadata>),
}

struct DisplayStr<T>(T);

impl<T: fmt::Display> Serialize for DisplayStr<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

struct OptDisplayStr<T>(Option<T>);

impl<T: fmt::Display> Serialize for OptDisplayStr<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Some(v) => serializer.collect_str(v),
            None => serializer.serialize_str(""),
        }
    }
}

struct ArcStrSlice<'a>(&'a [Arc<str>]);

impl Serialize for ArcStrSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for s in self.0 {
            seq.serialize_element(s.as_ref())?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RawMetadataView<'a> {
    network: &'static str,
    #[serde(rename = "type")]
    kind: &'a str,
    source_ip: DisplayStr<IpAddr>,
    destination_ip: OptDisplayStr<IpAddr>,
    source_port: DisplayStr<u16>,
    destination_port: DisplayStr<u16>,
    host: &'a str,
    dns_mode: &'static str,
}

impl Serialize for StoredMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Raw {
                network,
                kind,
                source,
                dest_ip,
                dest_port,
                host,
                dns_mode,
            } => RawMetadataView {
                network,
                kind: kind.as_ref(),
                source_ip: DisplayStr(source.ip()),
                destination_ip: OptDisplayStr(*dest_ip),
                source_port: DisplayStr(source.port()),
                destination_port: DisplayStr(*dest_port),
                host: host.as_ref(),
                dns_mode,
            }
            .serialize(serializer),
            Self::Owned(meta) => meta.as_ref().serialize(serializer),
        }
    }
}

struct TrackedConnection {
    meta: StoredMetadata,
    traffic: Option<Arc<[AtomicU64; 2]>>,
    start_unix_secs: u64,
    chains: Vec<Arc<str>>,
    rule: Cow<'static, str>,
    rule_payload: Arc<str>,
    cancel: CancellationToken,
}

struct ConnectionSnapshot {
    id: u64,
    meta: StoredMetadata,
    upload: u64,
    download: u64,
    start_unix_secs: u64,
    chains: Vec<Arc<str>>,
    rule: Cow<'static, str>,
    rule_payload: Arc<str>,
}

#[derive(Serialize)]
struct ConnectionSnapshotView<'a> {
    id: DisplayStr<u64>,
    metadata: &'a StoredMetadata,
    upload: u64,
    download: u64,
    start: DisplayStr<u64>,
    chains: ArcStrSlice<'a>,
    rule: &'a str,
    #[serde(rename = "rulePayload")]
    rule_payload: &'a str,
}

impl Serialize for ConnectionSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ConnectionSnapshotView {
            id: DisplayStr(self.id),
            metadata: &self.meta,
            upload: self.upload,
            download: self.download,
            start: DisplayStr(self.start_unix_secs),
            chains: ArcStrSlice(&self.chains),
            rule: self.rule.as_ref(),
            rule_payload: self.rule_payload.as_ref(),
        }
        .serialize(serializer)
    }
}

impl TrackedConnection {
    fn snapshot(&self, id: u64) -> ConnectionSnapshot {
        let (upload, download) = match &self.traffic {
            Some(counters) => (
                counters[0].load(Ordering::Relaxed),
                counters[1].load(Ordering::Relaxed),
            ),
            None => (0, 0),
        };
        ConnectionSnapshot {
            id,
            meta: self.meta.clone(),
            upload,
            download,
            start_unix_secs: self.start_unix_secs,
            chains: self.chains.clone(),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
        }
    }
}

/// RAII handle for a tracked Clash connection attached to `state::Meter`, avoiding
/// tunnel wrapper boxing that would break `TcpStream` downcasts and `splice(2)`.
pub struct ClashConnectionHandle {
    clash: Arc<ClashApiState>,
    id: u64,
    cancel: CancellationToken,
    traffic: Arc<[AtomicU64; 2]>,
}

impl fmt::Debug for ClashConnectionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClashConnectionHandle")
            .field("id", &self.id)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

impl ClashConnectionHandle {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    #[inline]
    pub fn record_traffic(&self, upload_bytes: u64, download_bytes: u64) {
        if upload_bytes == 0 && download_bytes == 0 {
            return;
        }
        self.clash.record_traffic(upload_bytes, download_bytes);
        if upload_bytes > 0 {
            self.traffic[0].fetch_add(upload_bytes, Ordering::Relaxed);
        }
        if download_bytes > 0 {
            self.traffic[1].fetch_add(download_bytes, Ordering::Relaxed);
        }
    }
}

impl Drop for ClashConnectionHandle {
    fn drop(&mut self) {
        self.clash.untrack_connection_id(self.id);
    }
}

/// Log line streamed by `GET /logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    #[serde(rename = "type")]
    pub level: String,
    pub payload: String,
}

/// Shared state backing the Clash / sing-box REST + WebSocket API.
pub struct ClashApiState {
    version: String,
    runtime_config: RwLock<ClashRuntimeConfig>,
    proxies: RwLock<BTreeMap<String, ProxyNode>>,
    rules: RwLock<Vec<ClashRule>>,
    next_conn_id: CachePadded<AtomicU64>,
    connections: [ConnShard; CONNECTION_SHARDS],
    metrics: Option<Arc<MetricsRegistry>>,
    bytes: Box<[ClashByteShard; CLASH_BYTE_SHARDS]>,
    log_tx: broadcast::Sender<LogEntry>,
    fakeip_flush_hook: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
    proxy_groups: RwLock<Option<Arc<crate::proxy_groups::ProxyGroupManager>>>,
}

impl Default for ClashApiState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ClashApiState {
    pub fn new(metrics: Option<Arc<MetricsRegistry>>) -> Self {
        let (log_tx, _) = broadcast::channel(LOG_CHANNEL_CAPACITY);
        let mut proxies = BTreeMap::new();
        proxies.insert(
            "DIRECT".to_owned(),
            ProxyNode::outbound("DIRECT", "Direct", true),
        );
        proxies.insert(
            "REJECT".to_owned(),
            ProxyNode::outbound("REJECT", "Reject", true),
        );
        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            runtime_config: RwLock::new(ClashRuntimeConfig::default()),
            proxies: RwLock::new(proxies),
            rules: RwLock::new(Vec::new()),
            next_conn_id: CachePadded::new(AtomicU64::new(1)),
            connections: std::array::from_fn(|_| CachePadded::new(RwLock::new(HashMap::new()))),
            metrics,
            bytes: Box::new(std::array::from_fn(|_| ClashByteShard::default())),
            log_tx,
            fakeip_flush_hook: RwLock::new(None),
            proxy_groups: RwLock::new(None),
        }
    }

    /// Attaches a live [`crate::proxy_groups::ProxyGroupManager`] and syncs its groups into `self.proxies`.
    pub fn set_proxy_groups(&self, manager: Option<Arc<crate::proxy_groups::ProxyGroupManager>>) {
        *self.proxy_groups.write().unwrap_or_else(|e| e.into_inner()) = manager;
        self.sync_proxy_groups();
    }

    fn sync_proxy_groups(&self) {
        let manager = self
            .proxy_groups
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(manager) = manager else {
            return;
        };
        let statuses = manager.list_groups();
        let mut proxies = self.proxies.write().unwrap_or_else(|e| e.into_inner());
        for status in statuses {
            let kind = proxy_group_kind_str(status.kind).to_owned();
            if let Some(existing) = proxies.get_mut(&status.name) {
                existing.kind = kind;
                existing.all = status.all;
                existing.now = status.now;
            } else {
                proxies.insert(
                    status.name.clone(),
                    ProxyNode {
                        name: status.name,
                        kind,
                        udp: true,
                        all: status.all,
                        now: status.now,
                        history: Vec::new(),
                    },
                );
            }
        }
    }

    /// Registers an optional callback invoked by `POST /cache/fakeip/flush`.
    pub fn set_fakeip_flush_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .fakeip_flush_hook
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    /// Flushes the FakeDNS cache if a flush hook has been registered.
    pub fn flush_fakeip_cache(&self) {
        let hook = self
            .fakeip_flush_hook
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = hook {
            f();
        }
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn runtime_config(&self) -> ClashRuntimeConfig {
        self.runtime_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn register_proxy(&self, node: ProxyNode) {
        self.proxies
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node.name.clone(), node);
    }

    pub fn set_rules(&self, rules: Vec<ClashRule>) {
        *self.rules.write().unwrap_or_else(|e| e.into_inner()) = rules;
    }

    /// Returns the currently selected target proxy for a selector group (updated via `PUT /proxies/:name`).
    pub fn selected_proxy(&self, group: &str) -> Option<String> {
        self.proxies
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(group)
            .and_then(|node| node.now.clone())
    }

    /// Populates `/proxies` and `/rules` from the configured outbound tags and routing rules.
    pub fn populate_from_tags(&self, outbound_tags: &[String], rule_summaries: Vec<ClashRule>) {
        {
            let mut proxies = self.proxies.write().unwrap_or_else(|e| e.into_inner());
            for tag in outbound_tags {
                proxies
                    .entry(tag.clone())
                    .or_insert_with(|| ProxyNode::outbound(tag.clone(), "Outbound", true));
            }
            if !outbound_tags.is_empty() {
                let current_now = proxies
                    .get("PROXY")
                    .and_then(|node| node.now.clone())
                    .filter(|now| outbound_tags.iter().any(|t| t == now))
                    .unwrap_or_else(|| outbound_tags[0].clone());
                proxies.insert(
                    "PROXY".to_owned(),
                    ProxyNode::selector("PROXY", outbound_tags.to_vec(), current_now),
                );
            }
        }
        self.set_rules(rule_summaries);
    }

    /// Registers an active connection with raw, unformatted metadata and returns an RAII
    /// [`ClashConnectionHandle`] that untracks the connection on drop.
    #[allow(clippy::too_many_arguments)]
    pub fn track_connection_handle(
        self: &Arc<Self>,
        network: &'static str,
        kind: impl Into<Arc<str>>,
        source: SocketAddr,
        dest_ip: Option<IpAddr>,
        dest_port: u16,
        host: impl Into<Arc<str>>,
        chains: Vec<Arc<str>>,
        rule: &'static str,
        rule_payload: impl Into<Arc<str>>,
    ) -> ClashConnectionHandle {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let traffic = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
        let tracked = TrackedConnection {
            meta: StoredMetadata::Raw {
                network,
                kind: kind.into(),
                source,
                dest_ip,
                dest_port,
                host: host.into(),
                dns_mode: "normal",
            },
            traffic: Some(traffic.clone()),
            start_unix_secs: now_unix_secs(),
            chains,
            rule: Cow::Borrowed(rule),
            rule_payload: rule_payload.into(),
            cancel: cancel.clone(),
        };
        self.connections[connection_shard(id)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tracked);
        ClashConnectionHandle {
            clash: self.clone(),
            id,
            cancel,
            traffic,
        }
    }

    /// Registers an active connection and returns `(id, cancellation_token)`.
    /// Calling `DELETE /connections` or `DELETE /connections/:id` cancels the token.
    pub fn track_connection(
        &self,
        metadata: ConnectionMetadata,
        chains: Vec<String>,
        rule: impl Into<String>,
        rule_payload: impl Into<String>,
    ) -> (String, CancellationToken) {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let tracked = TrackedConnection {
            meta: StoredMetadata::Owned(Arc::new(metadata)),
            traffic: None,
            start_unix_secs: now_unix_secs(),
            chains: chains.into_iter().map(Arc::<str>::from).collect(),
            rule: Cow::Owned(rule.into()),
            rule_payload: Arc::<str>::from(rule_payload.into()),
            cancel: cancel.clone(),
        };
        self.connections[connection_shard(id)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tracked);
        (id.to_string(), cancel)
    }

    pub fn untrack_connection_id(&self, id: u64) {
        self.connections[connection_shard(id)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }

    pub fn untrack_connection(&self, id: &str) {
        if let Ok(parsed) = id.parse::<u64>() {
            self.untrack_connection_id(parsed);
        }
    }

    pub fn close_connection(&self, id: &str) -> bool {
        let Ok(parsed) = id.parse::<u64>() else {
            return false;
        };
        let removed = self.connections[connection_shard(parsed)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&parsed);
        if let Some(conn) = removed {
            conn.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn close_all_connections(&self) -> usize {
        let mut count = 0usize;
        for shard in &self.connections {
            let drained: Vec<TrackedConnection> = {
                let mut map = shard.write().unwrap_or_else(|e| e.into_inner());
                map.drain().map(|(_, conn)| conn).collect()
            };
            count += drained.len();
            for conn in drained {
                conn.cancel.cancel();
            }
        }
        count
    }

    pub fn active_connection_count(&self) -> usize {
        self.connections
            .iter()
            .map(|shard| shard.read().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    #[inline]
    pub fn record_traffic(&self, upload_bytes: u64, download_bytes: u64) {
        if upload_bytes == 0 && download_bytes == 0 {
            return;
        }
        let shard = &self.bytes[current_clash_shard()];
        if upload_bytes > 0 {
            shard.0[0].fetch_add(upload_bytes, Ordering::Relaxed);
        }
        if download_bytes > 0 {
            shard.0[1].fetch_add(download_bytes, Ordering::Relaxed);
        }
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        let mut up = 0u64;
        let mut down = 0u64;
        for shard in self.bytes.iter() {
            up = up.wrapping_add(shard.0[0].load(Ordering::Relaxed));
            down = down.wrapping_add(shard.0[1].load(Ordering::Relaxed));
        }
        if up == 0
            && down == 0
            && let Some(metrics) = &self.metrics
        {
            // MetricsRegistry exposes combined total_bytes(); fall back only if
            // per-direction counters haven't been pushed directly.
            let total = metrics.total_bytes();
            return (0, total);
        }
        (up, down)
    }

    pub fn push_log(&self, level: impl Into<String>, payload: impl Into<String>) {
        if self.log_tx.receiver_count() == 0 {
            return;
        }
        let _ = self.log_tx.send(LogEntry {
            level: level.into(),
            payload: payload.into(),
        });
    }
}

/// Starts the Clash / sing-box REST + WebSocket API server bound to `config.listen`.
pub async fn serve(
    config: ClashApiConfig,
    state: Arc<ClashApiState>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let addr: SocketAddr = config
        .listen
        .parse()
        .with_context(|| format!("invalid Clash API listen address {:?}", config.listen))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind Clash API on {addr}"))?;
    serve_listener(listener, config, state, shutdown).await
}

pub(crate) fn should_warn_unauthenticated_non_loopback(addr: SocketAddr, secret: &str) -> bool {
    !addr.ip().is_loopback() && secret.is_empty()
}

#[derive(Clone)]
struct RequestContext {
    config: Arc<ClashApiConfig>,
    state: Arc<ClashApiState>,
    slots: Arc<Semaphore>,
    shutdown: watch::Receiver<bool>,
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

/// Serves the Clash / sing-box REST + WebSocket API on an already-bound `TcpListener`.
pub async fn serve_listener(
    listener: TcpListener,
    config: ClashApiConfig,
    state: Arc<ClashApiState>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    serve_listener_with_limit(listener, config, state, shutdown, MAX_CLASH_CONNECTIONS).await
}

async fn serve_listener_with_limit(
    listener: TcpListener,
    config: ClashApiConfig,
    state: Arc<ClashApiState>,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
) -> Result<()> {
    let addr = listener.local_addr()?;
    if should_warn_unauthenticated_non_loopback(addr, &config.secret) {
        crate::log::warn(
            "app/clash-api",
            &format!(
                "Clash REST/WS API listening on non-loopback address {addr} with empty secret; authentication is disabled"
            ),
        );
    }
    crate::log::info(
        "app/clash-api",
        &format!("Clash REST/WS API listening on {addr}"),
    );

    let config = Arc::new(config);
    let slots = Arc::new(Semaphore::new(max_connections));
    loop {
        let (stream, _) = tokio::select! {
            _ = wait_for_shutdown(&mut shutdown) => return Ok(()),
            accepted = listener.accept() => {
                match accepted {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                }
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let mut conn_shutdown = shutdown.clone();
        let req_ctx = RequestContext {
            config: config.clone(),
            state: state.clone(),
            slots: slots.clone(),
            shutdown: shutdown.clone(),
        };
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let service = service_fn(move |req| {
                let req_ctx = req_ctx.clone();
                async move { Ok::<_, Infallible>(handle_request(req, &req_ctx).await) }
            });
            let mut conn = std::pin::pin!(
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .serve_connection(io, service)
                    .with_upgrades()
            );
            let shutdown_triggered = tokio::select! {
                _ = conn.as_mut() => false,
                _ = wait_for_shutdown(&mut conn_shutdown) => true,
            };
            if shutdown_triggered {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_secs(2), conn).await;
            }
        });
    }
}

/// Minimal `http_body::Body` supporting both buffered responses and chunked streams
/// without requiring `http-body-util`.
enum ApiBody {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl ApiBody {
    fn empty() -> Self {
        Self::Full(None)
    }

    fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        if bytes.is_empty() {
            Self::Full(None)
        } else {
            Self::Full(Some(bytes))
        }
    }

    fn stream(rx: mpsc::Receiver<Bytes>) -> Self {
        Self::Stream(rx)
    }
}

impl Body for ApiBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Full(slot) => Poll::Ready(slot.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            Self::Full(Some(b)) => hyper::body::SizeHint::with_exact(b.len() as u64),
            Self::Full(None) => hyper::body::SizeHint::with_exact(0),
            Self::Stream(_) => hyper::body::SizeHint::new(),
        }
    }
}

#[derive(Serialize)]
struct VersionResponse<'a> {
    version: &'a str,
    meta: bool,
    premium: bool,
}

#[derive(Serialize)]
struct ProxiesResponse<'a> {
    proxies: &'a BTreeMap<String, ProxyNode>,
}

#[derive(Serialize)]
struct GroupsResponse<'a> {
    proxies: Vec<&'a ProxyNode>,
}

#[derive(Serialize)]
struct RulesResponse<'a> {
    rules: &'a [ClashRule],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsResponse<'a> {
    download_total: u64,
    upload_total: u64,
    connections: &'a [ConnectionSnapshot],
}

#[derive(Serialize)]
struct EmptyObject {}

#[derive(Serialize)]
struct EmptyProvidersResponse {
    providers: EmptyObject,
}

#[derive(Serialize)]
struct DelayResponse {
    delay: u32,
}

#[derive(Serialize)]
struct MemoryResponse {
    inuse: u64,
    oslimit: u64,
}

#[derive(Serialize)]
struct TrafficSample {
    up: u64,
    down: u64,
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    message: &'a str,
}

#[derive(Serialize)]
struct DnsQuestion<'a> {
    #[serde(rename = "Name")]
    name: &'a str,
    #[serde(rename = "Qtype")]
    qtype: u16,
    #[serde(rename = "Qclass")]
    qclass: u16,
}

#[derive(Serialize)]
struct DnsAnswer<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    kind: u16,
    #[serde(rename = "TTL")]
    ttl: u32,
    data: DisplayStr<IpAddr>,
}

#[derive(Serialize)]
struct DnsQueryResponse<'a> {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Question")]
    question: [DnsQuestion<'a>; 1],
    #[serde(rename = "Answer")]
    answer: &'a [DnsAnswer<'a>],
}

async fn handle_request(req: Request<Incoming>, ctx: &RequestContext) -> Response<ApiBody> {
    let config = &ctx.config;
    let state = &ctx.state;
    let origin = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if req.method() == Method::OPTIONS {
        let mut resp = empty_response(StatusCode::NO_CONTENT);
        apply_cors(&mut resp, config, origin.as_deref());
        return resp;
    }

    if !is_authorized(&req, &config.secret) {
        let mut resp = json_error(StatusCode::UNAUTHORIZED, "Unauthorized");
        apply_cors(&mut resp, config, origin.as_deref());
        return resp;
    }

    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();

    let mut resp = match (method, path.as_str()) {
        (Method::GET, "/version") => json_response(
            StatusCode::OK,
            &VersionResponse {
                version: state.version(),
                meta: true,
                premium: true,
            },
        ),
        (Method::GET, "/configs") => json_response(StatusCode::OK, &state.runtime_config()),
        (Method::PATCH, "/configs") => handle_patch_configs(req, state).await,
        (Method::GET, "/proxies") => {
            state.sync_proxy_groups();
            let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
            json_response(StatusCode::OK, &ProxiesResponse { proxies: &proxies })
        }
        (Method::GET, p)
            if p.starts_with("/proxies/")
                && p.ends_with("/delay")
                && p.len() > "/proxies/".len() + "/delay".len() =>
        {
            let name = decode_segment(&p["/proxies/".len()..p.len() - "/delay".len()]);
            handle_proxy_delay(state, &name, &query).await
        }
        (Method::GET, p) if p.starts_with("/proxies/") => {
            let name = decode_segment(&p["/proxies/".len()..]);
            state.sync_proxy_groups();
            let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
            match proxies.get(&name) {
                Some(proxy) => json_response(StatusCode::OK, proxy),
                None => json_error(StatusCode::NOT_FOUND, "proxy not found"),
            }
        }
        (Method::PUT, p) if p.starts_with("/proxies/") => {
            let name = decode_segment(&p["/proxies/".len()..]);
            handle_select_proxy(req, state, &name).await
        }
        (Method::GET, "/group") => handle_get_groups(state),
        (Method::GET, p) if p.starts_with("/group/") => {
            let name = decode_segment(&p["/group/".len()..]);
            handle_get_group(state, &name)
        }
        (Method::GET, "/providers/proxies") => handle_get_proxy_providers(state),
        (Method::GET, "/providers/rules") => json_response(
            StatusCode::OK,
            &EmptyProvidersResponse {
                providers: EmptyObject {},
            },
        ),
        (Method::GET, "/dns/query") => handle_dns_query(&query).await,
        (Method::GET, "/memory") => handle_memory(req, ctx),
        (Method::POST, "/cache/fakeip/flush") => {
            state.flush_fakeip_cache();
            empty_response(StatusCode::NO_CONTENT)
        }
        (Method::GET, "/rules") => {
            let rules = state.rules.read().unwrap_or_else(|e| e.into_inner());
            json_response(
                StatusCode::OK,
                &RulesResponse {
                    rules: rules.as_slice(),
                },
            )
        }
        (Method::GET, "/connections") => handle_get_connections(state),
        (Method::DELETE, "/connections") => {
            state.close_all_connections();
            empty_response(StatusCode::NO_CONTENT)
        }
        (Method::DELETE, p) if p.starts_with("/connections/") => {
            let id = decode_segment(&p["/connections/".len()..]);
            if state.close_connection(&id) {
                empty_response(StatusCode::NO_CONTENT)
            } else {
                json_error(StatusCode::NOT_FOUND, "connection not found")
            }
        }
        (Method::GET, "/traffic") => handle_traffic(req, ctx),
        (Method::GET, "/logs") => handle_logs(req, ctx, &query),
        _ => json_error(StatusCode::NOT_FOUND, "not found"),
    };

    apply_cors(&mut resp, config, origin.as_deref());
    resp
}

async fn handle_patch_configs(req: Request<Incoming>, state: &ClashApiState) -> Response<ApiBody> {
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
    };
    let patch: ClashConfigPatch = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid json: {err}")),
    };
    let mut cfg = state
        .runtime_config
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(v) = patch.port {
        cfg.port = v;
    }
    if let Some(v) = patch.socks_port {
        cfg.socks_port = v;
    }
    if let Some(v) = patch.mixed_port {
        cfg.mixed_port = v;
    }
    if let Some(v) = patch.allow_lan {
        cfg.allow_lan = v;
    }
    if let Some(v) = patch.bind_address {
        cfg.bind_address = v;
    }
    if let Some(v) = patch.mode {
        cfg.mode = v;
    }
    if let Some(v) = patch.log_level {
        cfg.log_level = v;
    }
    if let Some(v) = patch.ipv6 {
        cfg.ipv6 = v;
    }
    empty_response(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SelectProxyRequest {
    name: String,
}

async fn handle_select_proxy(
    req: Request<Incoming>,
    state: &ClashApiState,
    group_name: &str,
) -> Response<ApiBody> {
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
    };
    let payload: SelectProxyRequest = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid json: {err}")),
    };

    let manager = state
        .proxy_groups
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(manager) = manager
        && manager.contains_group(group_name)
    {
        if let Err(err) = manager.select(group_name, &payload.name) {
            return json_error(StatusCode::BAD_REQUEST, &err.to_string());
        }
        state.sync_proxy_groups();
        return empty_response(StatusCode::NO_CONTENT);
    }

    let mut proxies = state.proxies.write().unwrap_or_else(|e| e.into_inner());
    let Some(group) = proxies.get_mut(group_name) else {
        return json_error(StatusCode::NOT_FOUND, "proxy not found");
    };
    if group.all.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "proxy is not a selector group");
    }
    if !group.all.iter().any(|candidate| candidate == &payload.name) {
        return json_error(StatusCode::BAD_REQUEST, "target proxy not in group");
    }
    group.now = Some(payload.name);
    empty_response(StatusCode::NO_CONTENT)
}

fn proxy_group_kind_str(kind: crate::proxy_groups::ProxyGroupType) -> &'static str {
    match kind {
        crate::proxy_groups::ProxyGroupType::Select => "Selector",
        crate::proxy_groups::ProxyGroupType::UrlTest => "URLTest",
        crate::proxy_groups::ProxyGroupType::Fallback => "Fallback",
        crate::proxy_groups::ProxyGroupType::LoadBalance => "LoadBalance",
    }
}

#[derive(Serialize)]
struct ProxyProvidersResponse {
    providers: BTreeMap<String, crate::proxy_groups::ProxyProviderStatus>,
}

fn handle_get_proxy_providers(state: &ClashApiState) -> Response<ApiBody> {
    let manager = state
        .proxy_groups
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(manager) = manager else {
        return json_response(
            StatusCode::OK,
            &EmptyProvidersResponse {
                providers: EmptyObject {},
            },
        );
    };
    let providers: BTreeMap<String, crate::proxy_groups::ProxyProviderStatus> = manager
        .list_providers()
        .into_iter()
        .map(|p| (p.name.clone(), p))
        .collect();
    json_response(StatusCode::OK, &ProxyProvidersResponse { providers })
}

fn is_proxy_group(node: &ProxyNode) -> bool {
    !node.all.is_empty()
        || matches!(
            node.kind.as_str(),
            "Selector" | "URLTest" | "Fallback" | "LoadBalance"
        )
}

fn handle_get_groups(state: &ClashApiState) -> Response<ApiBody> {
    state.sync_proxy_groups();
    let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
    let groups: Vec<&ProxyNode> = proxies
        .values()
        .filter(|node| is_proxy_group(node))
        .collect();
    json_response(StatusCode::OK, &GroupsResponse { proxies: groups })
}

fn handle_get_group(state: &ClashApiState, name: &str) -> Response<ApiBody> {
    state.sync_proxy_groups();
    let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
    match proxies.get(name) {
        Some(node) if is_proxy_group(node) => json_response(StatusCode::OK, node),
        _ => json_error(StatusCode::NOT_FOUND, "group not found"),
    }
}

fn parse_probe_target(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let default_port: u16 = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return None;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (host, tail) = after_bracket.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None => default_port,
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((host.to_owned(), port));
    }
    Some((authority.to_owned(), default_port))
}

async fn handle_proxy_delay(state: &ClashApiState, name: &str, query: &str) -> Response<ApiBody> {
    let proxy_kind = {
        let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
        let Some(node) = proxies.get(name) else {
            return json_error(StatusCode::NOT_FOUND, "proxy not found");
        };
        node.kind.clone()
    };

    let timeout_ms: u64 = match query_param(query, "timeout") {
        Some(raw) if !raw.is_empty() => match raw.parse::<u64>() {
            Ok(v) if v > 0 => v.min(60_000),
            _ => return json_error(StatusCode::BAD_REQUEST, "invalid timeout parameter"),
        },
        _ => 5_000,
    };

    let url = query_param(query, "url")
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_owned());

    if proxy_kind.eq_ignore_ascii_case("Reject") {
        return json_error(StatusCode::GATEWAY_TIMEOUT, "proxy rejected delay probe");
    }

    let Some((host, port)) = parse_probe_target(&url) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid url parameter");
    };

    let start = Instant::now();
    let probe = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await;

    match probe {
        Ok(Ok(_stream)) => {
            let delay = start.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
            {
                let mut proxies = state.proxies.write().unwrap_or_else(|e| e.into_inner());
                if let Some(node) = proxies.get_mut(name) {
                    node.history.push(DelayHistory {
                        time: unix_timestamp_rfc3339(),
                        delay,
                    });
                    if node.history.len() > 10 {
                        let excess = node.history.len() - 10;
                        node.history.drain(..excess);
                    }
                }
            }
            if let Some(manager) = state
                .proxy_groups
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                manager.record_delay(name, Some(delay));
            }
            json_response(StatusCode::OK, &DelayResponse { delay })
        }
        Ok(Err(err)) => {
            if let Some(manager) = state
                .proxy_groups
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                manager.record_delay(name, None);
            }
            json_error(
                StatusCode::GATEWAY_TIMEOUT,
                &format!("delay probe failed: {err}"),
            )
        }
        Err(_) => {
            if let Some(manager) = state
                .proxy_groups
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                manager.record_delay(name, None);
            }
            json_error(StatusCode::GATEWAY_TIMEOUT, "delay probe timed out")
        }
    }
}

fn parse_dns_qtype(raw: &str) -> u16 {
    match raw.trim().to_ascii_uppercase().as_str() {
        "" | "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        other => other.parse::<u16>().unwrap_or(1),
    }
}

async fn handle_dns_query(query: &str) -> Response<ApiBody> {
    let Some(name) = query_param(query, "name").filter(|n| !n.trim().is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "missing name parameter");
    };
    let qtype_raw = query_param(query, "type").unwrap_or_else(|| "A".to_owned());
    let qtype = parse_dns_qtype(&qtype_raw);

    let mut answers: Vec<DnsAnswer<'_>> = Vec::new();
    let mut status_code: u16 = 0;

    if matches!(qtype, 1 | 28) {
        match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((name.as_str(), 0)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                for addr in addrs {
                    let ip = addr.ip();
                    if (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()) {
                        answers.push(DnsAnswer {
                            name: &name,
                            kind: qtype,
                            ttl: 60,
                            data: DisplayStr(ip),
                        });
                    }
                }
            }
            Ok(Err(_)) | Err(_) => {
                status_code = 3; // NXDOMAIN / lookup failed
            }
        }
    }

    json_response(
        StatusCode::OK,
        &DnsQueryResponse {
            status: status_code,
            question: [DnsQuestion {
                name: &name,
                qtype,
                qclass: 1,
            }],
            answer: answers.as_slice(),
        },
    )
}

fn cached_resident_memory_bytes() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    static LAST_MS: AtomicU64 = AtomicU64::new(0);
    static CACHED_BYTES: AtomicU64 = AtomicU64::new(0);

    let now_ms = EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u64::MAX as u128 - 1) as u64
        + 1;
    let last = LAST_MS.load(Ordering::Acquire);
    if last != 0 && now_ms.saturating_sub(last) < MEMORY_CACHE_TTL_MS {
        return CACHED_BYTES.load(Ordering::Relaxed);
    }
    let bytes = resident_memory_bytes();
    CACHED_BYTES.store(bytes, Ordering::Relaxed);
    LAST_MS.store(now_ms, Ordering::Release);
    bytes
}

fn handle_memory(req: Request<Incoming>, ctx: &RequestContext) -> Response<ApiBody> {
    if is_websocket_upgrade(&req) {
        return upgrade_websocket(req, ctx, move |mut ws, mut shutdown| async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown) => break,
                    incoming = ws.next() => {
                        match incoming {
                            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                            Some(Ok(Message::Ping(payload))) => {
                                if ws.send(Message::Pong(payload)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(_)) => {}
                        }
                    }
                    _ = ticker.tick() => {
                        let payload = MemoryResponse {
                            inuse: cached_resident_memory_bytes(),
                            oslimit: 0,
                        };
                        if let Ok(line) = serde_json::to_string(&payload)
                            && ws.send(Message::Text(line.into())).await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
    }

    json_response(
        StatusCode::OK,
        &MemoryResponse {
            inuse: cached_resident_memory_bytes(),
            oslimit: 0,
        },
    )
}

fn handle_get_connections(state: &ClashApiState) -> Response<ApiBody> {
    let (upload_total, download_total) = state.traffic_totals();
    let mut snapshots: Vec<ConnectionSnapshot> = Vec::new();
    for shard in &state.connections {
        let guard = shard.read().unwrap_or_else(|e| e.into_inner());
        snapshots.reserve(guard.len());
        for (&id, conn) in guard.iter() {
            snapshots.push(conn.snapshot(id));
        }
    }
    snapshots.sort_unstable_by_key(|snap| snap.id);
    json_response(
        StatusCode::OK,
        &ConnectionsResponse {
            download_total,
            upload_total,
            connections: snapshots.as_slice(),
        },
    )
}

fn handle_traffic(req: Request<Incoming>, ctx: &RequestContext) -> Response<ApiBody> {
    if is_websocket_upgrade(&req) {
        return upgrade_websocket(req, ctx, {
            let state = ctx.state.clone();
            move |mut ws, mut shutdown| async move {
                let mut prev = state.traffic_totals();
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown) => break,
                        incoming = ws.next() => {
                            match incoming {
                                None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                                Some(Ok(Message::Ping(payload))) => {
                                    if ws.send(Message::Pong(payload)).await.is_err() {
                                        break;
                                    }
                                }
                                Some(Ok(_)) => {}
                            }
                        }
                        _ = ticker.tick() => {
                            let cur = state.traffic_totals();
                            let up = cur.0.saturating_sub(prev.0);
                            let down = cur.1.saturating_sub(prev.1);
                            prev = cur;
                            if let Ok(line) = serde_json::to_string(&TrafficSample { up, down })
                                && ws.send(Message::Text(line.into())).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    let (tx, rx) = mpsc::channel(16);
    let state = ctx.state.clone();
    let mut shutdown = ctx.shutdown.clone();
    tokio::spawn(async move {
        let mut prev = state.traffic_totals();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown) => break,
                _ = tx.closed() => break,
                _ = ticker.tick() => {
                    let cur = state.traffic_totals();
                    let up = cur.0.saturating_sub(prev.0);
                    let down = cur.1.saturating_sub(prev.1);
                    prev = cur;
                    if let Ok(mut line) = serde_json::to_string(&TrafficSample { up, down }) {
                        line.push('\n');
                        if tx.send(Bytes::from(line)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(ApiBody::stream(rx))
        .unwrap()
}

fn spawn_http_log_stream(
    state: &ClashApiState,
    min_level: u8,
    mut shutdown: watch::Receiver<bool>,
) -> mpsc::Receiver<Bytes> {
    let mut rx_logs = state.log_tx.subscribe();
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown) => break,
                _ = tx.closed() => break,
                recv = rx_logs.recv() => {
                    match recv {
                        Ok(entry) => {
                            if log_level_rank(&entry.level) < min_level {
                                continue;
                            }
                            if let Ok(mut line) = serde_json::to_string(&entry) {
                                line.push('\n');
                                if tx.send(Bytes::from(line)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });
    rx
}

fn handle_logs(req: Request<Incoming>, ctx: &RequestContext, query: &str) -> Response<ApiBody> {
    let min_level = query_param(query, "level")
        .map(|l| log_level_rank(&l))
        .unwrap_or(0);

    if is_websocket_upgrade(&req) {
        let mut rx_logs = ctx.state.log_tx.subscribe();
        return upgrade_websocket(req, ctx, move |mut ws, mut shutdown| async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown) => break,
                    incoming = ws.next() => {
                        match incoming {
                            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                            Some(Ok(Message::Ping(payload))) => {
                                if ws.send(Message::Pong(payload)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(_)) => {}
                        }
                    }
                    recv = rx_logs.recv() => {
                        match recv {
                            Ok(entry) => {
                                if log_level_rank(&entry.level) < min_level {
                                    continue;
                                }
                                if let Ok(line) = serde_json::to_string(&entry)
                                    && ws.send(Message::Text(line.into())).await.is_err()
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }

    let rx = spawn_http_log_stream(&ctx.state, min_level, ctx.shutdown.clone());
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(ApiBody::stream(rx))
        .unwrap()
}

fn is_websocket_upgrade<B>(req: &Request<B>) -> bool {
    req.headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn upgrade_websocket<F, Fut>(
    req: Request<Incoming>,
    ctx: &RequestContext,
    handler: F,
) -> Response<ApiBody>
where
    F: FnOnce(WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>, watch::Receiver<bool>) -> Fut
        + Send
        + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(key) = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return json_error(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key");
    };

    let Ok(ws_permit) = ctx.slots.clone().try_acquire_owned() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many active connections",
        );
    };

    let accept = websocket_accept_key(&key);
    let mut shutdown = ctx.shutdown.clone();
    tokio::spawn(async move {
        let _ws_permit = ws_permit;
        let upgraded = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => return,
            res = hyper::upgrade::on(req) => res,
        };
        if let Ok(upgraded) = upgraded {
            let ws =
                WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
            handler(ws, shutdown).await;
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .body(ApiBody::empty())
        .unwrap()
}

fn websocket_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Checks `Authorization: Bearer <secret>` or `?token=<secret>` in constant time.
pub fn is_authorized<B>(req: &Request<B>, secret: &str) -> bool {
    if secret.is_empty() {
        return true;
    }
    if let Some(auth) = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(token) = auth.strip_prefix("Bearer ")
        && constant_time_eq(token.trim(), secret)
    {
        return true;
    }
    if let Some(query) = req.uri().query()
        && let Some(token) = query_param(query, "token")
        && constant_time_eq(&token, secret)
    {
        return true;
    }
    false
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn apply_cors(resp: &mut Response<ApiBody>, config: &ClashApiConfig, origin: Option<&str>) {
    let headers = resp.headers_mut();
    let allow_origin = if config.cors_allow_origins.iter().any(|o| o == "*") {
        Some("*".to_owned())
    } else if let Some(orig) = origin
        && config.cors_allow_origins.iter().any(|o| o == orig)
    {
        Some(orig.to_owned())
    } else {
        None
    };

    if let Some(val) = allow_origin
        && let Ok(hv) = HeaderValue::from_str(&val)
    {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, hv);
    }
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    headers.insert(
        HeaderName::from_static("access-control-allow-private-network"),
        HeaderValue::from_static("true"),
    );
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response<ApiBody> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(ApiBody::from_bytes(body))
        .unwrap()
}

fn json_error(status: StatusCode, message: &str) -> Response<ApiBody> {
    json_response(status, &ErrorResponse { message })
}

fn empty_response(status: StatusCode) -> Response<ApiBody> {
    Response::builder()
        .status(status)
        .body(ApiBody::empty())
        .unwrap()
}

async fn read_body(mut body: Incoming) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|err| format!("read body: {err}"))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > MAX_BODY_BYTES {
                return Err("request body too large".to_owned());
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn decode_segment(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(decode_segment(v));
        }
    }
    None
}

fn log_level_rank(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "debug" => 1,
        "info" => 2,
        "warning" | "warn" => 3,
        "error" => 4,
        "silent" => 5,
        _ => 0,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_timestamp_rfc3339() -> String {
    now_unix_secs().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn spawn_test_server(
        config: ClashApiConfig,
        state: Arc<ClashApiState>,
    ) -> (
        SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = tokio::spawn(serve_listener(listener, config, state, stop_rx));
        (addr, stop_tx, handle)
    }

    async fn read_http_response_no_eof(stream: &mut TcpStream) -> (u16, String, String) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("timed out reading HTTP response headers")
                .unwrap();
            assert!(n > 0, "unexpected EOF before HTTP response headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let content_length = head
            .lines()
            .skip(1)
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("timed out reading HTTP response body")
                .unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body_end = header_end + content_length.min(buf.len() - header_end);
        let body = String::from_utf8_lossy(&buf[header_end..body_end]).into_owned();
        (status, head, body)
    }

    async fn send_raw_http(addr: SocketAddr, raw: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_owned(), body.to_owned())
    }

    #[test]
    fn api_mode_defaults_to_xray_grpc_and_parses_strings() {
        assert_eq!(ApiMode::default(), ApiMode::XrayGrpc);
        assert_eq!("".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);
        assert_eq!("xray".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);
        assert_eq!("grpc".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);
        assert_eq!("XRAY-GRPC".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);

        assert_eq!("clash".parse::<ApiMode>().unwrap(), ApiMode::ClashRest);
        assert_eq!("rest".parse::<ApiMode>().unwrap(), ApiMode::ClashRest);
        assert_eq!("sing-box".parse::<ApiMode>().unwrap(), ApiMode::ClashRest);

        assert_eq!("both".parse::<ApiMode>().unwrap(), ApiMode::Both);
        assert_eq!("all".parse::<ApiMode>().unwrap(), ApiMode::Both);

        assert!("unknown".parse::<ApiMode>().is_err());

        assert!(ApiMode::XrayGrpc.enable_xray_grpc());
        assert!(!ApiMode::XrayGrpc.enable_clash_rest());
        assert!(!ApiMode::ClashRest.enable_xray_grpc());
        assert!(ApiMode::ClashRest.enable_clash_rest());
        assert!(ApiMode::Both.enable_xray_grpc());
        assert!(ApiMode::Both.enable_clash_rest());

        let from_null: ApiMode = serde_json::from_str("null").unwrap();
        assert_eq!(from_null, ApiMode::XrayGrpc);
        let from_clash: ApiMode = serde_json::from_str("\"clash\"").unwrap();
        assert_eq!(from_clash, ApiMode::ClashRest);
    }

    #[test]
    fn auth_checks_bearer_header_and_query_token() {
        let req_no_auth = Request::builder().uri("/version").body(()).unwrap();
        assert!(is_authorized(&req_no_auth, ""));
        assert!(!is_authorized(&req_no_auth, "top-secret"));

        let req_bearer = Request::builder()
            .uri("/version")
            .header(AUTHORIZATION, "Bearer top-secret")
            .body(())
            .unwrap();
        assert!(is_authorized(&req_bearer, "top-secret"));
        assert!(!is_authorized(&req_bearer, "wrong"));

        let req_query = Request::builder()
            .uri("/traffic?token=top-secret")
            .body(())
            .unwrap();
        assert!(is_authorized(&req_query, "top-secret"));
        assert!(!is_authorized(&req_query, "wrong"));
    }

    #[tokio::test]
    async fn rest_endpoints_version_proxies_rules_and_connections() {
        let state = Arc::new(ClashApiState::new(None));
        state.register_proxy(ProxyNode::outbound("vless-1", "VLESS", true));
        state.register_proxy(ProxyNode::selector(
            "PROXY",
            vec!["vless-1".to_owned(), "DIRECT".to_owned()],
            "vless-1",
        ));
        state.set_rules(vec![ClashRule {
            kind: "DOMAIN-SUFFIX".to_owned(),
            payload: "example.com".to_owned(),
            proxy: "PROXY".to_owned(),
        }]);
        let (conn_id, cancel_token) = state.track_connection(
            ConnectionMetadata {
                network: "tcp".to_owned(),
                kind: "VLESS".to_owned(),
                host: "example.com".to_owned(),
                destination_port: "443".to_owned(),
                ..Default::default()
            },
            vec!["PROXY".to_owned(), "vless-1".to_owned()],
            "DOMAIN-SUFFIX",
            "example.com",
        );
        state.record_traffic(128, 512);

        let cfg = ClashApiConfig {
            secret: "my-secret".to_owned(),
            ..Default::default()
        };
        let (addr, stop_tx, handle) = spawn_test_server(cfg, state.clone()).await;

        // 1. Unauthorized without token
        let (status, _, _) = send_raw_http(
            addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 401);

        // 2. GET /version with Bearer token + CORS header
        let (status, head, body) = send_raw_http(
            addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        assert!(
            head.to_ascii_lowercase()
                .contains("access-control-allow-origin: *")
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["meta"], true);

        // 3. GET /proxies & PUT /proxies/PROXY
        let (status, _, body) = send_raw_http(
            addr,
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let p: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(p["proxies"]["PROXY"]["now"], "vless-1");

        let put_body = r#"{"name":"DIRECT"}"#;
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "PUT /proxies/PROXY HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
                put_body.len()
            ),
        )
        .await;
        assert_eq!(status, 204);

        let (status, _, body) = send_raw_http(
            addr,
            "GET /proxies/PROXY HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let single: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(single["now"], "DIRECT");

        // 4. GET /rules
        let (status, _, body) = send_raw_http(
            addr,
            "GET /rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let r: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(r["rules"][0]["payload"], "example.com");

        // 5. GET /connections & DELETE /connections/:id
        let (status, _, body) = send_raw_http(
            addr,
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let c: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(c["uploadTotal"], 128);
        assert_eq!(c["downloadTotal"], 512);
        assert_eq!(c["connections"][0]["id"], conn_id);
        assert!(!cancel_token.is_cancelled());

        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "DELETE /connections/{conn_id} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(status, 204);
        assert!(cancel_token.is_cancelled());

        let (status, _, body) = send_raw_http(
            addr,
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let c2: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(c2["connections"].as_array().unwrap().len(), 0);

        let _ = stop_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn populate_from_tags_populates_proxies_selector_and_rules() {
        let state = ClashApiState::new(None);
        let tags = vec![
            "vless-us".to_owned(),
            "vless-eu".to_owned(),
            "DIRECT".to_owned(),
        ];
        let rules = vec![
            ClashRule {
                kind: "DOMAIN-SUFFIX".to_owned(),
                payload: "openai.com".to_owned(),
                proxy: "vless-us".to_owned(),
            },
            ClashRule {
                kind: "MATCH".to_owned(),
                payload: String::new(),
                proxy: "DIRECT".to_owned(),
            },
        ];

        state.populate_from_tags(&tags, rules.clone());

        assert_eq!(state.selected_proxy("PROXY").as_deref(), Some("vless-us"));
        assert_eq!(state.selected_proxy("vless-us"), None);
        assert_eq!(state.selected_proxy("nonexistent"), None);

        let proxies = state.proxies.read().unwrap();
        assert!(proxies.contains_key("vless-us"));
        assert!(proxies.contains_key("vless-eu"));
        assert_eq!(proxies["DIRECT"].kind, "Direct");
        assert_eq!(proxies["PROXY"].all, tags);
        drop(proxies);

        let stored_rules = state.rules.read().unwrap();
        assert_eq!(*stored_rules, rules);
    }

    #[tokio::test]
    async fn selected_proxy_updates_after_put_proxies_request() {
        let state = Arc::new(ClashApiState::new(None));
        state.populate_from_tags(&["node-a".to_owned(), "node-b".to_owned()], Vec::new());
        assert_eq!(state.selected_proxy("PROXY").as_deref(), Some("node-a"));

        let (addr, stop_tx, handle) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;

        let put_body = r#"{"name":"node-b"}"#;
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "PUT /proxies/PROXY HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
                put_body.len()
            ),
        )
        .await;
        assert_eq!(status, 204);
        assert_eq!(state.selected_proxy("PROXY").as_deref(), Some("node-b"));

        let _ = stop_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn track_connection_and_close_connection_cancels_token() {
        let state = ClashApiState::new(None);
        let (id, cancel) = state.track_connection(
            ConnectionMetadata {
                network: "tcp".to_owned(),
                kind: "VLESS".to_owned(),
                host: "example.org".to_owned(),
                destination_port: "443".to_owned(),
                ..Default::default()
            },
            vec!["vless-us".to_owned()],
            "FINAL",
            "",
        );

        assert!(!cancel.is_cancelled());
        assert_eq!(state.active_connection_count(), 1);

        assert!(state.close_connection(&id));
        assert!(cancel.is_cancelled());
        assert_eq!(state.active_connection_count(), 0);
        assert!(!state.close_connection(&id));
    }

    #[tokio::test]
    async fn track_connection_handle_lazy_formats_tracks_traffic_and_untracks_on_drop() {
        let state = Arc::new(ClashApiState::new(None));
        let source: SocketAddr = "198.51.100.10:54321".parse().unwrap();
        let dest_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let handle = state.track_connection_handle(
            "tcp",
            "vless-in",
            source,
            Some(dest_ip),
            443,
            "example.com",
            vec![Arc::from("direct")],
            "MATCH",
            "",
        );
        let id = handle.id();
        assert!(!handle.is_cancelled());
        assert_eq!(state.active_connection_count(), 1);

        handle.record_traffic(0, 0);
        handle.record_traffic(256, 0);
        handle.record_traffic(0, 1024);
        assert_eq!(state.traffic_totals(), (256, 1024));

        let (addr, stop_tx, server) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;
        let (status, _, body) = send_raw_http(
            addr,
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let snap: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(snap["uploadTotal"], 256);
        assert_eq!(snap["downloadTotal"], 1024);
        let conns = snap["connections"].as_array().unwrap();
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0]["id"], id.to_string());
        assert_eq!(conns[0]["upload"], 256);
        assert_eq!(conns[0]["download"], 1024);
        assert_eq!(conns[0]["metadata"]["network"], "tcp");
        assert_eq!(conns[0]["metadata"]["type"], "vless-in");
        assert_eq!(conns[0]["metadata"]["sourceIp"], "198.51.100.10");
        assert_eq!(conns[0]["metadata"]["sourcePort"], "54321");
        assert_eq!(conns[0]["metadata"]["destinationIp"], "93.184.216.34");
        assert_eq!(conns[0]["metadata"]["destinationPort"], "443");
        assert_eq!(conns[0]["metadata"]["host"], "example.com");
        assert_eq!(conns[0]["metadata"]["dnsMode"], "normal");
        assert_eq!(conns[0]["chains"], serde_json::json!(["direct"]));
        assert_eq!(conns[0]["rule"], "MATCH");
        assert_eq!(conns[0]["rulePayload"], "");

        // Drop automatically untracks without cancelling.
        drop(handle);
        assert_eq!(state.active_connection_count(), 0);

        // New handle cancelled via DELETE /connections/:id.
        let handle2 = state.track_connection_handle(
            "tcp",
            "vless-in",
            source,
            None,
            80,
            "example.org",
            vec![Arc::from("proxy")],
            "MATCH",
            "",
        );
        assert!(state.close_connection(&handle2.id().to_string()));
        assert!(handle2.is_cancelled());
        assert!(handle2.cancel_token().is_cancelled());
        drop(handle2);
        assert_eq!(state.active_connection_count(), 0);

        let _ = stop_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[test]
    fn sharded_traffic_totals_aggregate_across_threads() {
        let state = ClashApiState::new(None);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let state = &state;
                scope.spawn(move || {
                    for _ in 0..500 {
                        state.record_traffic(3, 0);
                        state.record_traffic(0, 5);
                        state.record_traffic(0, 0);
                    }
                });
            }
        });
        assert_eq!(state.traffic_totals(), (8 * 500 * 3, 8 * 500 * 5));
    }

    #[tokio::test]
    async fn logs_disconnect_drops_broadcast_receiver() {
        let state = Arc::new(ClashApiState::new(None));
        // push_log with zero subscribers is a no-op.
        state.push_log("info", "dropped");
        assert_eq!(state.log_tx.receiver_count(), 0);

        // 1. HTTP /logs stream drops broadcast receiver immediately when response body drops.
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let rx = spawn_http_log_stream(&state, 0, shutdown_rx);
        assert_eq!(state.log_tx.receiver_count(), 1);
        drop(rx);
        for _ in 0..50 {
            if state.log_tx.receiver_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            state.log_tx.receiver_count(),
            0,
            "HTTP /logs streaming task must exit on body drop without waiting for a new log"
        );

        // 2. WebSocket /logs drops broadcast receiver immediately when client disconnects.
        let (addr, stop_tx, server) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"GET /logs HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = [0u8; 512];
        let n = client.read(&mut head).await.unwrap();
        assert!(
            String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols"
        );
        assert_eq!(state.log_tx.receiver_count(), 1);

        drop(client);
        for _ in 0..50 {
            if state.log_tx.receiver_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            state.log_tx.receiver_count(),
            0,
            "WS /logs task must exit immediately on client disconnect"
        );

        let _ = stop_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn clash_meta_endpoints_delay_groups_providers_dns_memory_and_fakeip_flush() {
        use std::sync::atomic::AtomicBool;

        let state = Arc::new(ClashApiState::new(None));
        state.register_proxy(ProxyNode::outbound("vless-1", "VLESS", true));
        state.register_proxy(ProxyNode::selector(
            "PROXY",
            vec!["vless-1".to_owned(), "DIRECT".to_owned()],
            "vless-1",
        ));

        let flushed = Arc::new(AtomicBool::new(false));
        let flushed_clone = flushed.clone();
        state.set_fakeip_flush_hook(Arc::new(move || {
            flushed_clone.store(true, Ordering::SeqCst);
        }));

        let (addr, stop_tx, handle) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;

        // 1. GET /proxies/:name/delay
        // 1a. Missing proxy -> 404
        let (status, _, _) = send_raw_http(
            addr,
            "GET /proxies/does-not-exist/delay?url=http://127.0.0.1:1&timeout=500 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 404);

        // 1b. REJECT proxy -> 504
        let (status, _, _) = send_raw_http(
            addr,
            "GET /proxies/REJECT/delay?url=http://127.0.0.1:1&timeout=500 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 504);

        // 1c. Live local TCP listener -> 200 with {"delay": ...} and history updated
        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = probe_listener.accept().await;
        });
        let (status, _, body) = send_raw_http(
            addr,
            &format!(
                "GET /proxies/vless-1/delay?url=http://{probe_addr}/generate_204&timeout=2000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        let _ = accept_task.await;
        assert_eq!(status, 200);
        let d: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(d["delay"].as_u64().unwrap() >= 1);
        assert_eq!(state.proxies.read().unwrap()["vless-1"].history.len(), 1);

        // 2. GET /group and GET /group/:name
        let (status, _, body) = send_raw_http(
            addr,
            "GET /group HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let g: serde_json::Value = serde_json::from_str(&body).unwrap();
        let groups = g["proxies"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], "PROXY");

        let (status, _, body) = send_raw_http(
            addr,
            "GET /group/PROXY HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let g1: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(g1["name"], "PROXY");
        assert_eq!(g1["now"], "vless-1");

        // Non-group outbound returns 404 on /group/:name
        let (status, _, _) = send_raw_http(
            addr,
            "GET /group/vless-1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 404);

        // 3. GET /providers/proxies and GET /providers/rules
        for path in ["/providers/proxies", "/providers/rules"] {
            let (status, _, body) = send_raw_http(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert_eq!(status, 200);
            let pv: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(pv["providers"].is_object());
        }

        // 4. GET /dns/query
        let (status, _, _) = send_raw_http(
            addr,
            "GET /dns/query HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 400);

        let (status, _, body) = send_raw_http(
            addr,
            "GET /dns/query?name=localhost&type=A HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let dns: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(dns["Question"][0]["Name"], "localhost");
        assert_eq!(dns["Question"][0]["Qtype"], 1);
        assert!(dns["Answer"].is_array());

        // 5. GET /memory
        let (status, _, body) = send_raw_http(
            addr,
            "GET /memory HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let mem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(mem["inuse"].is_u64());
        assert_eq!(mem["oslimit"], 0);

        // 6. POST /cache/fakeip/flush
        assert!(!flushed.load(Ordering::SeqCst));
        let (status, _, _) = send_raw_http(
            addr,
            "POST /cache/fakeip/flush HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 204);
        assert!(flushed.load(Ordering::SeqCst));

        let _ = stop_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn non_loopback_empty_secret_warning_check() {
        assert!(should_warn_unauthenticated_non_loopback(
            "0.0.0.0:9090".parse().unwrap(),
            ""
        ));
        assert!(should_warn_unauthenticated_non_loopback(
            "[::]:9090".parse().unwrap(),
            ""
        ));
        assert!(!should_warn_unauthenticated_non_loopback(
            "0.0.0.0:9090".parse().unwrap(),
            "secret"
        ));
        assert!(!should_warn_unauthenticated_non_loopback(
            "127.0.0.1:9090".parse().unwrap(),
            ""
        ));
        assert!(!should_warn_unauthenticated_non_loopback(
            "[::1]:9090".parse().unwrap(),
            ""
        ));
    }

    #[test]
    fn cache_padded_shards_and_conn_id_alignment() {
        assert_eq!(std::mem::align_of::<CachePadded<AtomicU64>>(), 128);
        assert!(std::mem::size_of::<CachePadded<AtomicU64>>() >= 128);
        assert_eq!(std::mem::align_of::<ConnShard>(), 128);
        assert_eq!(std::mem::size_of::<ConnShard>() % 128, 0);

        let state = ClashApiState::new(None);
        let shard0 = (&state.connections[0] as *const ConnShard) as usize;
        let shard1 = (&state.connections[1] as *const ConnShard) as usize;
        let conn_id = (&state.next_conn_id as *const CachePadded<AtomicU64>) as usize;
        assert!(shard1 - shard0 >= 128);
        assert_eq!((shard1 - shard0) % 128, 0);
        assert!(conn_id.abs_diff(shard0) >= 128);
    }

    #[tokio::test]
    async fn direct_serialization_matches_clash_json_schema() {
        let state = Arc::new(ClashApiState::new(None));
        let mut node = ProxyNode::outbound("vless-hk", "VLESS", true);
        node.history.push(DelayHistory {
            time: "1700000000".to_owned(),
            delay: 42,
        });
        state.register_proxy(node);
        state.register_proxy(ProxyNode::selector(
            "PROXY",
            vec!["vless-hk".to_owned(), "DIRECT".to_owned()],
            "vless-hk",
        ));
        let expected_rules = vec![
            ClashRule {
                kind: "DOMAIN-SUFFIX".to_owned(),
                payload: "example.com".to_owned(),
                proxy: "PROXY".to_owned(),
            },
            ClashRule {
                kind: "MATCH".to_owned(),
                payload: String::new(),
                proxy: "DIRECT".to_owned(),
            },
        ];
        state.set_rules(expected_rules.clone());

        // Track >10 connections across shards (both Raw with/without dest_ip and Owned)
        // to verify numeric ID ordering and exact schema equivalence.
        let source: SocketAddr = "198.51.100.7:41000".parse().unwrap();
        let dest_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let mut handles = Vec::new();
        for i in 0..11u16 {
            let h = state.track_connection_handle(
                "tcp",
                "vless-in",
                source,
                if i % 2 == 0 { Some(dest_ip) } else { None },
                443 + i,
                format!("host-{i}.example.com"),
                vec![Arc::from("PROXY"), Arc::from("vless-hk")],
                "DOMAIN-SUFFIX",
                "example.com",
            );
            h.record_traffic(10 * (i as u64 + 1), 20 * (i as u64 + 1));
            handles.push(h);
        }
        let (owned_id, _owned_cancel) = state.track_connection(
            ConnectionMetadata {
                network: "udp".to_owned(),
                kind: "Socks5".to_owned(),
                source_ip: "127.0.0.1".to_owned(),
                destination_ip: "1.1.1.1".to_owned(),
                source_port: "53000".to_owned(),
                destination_port: "53".to_owned(),
                host: "dns.example".to_owned(),
                dns_mode: "normal".to_owned(),
            },
            vec!["DIRECT".to_owned()],
            "MATCH",
            "",
        );

        let (addr, stop_tx, server) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;

        // GET /proxies
        let (status, _, body) = send_raw_http(
            addr,
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let proxies_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(proxies_json.as_object().unwrap().len(), 1);
        let decoded_proxies: BTreeMap<String, ProxyNode> =
            serde_json::from_value(proxies_json["proxies"].clone()).unwrap();
        assert_eq!(decoded_proxies, *state.proxies.read().unwrap());

        // GET /rules
        let (status, _, body) = send_raw_http(
            addr,
            "GET /rules HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let rules_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(rules_json.as_object().unwrap().len(), 1);
        let decoded_rules: Vec<ClashRule> =
            serde_json::from_value(rules_json["rules"].clone()).unwrap();
        assert_eq!(decoded_rules, expected_rules);

        // GET /connections
        let (status, _, body) = send_raw_http(
            addr,
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let conns_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let top = conns_json.as_object().unwrap();
        assert_eq!(top.len(), 3);
        let (expected_up, expected_down) = state.traffic_totals();
        assert_eq!(top["uploadTotal"].as_u64(), Some(expected_up));
        assert_eq!(top["downloadTotal"].as_u64(), Some(expected_down));

        let decoded_conns: Vec<ConnectionInfo> =
            serde_json::from_value(conns_json["connections"].clone()).unwrap();
        assert_eq!(decoded_conns.len(), 12);
        let ids: Vec<u64> = decoded_conns
            .iter()
            .map(|c| c.id.parse::<u64>().unwrap())
            .collect();
        assert_eq!(ids, (1..=12).collect::<Vec<u64>>());
        assert_eq!(decoded_conns[0].metadata.source_ip, "198.51.100.7");
        assert_eq!(decoded_conns[0].metadata.destination_ip, "93.184.216.34");
        assert_eq!(decoded_conns[0].metadata.source_port, "41000");
        assert_eq!(decoded_conns[0].metadata.destination_port, "443");
        assert_eq!(decoded_conns[0].metadata.dns_mode, "normal");
        assert_eq!(decoded_conns[0].upload, 10);
        assert_eq!(decoded_conns[0].download, 20);
        assert_eq!(decoded_conns[1].metadata.destination_ip, "");
        assert_eq!(decoded_conns[11].id, owned_id);
        assert_eq!(decoded_conns[11].metadata.network, "udp");
        assert_eq!(decoded_conns[11].metadata.kind, "Socks5");
        assert_eq!(decoded_conns[11].metadata.destination_ip, "1.1.1.1");

        // GET /providers/proxies -> exact {"providers":{}}
        let (status, _, body) = send_raw_http(
            addr,
            "GET /providers/proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, r#"{"providers":{}}"#);

        drop(handles);
        let _ = stop_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn websocket_upgrade_enforces_connection_semaphore_and_returns_503() {
        let state = Arc::new(ClashApiState::new(None));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        // Limit to 2 permits total:
        // - WS #1 holds 1 permit after its HTTP upgrade task finishes.
        // - WS #2's HTTP task takes the last remaining permit, so upgrade_websocket
        //   fails try_acquire_owned() and returns 503 Service Unavailable.
        let server = tokio::spawn(serve_listener_with_limit(
            listener,
            ClashApiConfig::default(),
            state.clone(),
            stop_rx,
            2,
        ));

        let ws_req = b"GET /logs HTTP/1.1\r\n\
                       Host: localhost\r\n\
                       Upgrade: websocket\r\n\
                       Connection: Upgrade\r\n\
                       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                       Sec-WebSocket-Version: 13\r\n\r\n";

        let mut client1 = TcpStream::connect(addr).await.unwrap();
        client1.write_all(ws_req).await.unwrap();
        let (status1, _, _) = read_http_response_no_eof(&mut client1).await;
        assert_eq!(status1, 101);

        // Push a log entry and read the resulting WS frame to guarantee hyper's
        // UpgradeableConnection has finished and released the HTTP handshake permit.
        state.push_log("info", "handshake-complete");
        let mut frame_buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), client1.read(&mut frame_buf))
            .await
            .expect("timed out waiting for WS frame")
            .unwrap();
        assert!(n > 0);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(state.log_tx.receiver_count(), 1);

        // Second WS upgrade must be rejected with 503 Service Unavailable.
        let mut client2 = TcpStream::connect(addr).await.unwrap();
        client2.write_all(ws_req).await.unwrap();
        let (status2, _, body2) = read_http_response_no_eof(&mut client2).await;
        assert_eq!(status2, 503);
        let err_json: serde_json::Value = serde_json::from_str(&body2).unwrap();
        assert!(err_json["message"].is_string());
        assert_eq!(state.log_tx.receiver_count(), 1);
        drop(client2);

        // Closing WS #1 releases its OwnedSemaphorePermit so a new WS upgrade succeeds.
        drop(client1);
        for _ in 0..50 {
            if state.log_tx.receiver_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(state.log_tx.receiver_count(), 0);
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut client3 = TcpStream::connect(addr).await.unwrap();
        client3.write_all(ws_req).await.unwrap();
        let (status3, _, _) = read_http_response_no_eof(&mut client3).await;
        assert_eq!(status3, 101);
        assert_eq!(state.log_tx.receiver_count(), 1);
        drop(client3);

        let _ = stop_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_cancels_websocket_and_http_streaming_tasks() {
        let state = Arc::new(ClashApiState::new(None));

        // 1. Pre-signaled shutdown immediately terminates HTTP log stream task.
        let (_done_tx, done_rx) = watch::channel(true);
        let _pre_rx = spawn_http_log_stream(&state, 0, done_rx);
        for _ in 0..50 {
            if state.log_tx.receiver_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            state.log_tx.receiver_count(),
            0,
            "pre-signaled shutdown must exit HTTP log stream immediately"
        );

        // 2. Active WS (/logs, /memory, /traffic) and HTTP streaming (/logs, /traffic)
        //    connections all exit cleanly when shutdown fires without clients disconnecting.
        let (addr, stop_tx, server) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;

        let mut ws_logs = TcpStream::connect(addr).await.unwrap();
        ws_logs
            .write_all(
                b"GET /logs HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_http_response_no_eof(&mut ws_logs).await.0, 101);

        let mut ws_memory = TcpStream::connect(addr).await.unwrap();
        ws_memory
            .write_all(
                b"GET /memory HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_http_response_no_eof(&mut ws_memory).await.0, 101);

        let mut ws_traffic = TcpStream::connect(addr).await.unwrap();
        ws_traffic
            .write_all(
                b"GET /traffic HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_http_response_no_eof(&mut ws_traffic).await.0, 101);

        let mut http_logs = TcpStream::connect(addr).await.unwrap();
        http_logs
            .write_all(b"GET /logs HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_http_response_no_eof(&mut http_logs).await.0, 200);

        let mut http_traffic = TcpStream::connect(addr).await.unwrap();
        http_traffic
            .write_all(b"GET /traffic HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_http_response_no_eof(&mut http_traffic).await.0, 200);

        assert_eq!(state.log_tx.receiver_count(), 2);

        // Trigger server shutdown while all 5 clients remain connected.
        let _ = stop_tx.send(true);
        server.await.unwrap().unwrap();

        for _ in 0..100 {
            if state.log_tx.receiver_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            state.log_tx.receiver_count(),
            0,
            "all WS and HTTP /logs tasks must exit on shutdown"
        );

        // Drain each remaining socket until EOF to prove WS /memory, WS /traffic,
        // and HTTP /traffic tasks all terminated and closed their streams.
        for stream in [
            &mut ws_logs,
            &mut ws_memory,
            &mut ws_traffic,
            &mut http_logs,
            &mut http_traffic,
        ] {
            let mut sink = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut sink))
                .await
                .expect("streaming/WS connection did not close on shutdown")
                .unwrap();
        }
    }

    #[test]
    fn disabled_clash_api_takes_lock_free_fast_path() {
        // Ensure disabled state first.
        crate::backend::test_set_clash_api_global(None);
        assert!(!is_clash_active());

        // Hold an exclusive write lock on the global CLASH_API RwLock.
        // If `clash_api_global()` attempted to acquire the RwLock, this would deadlock.
        {
            let _write_guard = crate::backend::test_clash_api_write_guard();
            assert!(
                crate::backend::clash_api_global().is_none(),
                "disabled Clash API must return None via AtomicBool fast path without touching RwLock"
            );
        }

        // Enabling Clash API flips CLASH_ACTIVE and exposes the state.
        let state = Arc::new(ClashApiState::new(None));
        crate::backend::test_set_clash_api_global(Some(state.clone()));
        assert!(is_clash_active());
        let fetched = crate::backend::clash_api_global().expect("Clash API state should be active");
        assert!(Arc::ptr_eq(&fetched, &state));

        // Disabling resets CLASH_ACTIVE and restores the lock-free fast path.
        crate::backend::test_set_clash_api_global(None);
        assert!(!is_clash_active());
        {
            let _write_guard = crate::backend::test_clash_api_write_guard();
            assert!(crate::backend::clash_api_global().is_none());
        }
    }

    #[tokio::test]
    async fn clash_api_proxy_groups_and_providers_integration() {
        use crate::proxy_groups::{
            ProxyGroupConfig, ProxyGroupManager, ProxyGroupType, ProxyProviderConfig,
            ProxyProviderKind, parse_subscription,
        };

        let manager = Arc::new(ProxyGroupManager::new(
            vec![ProxyGroupConfig {
                name: "Proxy".to_owned(),
                kind: ProxyGroupType::Select,
                proxies: vec!["node-a".to_owned(), "node-b".to_owned()],
                use_providers: vec!["sub1".to_owned()],
                url: None,
                interval_secs: 300,
                tolerance_ms: 150,
                lazy: true,
            }],
            vec![ProxyProviderConfig {
                name: "sub1".to_owned(),
                kind: ProxyProviderKind::File,
                url: None,
                path: Some("/tmp/sub1.txt".to_owned()),
                interval_secs: 3600,
            }],
        ));
        let nodes =
            parse_subscription("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#sub-node")
                .unwrap();
        manager.update_provider_nodes("sub1", nodes).unwrap();

        let state = Arc::new(ClashApiState::new(None));
        state.set_proxy_groups(Some(manager.clone()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let cfg = ClashApiConfig {
            listen: addr.to_string(),
            secret: String::new(),
            external_ui: None,
            cors_allow_origins: vec!["*".to_owned()],
        };
        let server = tokio::spawn(serve_listener(listener, cfg, state.clone(), rx));

        // GET /proxies reflects ProxyGroupManager group
        let (status, _, body_str) = send_raw_http(
            addr,
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200, "body: {body_str}");
        let body: serde_json::Value = serde_json::from_str(&body_str).unwrap();
        assert_eq!(body["proxies"]["Proxy"]["now"], "node-a");
        assert_eq!(body["proxies"]["Proxy"]["type"], "Selector");
        assert_eq!(
            body["proxies"]["Proxy"]["all"],
            serde_json::json!(["node-a", "node-b", "sub-node"])
        );

        // GET /group lists the group
        let (status, _, body_str) = send_raw_http(
            addr,
            "GET /group HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200, "body: {body_str}");
        let body: serde_json::Value = serde_json::from_str(&body_str).unwrap();
        assert_eq!(body["proxies"][0]["name"], "Proxy");
        assert_eq!(body["proxies"][0]["now"], "node-a");

        // PUT /proxies/Proxy switches selection in ProxyGroupManager
        let payload = r#"{"name":"node-b"}"#;
        let (status, _, body_str) = send_raw_http(
            addr,
            &format!(
                "PUT /proxies/Proxy HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            ),
        )
        .await;
        assert_eq!(status, 204, "body: {body_str}");
        assert_eq!(manager.resolve("Proxy").as_deref(), Some("node-b"));

        // GET /proxies/Proxy reflects updated selection
        let (status, _, body_str) = send_raw_http(
            addr,
            "GET /proxies/Proxy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200, "body: {body_str}");
        let body: serde_json::Value = serde_json::from_str(&body_str).unwrap();
        assert_eq!(body["now"], "node-b");

        // GET /providers/proxies returns providers from ProxyGroupManager
        let (status, _, body_str) = send_raw_http(
            addr,
            "GET /providers/proxies HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200, "body: {body_str}");
        let body: serde_json::Value = serde_json::from_str(&body_str).unwrap();
        assert_eq!(body["providers"]["sub1"]["name"], "sub1");
        assert_eq!(body["providers"]["sub1"]["type"], "file");
        assert_eq!(
            body["providers"]["sub1"]["proxies"],
            serde_json::json!(["sub-node"])
        );

        let _ = tx.send(true);
        let _ = server.await;
    }
}
