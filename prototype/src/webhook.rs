use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize, Serializer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::backend::Flow;
use crate::go_router::connect_abstract;
use crate::routing::Target;
use crate::tblocker::BanScope;
use crate::tls_stream::TlsStream;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    url: String,
    #[serde(default)]
    deduplication: u64,
    #[serde(default)]
    headers: Option<HashMap<String, String>>,
}

impl WebhookConfig {
    pub(crate) fn new(url: String, deduplication: u64) -> Self {
        Self {
            url,
            deduplication,
            headers: None,
        }
    }
}

const MAX_SEEN: usize = 4096;

#[derive(Default)]
struct DedupCache {
    seen: HashMap<Arc<str>, Instant>,
    order: VecDeque<(Instant, Arc<str>)>,
}

impl DedupCache {
    /// Records `key` and reports whether it was already seen within `window`.
    /// Expired entries and, if full, the oldest live entry are evicted in O(1)
    /// amortized time without scanning the map or cloning keys.
    fn check_and_insert(&mut self, key: &str, now: Instant, window: Duration) -> bool {
        if self
            .seen
            .get(key)
            .is_some_and(|last| now.saturating_duration_since(*last) < window)
        {
            return true;
        }
        while let Some((ts, _)) = self.order.front() {
            if now.saturating_duration_since(*ts) < window {
                break;
            }
            let (ts, old_key) = self.order.pop_front().expect("front exists");
            if self.seen.get(&old_key).copied() == Some(ts) {
                self.seen.remove(&old_key);
            }
        }
        if !self.seen.contains_key(key) {
            while self.seen.len() >= MAX_SEEN {
                let Some((ts, old_key)) = self.order.pop_front() else {
                    break;
                };
                if self.seen.get(&old_key).copied() == Some(ts) {
                    self.seen.remove(&old_key);
                }
            }
        }
        let arc_key: Arc<str> = Arc::from(key);
        self.seen.insert(Arc::clone(&arc_key), now);
        self.order.push_back((now, arc_key));
        false
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn format(&mut self, args: std::fmt::Arguments<'_>) -> &str {
        self.len = 0;
        let _ = std::fmt::Write::write_fmt(self, args);
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> std::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        if bytes.len() > avail {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[inline]
fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct NetworkAddr<'a> {
    network: &'a str,
    addr: SocketAddr,
}

impl Serialize for NetworkAddr<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{}:{}", self.network, self.addr))
    }
}

struct NetworkTarget<'a> {
    network: &'a str,
    target: &'a Target,
}

impl Serialize for NetworkTarget<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match &self.target.host {
            crate::routing::Host::Ip(ip) => serializer.collect_str(&format_args!(
                "{}:{}",
                self.network,
                SocketAddr::new(*ip, self.target.port)
            )),
            crate::routing::Host::Name(name) => serializer.collect_str(&format_args!(
                "{}:{}:{}",
                self.network, name, self.target.port
            )),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WebhookPayload<'a> {
    email: &'a str,
    level: u32,
    protocol: &'a str,
    network: &'a str,
    source: NetworkAddr<'a>,
    destination: NetworkTarget<'a>,
    original_target: NetworkTarget<'a>,
    route_target: NetworkTarget<'a>,
    inbound_tag: &'a str,
    inbound_name: &'a str,
    inbound_local: NetworkAddr<'a>,
    outbound_tag: &'a str,
    ban_scope: &'static str,
    ban_duration_sec: u64,
    ts: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GlobalBanPayload<'a> {
    email: &'a str,
    uuid: &'a str,
    ip: &'a str,
    ban_scope: &'static str,
    ban_duration_sec: u64,
    reason: &'static str,
    ts: u64,
}

enum WebhookEndpoint {
    Abstract {
        address: String,
        path: String,
    },
    Http {
        https: bool,
        host: String,
        port: u16,
        host_header: String,
        path: String,
    },
}

pub struct Webhook {
    endpoint: Arc<WebhookEndpoint>,
    headers: Arc<[(String, String)]>,
    dedup: Duration,
    seen: Mutex<DedupCache>,
    slots: Arc<Semaphore>,
}

fn validate_custom_header(name: &str, value: &str, ctx: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && !name.contains(['\r', '\n', ':', ' ', '\t'])
            && !name.chars().any(char::is_control)
            && !value.contains(['\r', '\n'])
            && !value.chars().any(|c| c.is_control() && c != '\t'),
        "invalid {ctx} header {name:?}"
    );
    ensure!(
        !name.eq_ignore_ascii_case("content-length")
            && !name.eq_ignore_ascii_case("transfer-encoding")
            && !name.eq_ignore_ascii_case("connection"),
        "{ctx} header {name:?} is not allowed (framing/hop-by-hop header)"
    );
    Ok(())
}

fn has_header_ci(headers: &[(String, String)], target: &str) -> bool {
    headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(target))
}

fn build_http_request(
    method: &str,
    path: &str,
    default_host: &str,
    token: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut req = Vec::with_capacity(256 + path.len() + default_host.len() + body.len());
    let _ = write!(req, "{method} {path} HTTP/1.1\r\n");
    if !has_header_ci(headers, "host") {
        let _ = write!(req, "Host: {default_host}\r\n");
    }
    req.extend_from_slice(b"Connection: close\r\n");
    if !has_header_ci(headers, "content-type") {
        req.extend_from_slice(b"Content-Type: application/json\r\n");
    }
    let _ = write!(req, "Content-Length: {}\r\n", body.len());
    if let Some(tok) = token
        && !has_header_ci(headers, "authorization")
    {
        req.extend_from_slice(b"Authorization: Bearer ");
        req.extend_from_slice(tok.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    for (name, value) in headers {
        req.extend_from_slice(name.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(value.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body);
    req
}

/// Validates an HTTP or HTTPS webhook URL (rejecting control chars/whitespace,
/// stripping `#fragment`, and checking authority/IPv6/port syntax).
pub(crate) fn validate_http_url(raw: &str) -> Result<()> {
    parse_http_url(raw).map(|_| ())
}

/// Sends a single HTTP or HTTPS JSON `POST` request with a total timeout.
pub(crate) async fn send_json_post(url: &str, body: &[u8], timeout: Duration) -> Result<()> {
    let (https, host, port, host_header, path) = parse_http_url(url)?;
    let req = build_http_request("POST", &path, &host_header, None, &[], body);
    let send = async {
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        let mut response = [0u8; 12];
        if https {
            let tls_cfg = global_ban_tls_config()?;
            let server_name = ServerName::try_from(host)
                .map_err(|_| anyhow::anyhow!("invalid TLS server name"))?;
            let mut tls = TlsStream::connect(tcp, tls_cfg, server_name).await?;
            tls.write_all(&req).await?;
            tls.flush().await?;
            tls.read_exact(&mut response).await?;
        } else {
            let mut tcp = tcp;
            tcp.write_all(&req).await?;
            tcp.flush().await?;
            tcp.read_exact(&mut response).await?;
        }
        ensure!(
            &response[..7] == b"HTTP/1." && response[9] == b'2',
            "webhook endpoint returned non-2xx status"
        );
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(timeout, send)
        .await
        .map_err(|_| anyhow::anyhow!("webhook request timed out"))?
}

impl Webhook {
    pub fn compile(config: WebhookConfig) -> Result<Self> {
        let mut headers = Vec::new();
        if let Some(map) = config.headers {
            for (name, value) in map {
                validate_custom_header(&name, &value, "webhook")?;
                headers.push((name, value));
            }
        }
        let endpoint = if let Some(rest) = config.url.strip_prefix('@') {
            let (address, path) = rest
                .split_once(':')
                .context("expected Remnanode webhook socket")?;
            ensure!(
                !address.is_empty()
                    && path.starts_with("/internal/webhook?")
                    && !path.contains(['\r', '\n', ' ']),
                "invalid Remnanode webhook path"
            );
            WebhookEndpoint::Abstract {
                address: address.into(),
                path: path.into(),
            }
        } else if config.url.starts_with("http://") || config.url.starts_with("https://") {
            let (https, host, port, host_header, path) = parse_http_url(&config.url)?;
            WebhookEndpoint::Http {
                https,
                host,
                port,
                host_header,
                path,
            }
        } else {
            bail!("expected Remnanode webhook socket (@...) or http(s):// URL");
        };
        Ok(Self {
            endpoint: Arc::new(endpoint),
            headers: headers.into(),
            dedup: Duration::from_secs(config.deduplication),
            seen: Mutex::new(DedupCache::default()),
            slots: Arc::new(Semaphore::new(64)),
        })
    }

    /// Records `email` and reports whether it was already seen within the
    /// deduplication window.
    fn is_duplicate(&self, email: &str, now: Instant) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_and_insert(email, now, self.dedup)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_payload_bytes(
        flow: Flow<'_>,
        level: u32,
        inbound_name: &str,
        protocol: &str,
        network: &str,
        original: &Target,
        route: &Target,
        tag: &str,
        ban_scope: BanScope,
        ban_duration_sec: u64,
    ) -> Vec<u8> {
        let inbound_name = if inbound_name.is_empty() {
            "vless"
        } else {
            inbound_name
        };
        let payload = WebhookPayload {
            email: flow.email,
            level,
            protocol,
            network,
            source: NetworkAddr {
                network,
                addr: flow.peer,
            },
            destination: NetworkTarget {
                network,
                target: route,
            },
            original_target: NetworkTarget {
                network,
                target: original,
            },
            route_target: NetworkTarget {
                network,
                target: route,
            },
            inbound_tag: crate::state::display_tag(flow.inbound),
            inbound_name,
            inbound_local: NetworkAddr {
                network,
                addr: flow.listener,
            },
            outbound_tag: tag,
            ban_scope: ban_scope.as_str(),
            ban_duration_sec,
            ts: unix_timestamp_secs(),
        };
        let mut body = Vec::with_capacity(384);
        let _ = serde_json::to_writer(&mut body, &payload);
        body
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fire(
        &self,
        flow: Flow<'_>,
        level: u32,
        inbound_name: &str,
        protocol: &str,
        network: &str,
        original: &Target,
        route: &Target,
        tag: &str,
        ban_scope: BanScope,
        ban_duration_sec: u64,
    ) {
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            crate::log::warn("app/webhook", "route webhook dropped: too many in flight");
            return;
        };
        // Xray does not deduplicate flows without an e-mail.
        if !self.dedup.is_zero() && !flow.email.is_empty() {
            let now = Instant::now();
            if self.is_duplicate(flow.email, now) {
                return;
            }
        }
        let body = Self::build_payload_bytes(
            flow,
            level,
            inbound_name,
            protocol,
            network,
            original,
            route,
            tag,
            ban_scope,
            ban_duration_sec,
        );
        let endpoint = Arc::clone(&self.endpoint);
        let headers = Arc::clone(&self.headers);
        tokio::spawn(async move {
            let _slot = slot;
            let send = async {
                let mut response = [0; 12];
                match &*endpoint {
                    WebhookEndpoint::Abstract { address, path } => {
                        let mut stream = connect_abstract(address).await?;
                        let req =
                            build_http_request("POST", path, "localhost", None, &headers, &body);
                        stream.write_all(&req).await?;
                        stream.read_exact(&mut response).await?;
                    }
                    WebhookEndpoint::Http {
                        https,
                        host,
                        port,
                        host_header,
                        path,
                    } => {
                        let req =
                            build_http_request("POST", path, host_header, None, &headers, &body);
                        let tcp = TcpStream::connect((host.as_str(), *port)).await?;
                        if *https {
                            let tls_cfg = global_ban_tls_config()?;
                            let server_name = ServerName::try_from(host.clone())
                                .map_err(|_| anyhow::anyhow!("invalid TLS server name"))?;
                            let mut tls = TlsStream::connect(tcp, tls_cfg, server_name).await?;
                            tls.write_all(&req).await?;
                            tls.flush().await?;
                            tls.read_exact(&mut response).await?;
                        } else {
                            let mut tcp = tcp;
                            tcp.write_all(&req).await?;
                            tcp.flush().await?;
                            tcp.read_exact(&mut response).await?;
                        }
                    }
                }
                ensure!(
                    &response[..7] == b"HTTP/1." && response[9] == b'2',
                    "webhook endpoint returned non-2xx status"
                );
                Ok::<_, anyhow::Error>(())
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), send).await,
                Ok(Ok(()))
            ) {
                crate::log::warn("app/webhook", "route webhook failed");
            }
        });
    }
}

/// Percent-encode everything except RFC 3986 unreserved characters (`A-Z a-z 0-9 - _ . ~`).
const URL_PARAM_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const DEFAULT_GLOBAL_BAN_DEDUP_SECS: u64 = 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalBanConfig {
    pub url: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub deduplication: Option<u64>,
}

struct GlobalBanShared {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_template: String,
    method: String,
    token: Option<String>,
    headers: Arc<[(String, String)]>,
    body_template: Option<String>,
}

/// Single-pass placeholder substitution: values emitted for a placeholder are
/// never re-scanned, preventing template injection when a substituted value
/// (such as `email`) contains literal `{uuid}`/`{ip}`/`{duration}` tokens.
fn expand_placeholders<'a>(
    template: &str,
    mut resolve: impl FnMut(&str) -> Option<Cow<'a, str>>,
) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let token = &after_open[..close];
            if let Some(replacement) = resolve(token) {
                out.push_str(&replacement);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

impl GlobalBanShared {
    fn render_path(&self, email: &str, uuid: &str, ip: &str, duration_sec: u64) -> String {
        if !self.path_template.contains('{') {
            return self.path_template.clone();
        }
        let mut dur_buf = StackBuf::<24>::new();
        let dur_str = dur_buf.format(format_args!("{duration_sec}")).to_owned();
        expand_placeholders(&self.path_template, |token| match token {
            "email" => Some(Cow::Owned(sanitize_url_param(email))),
            "uuid" => Some(Cow::Owned(sanitize_url_param(uuid))),
            "ip" => Some(Cow::Owned(sanitize_url_param(ip))),
            "duration" => Some(Cow::Borrowed(dur_str.as_str())),
            _ => None,
        })
    }

    fn render_body_bytes(
        &self,
        email: &str,
        uuid: &str,
        ip: &str,
        duration_sec: u64,
        ts: u64,
    ) -> Vec<u8> {
        if let Some(ref tmpl) = self.body_template {
            let mut dur_buf = StackBuf::<24>::new();
            let dur_str = dur_buf.format(format_args!("{duration_sec}")).to_owned();
            expand_placeholders(tmpl, |token| match token {
                "email" => Some(Cow::Owned(escape_json_fragment(email))),
                "uuid" => Some(Cow::Owned(escape_json_fragment(uuid))),
                "ip" => Some(Cow::Owned(escape_json_fragment(ip))),
                "duration" => Some(Cow::Borrowed(dur_str.as_str())),
                _ => None,
            })
            .into_bytes()
        } else {
            let payload = GlobalBanPayload {
                email,
                uuid,
                ip,
                ban_scope: BanScope::Global.as_str(),
                ban_duration_sec: duration_sec,
                reason: "torrent",
                ts,
            };
            let mut body = Vec::with_capacity(256);
            let _ = serde_json::to_writer(&mut body, &payload);
            body
        }
    }
}

pub struct GlobalBan {
    shared: Arc<GlobalBanShared>,
    dedup: Duration,
    seen: Mutex<DedupCache>,
    slots: Arc<Semaphore>,
}

fn sanitize_url_param(value: &str) -> String {
    utf8_percent_encode(value, URL_PARAM_ENCODE_SET)
        .to_string()
        .replace("..", "%2E%2E")
}

fn escape_json_fragment(value: &str) -> String {
    let encoded = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into());
    encoded[1..encoded.len().saturating_sub(1)].to_owned()
}

fn global_ban_tls_config() -> Result<Arc<ClientConfig>> {
    static TLS_CACHE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(cached) = TLS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let roots = Arc::new(crate::dns::system_roots()?);
    let config = ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_root_certificates(roots)
        .with_no_client_auth()?;
    let arc = Arc::new(config);
    let _ = TLS_CACHE.set(Arc::clone(&arc));
    Ok(arc)
}

fn parse_http_url(raw: &str) -> Result<(bool, String, u16, String, String)> {
    ensure!(
        !raw.chars().any(|c| c.is_control() || c.is_whitespace()),
        "webhook url must not contain whitespace or control characters"
    );
    // Per RFC 9110 §7.1, #fragment must not be sent on the wire in the request-target.
    let raw = raw.split_once('#').map_or(raw, |(before, _)| before);
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("webhook url must start with http:// or https://");
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let path = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_owned()
            };
            (auth, path)
        }
        None => (rest, "/".to_owned()),
    };
    ensure!(
        !authority.is_empty() && !authority.contains(['{', '}', '@']),
        "invalid globalBan url authority"
    );
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .context("unterminated IPv6 host in globalBan url")?;
        let host = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid port in globalBan url")?
        } else {
            bail!("invalid authority in globalBan url");
        };
        (host.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().context("invalid port in globalBan url")?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    ensure!(!host.is_empty(), "globalBan url missing host");
    let host_header = if port == default_port {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((https, host, port, host_header, path))
}

impl GlobalBan {
    pub fn compile(config: GlobalBanConfig) -> Result<Self> {
        let (https, host, port, host_header, path_template) = parse_http_url(&config.url)?;
        let method = match config
            .method
            .as_deref()
            .unwrap_or("POST")
            .to_ascii_uppercase()
            .as_str()
        {
            "POST" => "POST".to_owned(),
            "PUT" => "PUT".to_owned(),
            "PATCH" => "PATCH".to_owned(),
            other => bail!("unsupported globalBan method {other:?}; expected POST, PUT, or PATCH"),
        };
        if let Some(ref token) = config.token {
            ensure!(
                !token.is_empty() && !token.contains(['\r', '\n']),
                "invalid globalBan token"
            );
        }
        let mut headers = Vec::new();
        if let Some(map) = config.headers {
            for (name, value) in map {
                validate_custom_header(&name, &value, "globalBan")?;
                headers.push((name, value));
            }
        }
        Ok(Self {
            shared: Arc::new(GlobalBanShared {
                https,
                host,
                port,
                host_header,
                path_template,
                method,
                token: config.token,
                headers: headers.into(),
                body_template: config.body,
            }),
            dedup: Duration::from_secs(
                config
                    .deduplication
                    .unwrap_or(DEFAULT_GLOBAL_BAN_DEDUP_SECS),
            ),
            seen: Mutex::new(DedupCache::default()),
            slots: Arc::new(Semaphore::new(64)),
        })
    }

    fn is_duplicate(&self, key: &str, now: Instant) -> bool {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_and_insert(key, now, self.dedup)
    }

    #[cfg(test)]
    fn render_path(&self, email: &str, uuid: &str, ip: &str, duration_sec: u64) -> String {
        self.shared.render_path(email, uuid, ip, duration_sec)
    }

    #[cfg(test)]
    fn render_body(&self, email: &str, uuid: &str, ip: &str, duration_sec: u64) -> String {
        String::from_utf8(self.shared.render_body_bytes(
            email,
            uuid,
            ip,
            duration_sec,
            unix_timestamp_secs(),
        ))
        .unwrap_or_default()
    }

    pub fn fire(&self, flow: Flow<'_>, ban_duration_sec: u64) {
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            crate::log::warn(
                "app/webhook",
                "globalBan request dropped: too many in flight",
            );
            return;
        };
        let ip = flow.peer.ip().to_canonical();
        // Deduplicate on the caller thread before formatting strings or building JSON/HTTP payloads.
        if !self.dedup.is_zero() {
            let mut uuid_buf = Uuid::encode_buffer();
            let mut ip_buf = StackBuf::<48>::new();
            let dedup_key: &str = if !flow.email.is_empty() {
                flow.email
            } else if !flow.id.is_nil() {
                flow.id.hyphenated().encode_lower(&mut uuid_buf)
            } else {
                ip_buf.format(format_args!("{ip}"))
            };
            if self.is_duplicate(dedup_key, Instant::now()) {
                return;
            }
        }
        let shared = Arc::clone(&self.shared);
        let email = flow.email.to_owned();
        let id = flow.id;
        let ts = unix_timestamp_secs();
        tokio::spawn(async move {
            let _slot = slot;
            let send = async {
                let mut uuid_buf = Uuid::encode_buffer();
                let uuid_str: &str = if id.is_nil() {
                    ""
                } else {
                    id.hyphenated().encode_lower(&mut uuid_buf)
                };
                let mut ip_buf = StackBuf::<48>::new();
                let ip_str = ip_buf.format(format_args!("{ip}"));
                let path = shared.render_path(&email, uuid_str, ip_str, ban_duration_sec);
                let body = shared.render_body_bytes(&email, uuid_str, ip_str, ban_duration_sec, ts);
                let req = build_http_request(
                    &shared.method,
                    &path,
                    &shared.host_header,
                    shared.token.as_deref(),
                    &shared.headers,
                    &body,
                );

                let tcp = TcpStream::connect((shared.host.as_str(), shared.port)).await?;
                let mut response = [0u8; 12];
                if shared.https {
                    let tls_cfg = global_ban_tls_config()?;
                    let server_name = ServerName::try_from(shared.host.clone())
                        .map_err(|_| anyhow::anyhow!("invalid TLS server name"))?;
                    let mut tls = TlsStream::connect(tcp, tls_cfg, server_name).await?;
                    tls.write_all(&req).await?;
                    tls.flush().await?;
                    tls.read_exact(&mut response).await?;
                } else {
                    let mut tcp = tcp;
                    tcp.write_all(&req).await?;
                    tcp.flush().await?;
                    tcp.read_exact(&mut response).await?;
                }
                ensure!(
                    &response[..7] == b"HTTP/1." && response[9] == b'2',
                    "globalBan endpoint returned non-2xx status"
                );
                Ok::<_, anyhow::Error>(())
            };
            match tokio::time::timeout(Duration::from_secs(5), send).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    crate::log::warn("app/webhook", &format!("globalBan request failed: {err}"));
                }
                Err(_) => {
                    crate::log::warn("app/webhook", "globalBan request timed out");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn webhook(dedup: u64) -> Webhook {
        Webhook::compile(WebhookConfig::new(
            "@sock:/internal/webhook?token=x".into(),
            dedup,
        ))
        .unwrap()
    }

    #[test]
    fn duplicate_email_is_suppressed_within_the_window() {
        let hook = webhook(60);
        let now = Instant::now();
        assert!(!hook.is_duplicate("a@test", now));
        assert!(hook.is_duplicate("a@test", now));
        assert!(!hook.is_duplicate("b@test", now));
        // After window elapses, same email is accepted again.
        let later = now + Duration::from_secs(61);
        assert!(!hook.is_duplicate("a@test", later));
        assert!(hook.is_duplicate("a@test", later));
    }

    #[test]
    fn full_table_evicts_the_oldest_instead_of_losing_dedup() {
        let hook = webhook(3600);
        let start = Instant::now();
        for n in 0..MAX_SEEN {
            assert!(!hook.is_duplicate(&format!("u{n}@test"), start));
        }
        assert!(!hook.is_duplicate("new@test", start));
        assert!(
            hook.is_duplicate("new@test", start),
            "new e-mail must be deduplicated"
        );
        // Oldest entry ("u0@test") was evicted in FIFO order, while "u1@test" remains.
        assert!(hook.is_duplicate("u1@test", start));
        assert_eq!(hook.seen.lock().unwrap().len(), MAX_SEEN);
    }

    #[test]
    fn webhook_payload_includes_ban_scope_and_duration() {
        let flow = Flow {
            inbound: "vless-in",
            email: "alice@example.com",
            id: Uuid::nil(),
            route: 0,
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 12345),
            listener: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        };
        let target = Target {
            host: crate::routing::Host::Name("tracker.example.com".into()),
            port: 6881,
        };
        let payload_bytes = Webhook::build_payload_bytes(
            flow,
            0,
            "vless",
            "bittorrent",
            "tcp",
            &target,
            &target,
            "block",
            BanScope::Global,
            1800,
        );
        let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(payload["banScope"], "global");
        assert_eq!(payload["banDurationSec"], 1800);
        assert_eq!(payload["email"], "alice@example.com");
        assert_eq!(payload["level"], 0);
        assert_eq!(payload["protocol"], "bittorrent");
        assert_eq!(payload["network"], "tcp");
        assert_eq!(payload["source"], "tcp:198.51.100.1:12345");
        assert_eq!(payload["destination"], "tcp:tracker.example.com:6881");
        assert_eq!(payload["originalTarget"], "tcp:tracker.example.com:6881");
        assert_eq!(payload["routeTarget"], "tcp:tracker.example.com:6881");
        assert_eq!(payload["inboundTag"], "vless-in");
        assert_eq!(payload["inboundName"], "vless");
        assert_eq!(payload["inboundLocal"], "tcp:127.0.0.1:443");
        assert_eq!(payload["outboundTag"], "block");
        assert!(payload["ts"].as_u64().is_some());

        let local_bytes = Webhook::build_payload_bytes(
            flow,
            0,
            "",
            "bittorrent",
            "tcp",
            &target,
            &target,
            "block",
            BanScope::Local,
            0,
        );
        let local_payload: serde_json::Value = serde_json::from_slice(&local_bytes).unwrap();
        assert_eq!(local_payload["banScope"], "local");
        assert_eq!(local_payload["banDurationSec"], 0);
        assert_eq!(local_payload["inboundName"], "vless");
    }

    #[test]
    fn global_ban_compile_validates_url_method_and_headers() {
        // Valid HTTPS URL
        let gb = GlobalBan::compile(GlobalBanConfig {
            url: "https://panel.example.com/api/users/{uuid}/actions/disable".into(),
            token: Some("secret-token".into()),
            headers: Some(HashMap::from([("X-Custom".into(), "ok".into())])),
            method: Some("patch".into()),
            body: None,
            deduplication: Some(120),
        })
        .unwrap();
        assert!(gb.shared.https);
        assert_eq!(gb.shared.host, "panel.example.com");
        assert_eq!(gb.shared.port, 443);
        assert_eq!(gb.shared.method, "PATCH");
        assert_eq!(gb.dedup, Duration::from_secs(120));

        // Valid HTTP URL with explicit port
        let gb_http = GlobalBan::compile(GlobalBanConfig {
            url: "http://127.0.0.1:8080/ban?user={email}&ip={ip}&dur={duration}".into(),
            token: None,
            headers: None,
            method: None,
            body: Some(r#"{"u":"{email}","id":"{uuid}","ip":"{ip}","d":{duration}}"#.into()),
            deduplication: None,
        })
        .unwrap();
        assert!(!gb_http.shared.https);
        assert_eq!(gb_http.shared.port, 8080);
        assert_eq!(gb_http.shared.method, "POST");
        assert_eq!(
            gb_http.dedup,
            Duration::from_secs(DEFAULT_GLOBAL_BAN_DEDUP_SECS)
        );

        // Invalid URL schemes
        for bad_url in [
            "ftp://panel.example.com/ban",
            "file:///etc/passwd",
            "@sock:/internal/webhook",
            "https://panel.example.com/ban\r\nX-Injected: 1",
            "https://panel.example.com/ban with space",
            "https://{host}/ban",
        ] {
            assert!(
                GlobalBan::compile(GlobalBanConfig {
                    url: bad_url.into(),
                    token: None,
                    headers: None,
                    method: None,
                    body: None,
                    deduplication: None,
                })
                .is_err(),
                "expected error for url {bad_url:?}"
            );
        }

        // Invalid method
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: None,
                headers: None,
                method: Some("DELETE".into()),
                body: None,
                deduplication: None,
            })
            .is_err()
        );

        // CRLF in headers or token
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: Some("tok\r\nEvil: 1".into()),
                headers: None,
                method: None,
                body: None,
                deduplication: None,
            })
            .is_err()
        );
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: None,
                headers: Some(HashMap::from([("X-Bad".into(), "val\r\nEvil: 1".into())])),
                method: None,
                body: None,
                deduplication: None,
            })
            .is_err()
        );
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: None,
                headers: Some(HashMap::from([("X-Bad\nName".into(), "val".into())])),
                method: None,
                body: None,
                deduplication: None,
            })
            .is_err()
        );
    }

    #[test]
    fn global_ban_template_substitution_sanitizes_url_and_json() {
        let gb = GlobalBan::compile(GlobalBanConfig {
            url:
                "https://panel.example.com/api/users/{uuid}/ban?email={email}&ip={ip}&d={duration}"
                    .into(),
            token: None,
            headers: None,
            method: None,
            body: Some(
                r#"{"email":"{email}","uuid":"{uuid}","ip":"{ip}","dur":{duration}}"#.into(),
            ),
            deduplication: None,
        })
        .unwrap();

        let rendered_path = gb.render_path(
            "../admin\r\n@example.com",
            "550e8400-e29b-41d4-a716-446655440000",
            "198.51.100.7",
            1800,
        );
        assert!(!rendered_path.contains('\r'));
        assert!(!rendered_path.contains('\n'));
        assert!(!rendered_path.contains(".."));
        assert!(rendered_path.contains("/api/users/550e8400-e29b-41d4-a716-446655440000/ban?"));
        assert!(rendered_path.contains("ip=198.51.100.7"));
        assert!(rendered_path.contains("d=1800"));

        let rendered_body = gb.render_body(
            "a\"b\nc@example.com",
            "550e8400-e29b-41d4-a716-446655440000",
            "198.51.100.7",
            1800,
        );
        let parsed: serde_json::Value = serde_json::from_str(&rendered_body).unwrap();
        assert_eq!(parsed["email"], "a\"b\nc@example.com");
        assert_eq!(parsed["uuid"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(parsed["ip"], "198.51.100.7");
        assert_eq!(parsed["dur"], 1800);

        // Default body when body template is omitted
        let gb_default = GlobalBan::compile(GlobalBanConfig {
            url: "https://panel.example.com/ban".into(),
            token: None,
            headers: None,
            method: None,
            body: None,
            deduplication: None,
        })
        .unwrap();
        let default_body = gb_default.render_body(
            "alice@example.com",
            "550e8400-e29b-41d4-a716-446655440000",
            "198.51.100.7",
            900,
        );
        let parsed_default: serde_json::Value = serde_json::from_str(&default_body).unwrap();
        assert_eq!(parsed_default["email"], "alice@example.com");
        assert_eq!(
            parsed_default["uuid"],
            "550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(parsed_default["ip"], "198.51.100.7");
        assert_eq!(parsed_default["banScope"], "global");
        assert_eq!(parsed_default["banDurationSec"], 900);
        assert_eq!(parsed_default["reason"], "torrent");
        assert!(parsed_default["ts"].as_u64().is_some());
    }

    #[test]
    fn webhook_compile_accepts_http_https_and_abstract_socket() {
        assert!(
            Webhook::compile(WebhookConfig {
                url: "@remnanode:/internal/webhook?token=abc".into(),
                deduplication: 0,
                headers: None,
            })
            .is_ok()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "http://127.0.0.1:8080/hook".into(),
                deduplication: 10,
                headers: Some(HashMap::from([("X-Token".into(), "secret".into())])),
            })
            .is_ok()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "https://hooks.example.com/v1/route".into(),
                deduplication: 0,
                headers: None,
            })
            .is_ok()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "ftp://hooks.example.com/v1".into(),
                deduplication: 0,
                headers: None,
            })
            .is_err()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "http://127.0.0.1:8080/hook".into(),
                deduplication: 0,
                headers: Some(HashMap::from([("X-Bad".into(), "val\r\nEvil: 1".into())])),
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn webhook_fire_delivers_http_post_with_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hook = Webhook::compile(WebhookConfig {
            url: format!("http://{addr}/events?src=xrust"),
            deduplication: 0,
            headers: Some(HashMap::from([("X-Hook-Secret".into(), "s3cr3t".into())])),
        })
        .unwrap();
        let flow = Flow {
            inbound: "vless-in",
            email: "bob@example.com",
            id: Uuid::nil(),
            route: 0,
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 54321),
            listener: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        };
        let target = Target {
            host: crate::routing::Host::Name("example.com".into()),
            port: 443,
        };
        hook.fire(
            flow,
            0,
            "vless",
            "tls",
            "tcp",
            &target,
            &target,
            "direct",
            BanScope::Local,
            0,
        );
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("POST /events?src=xrust HTTP/1.1\r\n"));
        assert!(req.contains("X-Hook-Secret: s3cr3t\r\n"));
        assert!(req.contains("\"email\":\"bob@example.com\""));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn global_ban_fire_delivers_http_and_deduplicates() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gb = GlobalBan::compile(GlobalBanConfig {
            url: format!("http://{addr}/api/ban/{{uuid}}"),
            token: Some("tok123".into()),
            headers: Some(HashMap::from([("X-Node".into(), "edge-1".into())])),
            method: Some("POST".into()),
            body: None,
            deduplication: Some(60),
        })
        .unwrap();
        let id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let flow = Flow {
            inbound: "vless-in",
            email: "charlie@example.com",
            id,
            route: 0,
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)), 40000),
            listener: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        };
        gb.fire(flow, 1800);
        // Immediate second fire must be deduplicated.
        gb.fire(flow, 1800);
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("POST /api/ban/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1\r\n"));
        assert!(req.contains("Authorization: Bearer tok123\r\n"));
        assert!(req.contains("X-Node: edge-1\r\n"));
        assert!(req.contains("\"email\":\"charlie@example.com\""));
        assert!(req.contains("\"banScope\":\"global\""));
        assert!(req.contains("\"banDurationSec\":1800"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(gb.seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn framing_and_hop_by_hop_custom_headers_are_rejected() {
        for forbidden in [
            "Content-Length",
            "content-length",
            "Transfer-Encoding",
            "TRANSFER-ENCODING",
            "Connection",
            "connection",
        ] {
            assert!(
                Webhook::compile(WebhookConfig {
                    url: "http://127.0.0.1:8080/hook".into(),
                    deduplication: 0,
                    headers: Some(HashMap::from([(forbidden.into(), "1".into())])),
                })
                .is_err(),
                "expected Webhook::compile to reject {forbidden:?}"
            );
            assert!(
                GlobalBan::compile(GlobalBanConfig {
                    url: "https://panel.example.com/ban".into(),
                    token: None,
                    headers: Some(HashMap::from([(forbidden.into(), "1".into())])),
                    method: None,
                    body: None,
                    deduplication: None,
                })
                .is_err(),
                "expected GlobalBan::compile to reject {forbidden:?}"
            );
        }
    }

    #[test]
    fn custom_headers_suppress_duplicate_host_content_type_and_authorization() {
        let custom = vec![
            ("host".to_owned(), "override.example.com".to_owned()),
            (
                "content-type".to_owned(),
                "application/merge-patch+json".to_owned(),
            ),
            ("AUTHORIZATION".to_owned(), "ApiKey custom".to_owned()),
        ];
        let req = String::from_utf8(build_http_request(
            "POST",
            "/ban",
            "default.example.com",
            Some("default-token"),
            &custom,
            b"{}",
        ))
        .unwrap();
        let lower = req.to_ascii_lowercase();
        assert_eq!(lower.matches("\r\nhost:").count(), 1, "{req}");
        assert_eq!(lower.matches("\r\ncontent-type:").count(), 1, "{req}");
        assert_eq!(lower.matches("\r\nauthorization:").count(), 1, "{req}");
        assert!(req.contains("host: override.example.com\r\n"), "{req}");
        assert!(
            req.contains("content-type: application/merge-patch+json\r\n"),
            "{req}"
        );
        assert!(req.contains("AUTHORIZATION: ApiKey custom\r\n"), "{req}");
        assert!(!req.contains("default.example.com"), "{req}");
        assert!(!req.contains("Bearer default-token"), "{req}");
    }

    #[test]
    fn single_pass_template_expansion_prevents_placeholder_injection() {
        let gb = GlobalBan::compile(GlobalBanConfig {
            url: "https://panel.example.com/ban?email={email}&uuid={uuid}&ip={ip}&d={duration}"
                .into(),
            token: None,
            headers: None,
            method: None,
            body: Some(
                r#"{"email":"{email}","uuid":"{uuid}","ip":"{ip}","dur":{duration}}"#.into(),
            ),
            deduplication: None,
        })
        .unwrap();

        let tricky_email = "user+{uuid}+{ip}+{duration}@example.com";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let ip = "198.51.100.9";
        let dur = 1800;

        let body = gb.render_body(tricky_email, uuid, ip, dur);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["email"], tricky_email);
        assert_eq!(parsed["uuid"], uuid);
        assert_eq!(parsed["ip"], ip);
        assert_eq!(parsed["dur"], dur);

        let path = gb.render_path(tricky_email, uuid, ip, dur);
        assert!(path.contains("email=user%2B%7Buuid%7D%2B%7Bip%7D%2B%7Bduration%7D%40example.com"));
        assert!(path.contains(&format!("&uuid={uuid}&ip={ip}&d={dur}")));
    }

    #[test]
    fn parse_http_url_rejects_control_chars_strips_fragment_and_handles_ipv6_and_query() {
        // Control characters rejected
        for ctrl in [
            "http://example.com/hook\x00",
            "http://example.com/hook\x07",
            "http://example.com/hook\x1f",
            "http://example.com/hook\x7f",
            "http://example.com/hook#frag\x00",
        ] {
            assert!(
                parse_http_url(ctrl).is_err(),
                "expected control char rejection for {ctrl:?}"
            );
        }

        // #fragment stripped per RFC 9110 §7.1
        let (https, host, port, host_header, path) =
            parse_http_url("https://example.com/v1/hook?k=v#section").unwrap();
        assert!(https);
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        assert_eq!(host_header, "example.com");
        assert_eq!(path, "/v1/hook?k=v");

        let (https, host, port, host_header, path) =
            parse_http_url("http://host:8080?k=v#frag").unwrap();
        assert!(!https);
        assert_eq!(host, "host");
        assert_eq!(port, 8080);
        assert_eq!(host_header, "host:8080");
        assert_eq!(path, "/?k=v");

        let (https, host, port, host_header, path) =
            parse_http_url("http://[::1]/hook#frag").unwrap();
        assert!(!https);
        assert_eq!(host, "::1");
        assert_eq!(port, 80);
        assert_eq!(host_header, "[::1]");
        assert_eq!(path, "/hook");

        let (https, host, port, host_header, path) =
            parse_http_url("https://[::1]:8443#frag").unwrap();
        assert!(https);
        assert_eq!(host, "::1");
        assert_eq!(port, 8443);
        assert_eq!(host_header, "[::1]:8443");
        assert_eq!(path, "/");
    }

    #[tokio::test]
    async fn send_json_post_delivers_payload_and_checks_status() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/notify?a=1#frag");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            req
        });

        send_json_post(&url, br#"{"ok":true}"#, Duration::from_secs(2))
            .await
            .unwrap();
        let req = server.await.unwrap();
        assert!(req.starts_with("POST /notify?a=1 HTTP/1.1\r\n"), "{req}");
        assert!(!req.contains("#frag"), "{req}");
        assert!(req.contains("{\"ok\":true}"), "{req}");
    }
}
