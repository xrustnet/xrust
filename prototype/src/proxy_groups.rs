//! Client subscriptions (`proxy-providers`) and Clash / sing-box `proxy-groups`
//! (`select`, `url-test`, `fallback`, `load-balance`).
//!
//! Provides:
//! - Configuration types [`ProxyGroupConfig`], [`ProxyGroupType`], [`ProxyProviderConfig`],
//!   and [`ProxyProviderKind`] compatible with Clash / sing-box schemas.
//! - Subscription parser ([`parse_subscription`], [`parse_uri`]) supporting base64-encoded
//!   and plain line-separated URI lists for `vless://`, `ss://`, `hysteria2://`, `hy2://`,
//!   `tuic://`, and `anytls://`.
//! - Runtime [`ProxyGroupManager`] with recursive group resolution, cycle protection,
//!   live `select()` switching for Clash API `PUT /proxies/:name`, latency tracking,
//!   and `list_groups()` for `GET /proxies`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

/// Supported proxy-group scheduling strategies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyGroupType {
    /// Manual selection (switchable at runtime via `PUT /proxies/:name`).
    Select,
    /// Automatically selects the lowest-latency alive proxy within `tolerance_ms`.
    UrlTest,
    /// Picks the first alive proxy in configured order.
    Fallback,
    /// Round-robins across all alive proxies.
    LoadBalance,
}

/// Configuration for a single proxy group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyGroupType,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default, alias = "use")]
    pub use_providers: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default = "default_interval_secs", alias = "interval")]
    pub interval_secs: u64,
    #[serde(default = "default_tolerance_ms", alias = "tolerance")]
    pub tolerance_ms: u32,
    #[serde(default = "default_lazy")]
    pub lazy: bool,
}

fn default_interval_secs() -> u64 {
    300
}

fn default_tolerance_ms() -> u32 {
    150
}

fn default_lazy() -> bool {
    true
}

/// Source kind for a subscription `proxy-provider`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyProviderKind {
    Http,
    File,
}

/// Configuration for a subscription `proxy-provider`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProviderConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyProviderKind,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_provider_interval_secs", alias = "interval")]
    pub interval_secs: u64,
}

fn default_provider_interval_secs() -> u64 {
    3600
}

// ============================================================================
// Subscription URI parser
// ============================================================================

/// Supported URI schemes in subscription lists.
const SUPPORTED_SCHEMES: &[&str] = &["vless", "ss", "hysteria2", "hy2", "tuic", "anytls"];

/// A single proxy node parsed from a subscription URI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionNode {
    /// Display name / outbound tag (from `#fragment`, or `scheme://server:port`).
    pub tag: String,
    /// Normalized lowercase scheme (`vless`, `ss`, `hysteria2`, `tuic`, `anytls`).
    pub scheme: String,
    /// Server hostname or IP address (brackets stripped for IPv6).
    pub server: String,
    /// Server port.
    pub port: u16,
    /// Decoded userinfo (e.g. UUID, `method:password`, or password).
    pub user_info: String,
    /// Decoded query parameters.
    pub params: HashMap<String, String>,
    /// Original raw URI line.
    pub raw_uri: String,
}

/// Parse a subscription payload that is either a base64-encoded URI list or a
/// plain line-separated list of proxy URIs.
///
/// Blank lines and `#` comment lines are ignored. Unsupported or malformed lines
/// return an error only if no valid URI is found and the input is non-empty;
/// valid lines are parsed in order.
pub fn parse_subscription(input: &str) -> Result<Vec<SubscriptionNode>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let text = if looks_like_plain_uri_list(trimmed) {
        trimmed.to_owned()
    } else if let Some(decoded) = try_decode_base64_utf8(trimmed) {
        decoded
    } else {
        trimmed.to_owned()
    };

    let mut nodes = Vec::new();
    let mut first_err: Option<anyhow::Error> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_uri(line) {
            Ok(node) => nodes.push(node),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if nodes.is_empty()
        && let Some(err) = first_err
    {
        return Err(err);
    }

    Ok(nodes)
}

/// Parse a single proxy URI (`vless://`, `ss://`, `hysteria2://`, `hy2://`, `tuic://`, `anytls://`).
pub fn parse_uri(uri: &str) -> Result<SubscriptionNode> {
    let raw = uri.trim();
    let (scheme_raw, rest) = raw
        .split_once("://")
        .context("URI missing '://' scheme separator")?;

    let scheme_lower = scheme_raw.to_ascii_lowercase();
    ensure!(
        SUPPORTED_SCHEMES.contains(&scheme_lower.as_str()),
        "unsupported proxy URI scheme: {scheme_raw}"
    );
    let scheme = if scheme_lower == "hy2" {
        "hysteria2".to_owned()
    } else {
        scheme_lower
    };

    // Split optional #fragment
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(decode_percent(f))),
        None => (rest, None),
    };

    // Split optional ?query
    let (authority_and_path, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };

    // For `ss://`, standard RFC 4648 §4 Base64 can contain `'/'` characters in the userinfo
    // (SIP002) or in the entire legacy Base64 payload, so handle `ss://` before stripping paths.
    let (user_info, host_port) = if scheme == "ss" {
        if let Some((u, hp_and_path)) = authority_and_path.rsplit_once('@') {
            let hp = hp_and_path.split_once('/').map_or(hp_and_path, |(h, _)| h);
            let user_info = if !u.contains(':') {
                try_decode_base64_utf8(u)
                    .or_else(|| {
                        let pct = decode_percent(u);
                        try_decode_base64_utf8(&pct)
                    })
                    .unwrap_or_else(|| decode_percent(u))
            } else {
                decode_percent(u)
            };
            (user_info, hp.to_owned())
        } else {
            // Legacy `ss://<base64(method:password@host:port)>` without an unencoded `@`.
            let payload = authority_and_path.trim_end_matches('/');
            let decoded =
                try_decode_base64_utf8(payload).context("invalid legacy base64 shadowsocks URI")?;
            let (u, hp) = decoded
                .rsplit_once('@')
                .context("decoded shadowsocks URI missing '@'")?;
            (u.to_owned(), hp.to_owned())
        }
    } else {
        // Strip optional trailing path (e.g. `hysteria2://pass@host:443/?sni=...`)
        let authority = authority_and_path
            .split_once('/')
            .map_or(authority_and_path, |(a, _)| a);
        if let Some((u, hp)) = authority.rsplit_once('@') {
            (decode_percent(u), hp.to_owned())
        } else {
            (String::new(), authority.to_owned())
        }
    };

    let (server, port) = parse_host_port(&host_port)?;
    let params = query_str.map(parse_query_params).unwrap_or_default();

    let tag = match frag {
        Some(f) if !f.trim().is_empty() => f,
        _ => format!("{scheme}://{server}:{port}"),
    };

    Ok(SubscriptionNode {
        tag,
        scheme,
        server,
        port,
        user_info,
        params,
        raw_uri: raw.to_owned(),
    })
}

fn looks_like_plain_uri_list(s: &str) -> bool {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| {
            l.split_once("://").is_some_and(|(scheme, _)| {
                SUPPORTED_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str())
            })
        })
}

fn try_decode_base64_utf8(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let bytes = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn decode_percent(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn parse_host_port(hp: &str) -> Result<(String, u16)> {
    let hp = hp.trim();
    ensure!(!hp.is_empty(), "empty host:port in URI");

    if let Some(rest) = hp.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .context("invalid IPv6 host:port in URI")?;
        let port: u16 = port_part.parse().context("invalid port in IPv6 URI")?;
        ensure!(!host.is_empty(), "empty IPv6 host in URI");
        Ok((host.to_owned(), port))
    } else {
        let (host, port_part) = hp.rsplit_once(':').context("missing ':port' in URI")?;
        let port: u16 = port_part.parse().context("invalid port in URI")?;
        ensure!(!host.is_empty(), "empty host in URI");
        Ok((host.to_owned(), port))
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(decode_percent(k), decode_percent(v));
    }
    map
}

// ============================================================================
// ProxyGroupManager
// ============================================================================

/// Snapshot of a proxy group's runtime state for Clash API `GET /proxies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProxyGroupStatus {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyGroupType,
    /// Currently active direct member (if any).
    pub now: Option<String>,
    /// All candidate members (configured `proxies` + expanded `use_providers`).
    pub all: Vec<String>,
}

/// Snapshot of a proxy provider's runtime state for Clash API `GET /providers/proxies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProxyProviderStatus {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyProviderKind,
    /// Current node names loaded for this provider.
    pub proxies: Vec<String>,
}

#[derive(Clone)]
struct Candidate {
    tag: Arc<str>,
    nested_group: Option<usize>,
}

enum Visited {
    Mask(u64),
    Vec(Vec<usize>),
}

impl Visited {
    #[inline]
    fn new(group_count: usize) -> Self {
        if group_count <= 64 {
            Self::Mask(0)
        } else {
            Self::Vec(Vec::new())
        }
    }

    #[inline]
    fn enter(&mut self, idx: usize) -> bool {
        match self {
            Self::Mask(mask) => {
                let bit = 1u64 << idx;
                if *mask & bit != 0 {
                    return false;
                }
                *mask |= bit;
                true
            }
            Self::Vec(vec) => {
                if vec.contains(&idx) {
                    return false;
                }
                vec.push(idx);
                true
            }
        }
    }

    #[inline]
    fn leave(&mut self, idx: usize) {
        match self {
            Self::Mask(mask) => *mask &= !(1u64 << idx),
            Self::Vec(vec) => {
                debug_assert_eq!(vec.last().copied(), Some(idx));
                vec.pop();
            }
        }
    }
}

#[derive(Clone)]
enum CachedGroupPick {
    Single(Option<Candidate>),
    Pool(Arc<[Candidate]>),
}

struct CachedGroupEntry {
    manager_id: u64,
    group_idx: usize,
    version: u64,
    pick: CachedGroupPick,
}

const TLS_PG_SETS: usize = 32;
const TLS_PG_MASK: usize = TLS_PG_SETS - 1;

static NEXT_PROXY_GROUP_MANAGER_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static TLS_PG_CACHE: RefCell<Option<Box<[[Option<CachedGroupEntry>; 2]; TLS_PG_SETS]>>> =
        const { RefCell::new(None) };
}

struct UrlTestState {
    sticky: Option<Candidate>,
    cached_version: u64,
    cached_pick: Option<Candidate>,
}

/// Cache-line-padded `AtomicUsize` to isolate write-heavy cursors from
/// read-mostly sibling fields across 128-byte adjacent-line prefetch pairs.
#[repr(align(128))]
struct PaddedUsize(AtomicUsize);

struct GroupState {
    config: ProxyGroupConfig,
    /// Prebuilt expanded candidate members (`config.proxies` + `use_providers`).
    candidates: RwLock<Arc<[Candidate]>>,
    /// Selected member for `Select`.
    selected: RwLock<Option<Candidate>>,
    /// Cached `UrlTest` sticky winner and versioned pick.
    url_test: RwLock<UrlTestState>,
    /// Cached `Fallback` versioned pick.
    fallback_cache: RwLock<(u64, Option<Candidate>)>,
    /// Cached `LoadBalance` versioned alive/untested pool.
    lb_pool: RwLock<(u64, Arc<[Candidate]>)>,
    /// Round-robin cursor for `LoadBalance`.
    rr_cursor: PaddedUsize,
}

/// Manages proxy groups, subscription providers, latency measurements, and
/// recursive target resolution.
pub struct ProxyGroupManager {
    /// Process-unique manager ID for generation-guarded thread-local caching.
    id: u64,
    /// Dense group storage preserving insertion order for `list_groups()`.
    groups: Vec<GroupState>,
    /// Lookup table from group name to dense index in `groups`.
    group_index: HashMap<Box<str>, usize>,
    providers: HashMap<String, ProxyProviderConfig>,
    /// Parsed subscription nodes keyed by provider name.
    provider_nodes: RwLock<HashMap<String, Vec<SubscriptionNode>>>,
    /// Recorded probe delays: `Some(ms)` = alive, `None` = dead/timeout.
    delays: RwLock<HashMap<String, Option<u32>>>,
    /// Monotonic version bumped whenever delays, selections, or provider nodes change.
    version: AtomicU64,
}

impl ProxyGroupManager {
    /// Create a new manager from configured proxy groups and providers.
    pub fn new(groups: Vec<ProxyGroupConfig>, providers: Vec<ProxyProviderConfig>) -> Self {
        let mut dense_configs: Vec<ProxyGroupConfig> = Vec::with_capacity(groups.len());
        let mut group_index: HashMap<Box<str>, usize> = HashMap::with_capacity(groups.len());

        for cfg in groups {
            if let Some(&idx) = group_index.get(cfg.name.as_str()) {
                dense_configs[idx] = cfg;
            } else {
                let idx = dense_configs.len();
                group_index.insert(cfg.name.clone().into_boxed_str(), idx);
                dense_configs.push(cfg);
            }
        }

        let mut dense_groups = Vec::with_capacity(dense_configs.len());
        for cfg in dense_configs {
            let candidates: Arc<[Candidate]> = cfg
                .proxies
                .iter()
                .map(|s| Candidate {
                    tag: Arc::from(s.as_str()),
                    nested_group: group_index.get(s.as_str()).copied(),
                })
                .collect();
            let initial = if cfg.kind == ProxyGroupType::Select {
                candidates.first().cloned()
            } else {
                None
            };
            dense_groups.push(GroupState {
                config: cfg,
                candidates: RwLock::new(candidates),
                selected: RwLock::new(initial),
                url_test: RwLock::new(UrlTestState {
                    sticky: None,
                    cached_version: 0,
                    cached_pick: None,
                }),
                fallback_cache: RwLock::new((0, None)),
                lb_pool: RwLock::new((0, Arc::from([] as [Candidate; 0]))),
                rr_cursor: PaddedUsize(AtomicUsize::new(0)),
            });
        }

        let provider_map: HashMap<String, ProxyProviderConfig> =
            providers.into_iter().map(|p| (p.name.clone(), p)).collect();

        Self {
            id: NEXT_PROXY_GROUP_MANAGER_ID.fetch_add(1, Ordering::Relaxed),
            groups: dense_groups,
            group_index,
            providers: provider_map,
            provider_nodes: RwLock::new(HashMap::new()),
            delays: RwLock::new(HashMap::new()),
            version: AtomicU64::new(1),
        }
    }

    fn build_candidates(
        config: &ProxyGroupConfig,
        pnodes: &HashMap<String, Vec<SubscriptionNode>>,
        group_index: &HashMap<Box<str>, usize>,
    ) -> Arc<[Candidate]> {
        let mut total = config.proxies.len();
        for prov in &config.use_providers {
            if let Some(nodes) = pnodes.get(prov) {
                total += nodes.len();
            }
        }
        let mut out: Vec<Candidate> = Vec::with_capacity(total);
        for p in &config.proxies {
            out.push(Candidate {
                tag: Arc::from(p.as_str()),
                nested_group: group_index.get(p.as_str()).copied(),
            });
        }
        for prov in &config.use_providers {
            if let Some(nodes) = pnodes.get(prov) {
                for node in nodes {
                    out.push(Candidate {
                        tag: Arc::from(node.tag.as_str()),
                        nested_group: group_index.get(node.tag.as_str()).copied(),
                    });
                }
            }
        }
        Arc::from(out)
    }

    /// Replace the parsed nodes for a registered `proxy-provider`.
    pub fn update_provider_nodes(
        &self,
        provider: &str,
        nodes: Vec<SubscriptionNode>,
    ) -> Result<()> {
        ensure!(
            self.providers.contains_key(provider),
            "unknown proxy-provider: {provider}"
        );
        {
            let mut pnodes = self
                .provider_nodes
                .write()
                .expect("provider_nodes lock poisoned");
            pnodes.insert(provider.to_owned(), nodes);
            for state in &self.groups {
                if state.config.use_providers.iter().any(|p| p == provider) {
                    let rebuilt = Self::build_candidates(&state.config, &pnodes, &self.group_index);
                    let mut candidates_guard =
                        state.candidates.write().expect("candidates lock poisoned");
                    if state.config.kind == ProxyGroupType::Select {
                        let mut sel = state.selected.write().expect("selected lock poisoned");
                        let next = sel
                            .as_ref()
                            .and_then(|s| {
                                rebuilt
                                    .iter()
                                    .find(|c| c.tag.as_ref() == s.tag.as_ref())
                                    .cloned()
                            })
                            .or_else(|| rebuilt.first().cloned());
                        *sel = next;
                    }
                    *candidates_guard = rebuilt;
                }
            }
            self.version.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Live-switch the active proxy for a `select` group (Clash API `PUT /proxies/:name`).
    pub fn select(&self, group: &str, proxy: &str) -> Result<()> {
        let &idx = self
            .group_index
            .get(group)
            .with_context(|| format!("unknown proxy group: {group}"))?;
        let state = &self.groups[idx];

        if state.config.kind != ProxyGroupType::Select {
            bail!(
                "proxy group '{group}' is {:?}, not Select",
                state.config.kind
            );
        }

        // Hold `candidates.read()` across the `selected.write()` update (matching
        // `update_provider_nodes`'s `candidates -> selected` lock order) so a concurrent
        // provider refresh cannot invalidate `chosen` before it is stored.
        let candidates = state.candidates.read().expect("candidates lock poisoned");
        let chosen = candidates
            .iter()
            .find(|c| c.tag.as_ref() == proxy)
            .cloned()
            .with_context(|| format!("proxy '{proxy}' is not a member of group '{group}'"))?;

        {
            let mut sel = state.selected.write().expect("selected lock poisoned");
            *sel = Some(chosen);
            self.version.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Record a health-check / URL-test latency result for `proxy`.
    ///
    /// Pass `Some(delay_ms)` when alive, or `None` when unreachable / timed out.
    pub fn record_delay(&self, proxy: &str, delay_ms: Option<u32>) {
        let mut map = self.delays.write().expect("delays lock poisoned");
        let changed = if let Some(slot) = map.get_mut(proxy) {
            if *slot == delay_ms {
                false
            } else {
                *slot = delay_ms;
                true
            }
        } else {
            map.insert(proxy.to_owned(), delay_ms);
            true
        };
        if changed {
            self.version.fetch_add(1, Ordering::Release);
        }
    }

    /// Recursively resolve `tag` to a leaf outbound tag as `Arc<str>` if `tag` is a known
    /// proxy group, with cycle protection.
    ///
    /// - If `tag` is not a known group, returns `None` with zero heap allocation.
    /// - If a cycle is encountered or a group has no viable candidate, returns `None`.
    pub fn resolve_group_arc(&self, tag: &str) -> Option<Arc<str>> {
        let &first_idx = self.group_index.get(tag)?;
        self.resolve_from_index(first_idx)
    }

    /// Recursively resolve `tag` to a leaf outbound tag as `Arc<str>`, with cycle protection.
    ///
    /// - If `tag` is not a known group, returns `Some(Arc::from(tag))`.
    /// - If a cycle is encountered or a group has no viable candidate, returns `None`.
    pub fn resolve_arc(&self, tag: &str) -> Option<Arc<str>> {
        let Some(&first_idx) = self.group_index.get(tag) else {
            return Some(Arc::from(tag));
        };
        self.resolve_from_index(first_idx)
    }

    fn resolve_from_index(&self, first_idx: usize) -> Option<Arc<str>> {
        let cur_ver = self.version.load(Ordering::Acquire);
        let mut visited = Visited::new(self.groups.len());
        self.resolve_recursive(first_idx, cur_ver, &mut visited)
    }

    fn resolve_recursive(
        &self,
        idx: usize,
        cur_ver: u64,
        visited: &mut Visited,
    ) -> Option<Arc<str>> {
        if !visited.enter(idx) {
            return None;
        }
        let result = self.resolve_entered(idx, cur_ver, visited);
        visited.leave(idx);
        result
    }

    fn resolve_entered(&self, idx: usize, cur_ver: u64, visited: &mut Visited) -> Option<Arc<str>> {
        let primary = self.pick_member_cached(idx, cur_ver)?;
        match primary.nested_group {
            None => Some(primary.tag),
            Some(child_idx) => {
                if let Some(leaf) = self.resolve_recursive(child_idx, cur_ver, visited) {
                    return Some(leaf);
                }
                self.resolve_failover_candidates(idx, cur_ver, &primary.tag, visited)
            }
        }
    }

    #[cold]
    fn resolve_failover_candidates(
        &self,
        idx: usize,
        cur_ver: u64,
        failed_tag: &str,
        visited: &mut Visited,
    ) -> Option<Arc<str>> {
        let state = &self.groups[idx];
        let ordered: Vec<Candidate> = match state.config.kind {
            ProxyGroupType::Select => return None,
            ProxyGroupType::Fallback => {
                let candidates = self.candidates_arc(state);
                let delays = self.delays.read().expect("delays lock poisoned");
                let mut out = Vec::with_capacity(candidates.len());
                for c in candidates.iter() {
                    if c.tag.as_ref() != failed_tag
                        && matches!(delays.get(c.tag.as_ref()), Some(Some(_)))
                    {
                        out.push(c.clone());
                    }
                }
                for c in candidates.iter() {
                    if c.tag.as_ref() != failed_tag && !delays.contains_key(c.tag.as_ref()) {
                        out.push(c.clone());
                    }
                }
                out
            }
            ProxyGroupType::UrlTest => {
                let sticky = state
                    .url_test
                    .read()
                    .expect("url_test lock poisoned")
                    .sticky
                    .clone();
                let candidates = self.candidates_arc(state);
                let delays = self.delays.read().expect("delays lock poisoned");
                let mut alive: Vec<(u32, usize, Candidate)> = Vec::new();
                for (pos, c) in candidates.iter().enumerate() {
                    if c.tag.as_ref() != failed_tag
                        && let Some(Some(ms)) = delays.get(c.tag.as_ref())
                    {
                        alive.push((*ms, pos, c.clone()));
                    }
                }
                alive.sort_unstable_by_key(|(ms, pos, _)| (*ms, *pos));
                let mut out: Vec<Candidate> = Vec::with_capacity(candidates.len());
                if let Some((best_ms, _, _)) = alive.first()
                    && let Some(ref cur) = sticky
                    && cur.tag.as_ref() != failed_tag
                    && let Some(sticky_pos) = alive.iter().position(|(ms, _, c)| {
                        c.tag.as_ref() == cur.tag.as_ref()
                            && *ms <= best_ms.saturating_add(state.config.tolerance_ms)
                    })
                {
                    out.push(alive.remove(sticky_pos).2);
                }
                out.extend(alive.into_iter().map(|(_, _, c)| c));
                for c in candidates.iter() {
                    if c.tag.as_ref() != failed_tag && !delays.contains_key(c.tag.as_ref()) {
                        out.push(c.clone());
                    }
                }
                out
            }
            ProxyGroupType::LoadBalance => {
                let (_, pool) = self.pick_load_balance_pool(state, cur_ver);
                let mut out = Vec::with_capacity(pool.len());
                if !pool.is_empty() {
                    let start = pool
                        .iter()
                        .position(|c| c.tag.as_ref() == failed_tag)
                        .map_or(0, |p| (p + 1) % pool.len());
                    for offset in 0..pool.len() {
                        let c = &pool[(start + offset) % pool.len()];
                        if c.tag.as_ref() != failed_tag {
                            out.push(c.clone());
                        }
                    }
                }
                // Also allow untested fallbacks if every candidate in an alive-only pool
                // was an unresolvable nested group.
                let candidates = self.candidates_arc(state);
                let delays = self.delays.read().expect("delays lock poisoned");
                for c in candidates.iter() {
                    if c.tag.as_ref() != failed_tag
                        && !delays.contains_key(c.tag.as_ref())
                        && !pool.iter().any(|p| p.tag.as_ref() == c.tag.as_ref())
                    {
                        out.push(c.clone());
                    }
                }
                out
            }
        };

        for cand in ordered {
            match cand.nested_group {
                None => return Some(cand.tag),
                Some(child_idx) => {
                    if let Some(leaf) = self.resolve_recursive(child_idx, cur_ver, visited) {
                        return Some(leaf);
                    }
                }
            }
        }
        None
    }

    /// Recursively resolve `tag` to a leaf outbound tag, with cycle protection.
    ///
    /// - If `tag` is not a known group, returns `Some(tag.to_owned())`.
    /// - If a cycle is encountered or a group has no viable candidate, returns `None`.
    pub fn resolve(&self, tag: &str) -> Option<String> {
        let Some(&first_idx) = self.group_index.get(tag) else {
            return Some(tag.to_owned());
        };
        self.resolve_from_index(first_idx).map(|s| s.to_string())
    }

    /// Returns `true` if a proxy group with the given name is registered.
    pub fn contains_group(&self, name: &str) -> bool {
        self.group_index.contains_key(name)
    }

    /// Returns `true` if neither proxy groups nor proxy providers are configured.
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.providers.is_empty()
    }

    /// Return status snapshots for all configured proxy providers (for Clash API `GET /providers/proxies`).
    pub fn list_providers(&self) -> Vec<ProxyProviderStatus> {
        let pnodes = self
            .provider_nodes
            .read()
            .expect("provider_nodes lock poisoned");
        let mut out: Vec<ProxyProviderStatus> = self
            .providers
            .values()
            .map(|cfg| {
                let proxies = pnodes
                    .get(&cfg.name)
                    .map(|nodes| nodes.iter().map(|n| n.tag.clone()).collect())
                    .unwrap_or_default();
                ProxyProviderStatus {
                    name: cfg.name.clone(),
                    kind: cfg.kind,
                    proxies,
                }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Return status snapshots for all configured groups (for Clash API `GET /proxies`).
    pub fn list_groups(&self) -> Vec<ProxyGroupStatus> {
        self.groups
            .iter()
            .map(|state| {
                let candidates = self.candidates_arc(state);
                let now = self
                    .peek_current_member(state, &candidates)
                    .map(|c| c.tag.to_string());
                let all = candidates.iter().map(|c| c.tag.to_string()).collect();
                ProxyGroupStatus {
                    name: state.config.name.clone(),
                    kind: state.config.kind,
                    now,
                    all,
                }
            })
            .collect()
    }

    #[inline]
    fn candidates_arc(&self, state: &GroupState) -> Arc<[Candidate]> {
        Arc::clone(&state.candidates.read().expect("candidates lock poisoned"))
    }

    #[inline]
    fn select_from_cached(&self, group_idx: usize, pick: &CachedGroupPick) -> Option<Candidate> {
        match pick {
            CachedGroupPick::Single(cand) => cand.clone(),
            CachedGroupPick::Pool(pool) => {
                if pool.is_empty() {
                    return None;
                }
                let slot = self.groups[group_idx]
                    .rr_cursor
                    .0
                    .fetch_add(1, Ordering::Relaxed)
                    % pool.len();
                Some(pool[slot].clone())
            }
        }
    }

    #[inline]
    fn pick_member_cached(&self, group_idx: usize, cur_ver: u64) -> Option<Candidate> {
        let set_idx = (self.id as usize).wrapping_mul(31).wrapping_add(group_idx) & TLS_PG_MASK;
        let fast = TLS_PG_CACHE.with(|cell| {
            let cache_opt = cell.try_borrow().ok()?;
            let sets = cache_opt.as_deref()?;
            let entry = sets[set_idx][0].as_ref()?;
            if entry.manager_id == self.id
                && entry.group_idx == group_idx
                && entry.version == cur_ver
            {
                Some(self.select_from_cached(group_idx, &entry.pick))
            } else {
                None
            }
        });
        if let Some(hit) = fast {
            return hit;
        }
        self.pick_member_slow(group_idx, cur_ver)
    }

    #[cold]
    #[inline(never)]
    fn pick_member_slow(&self, group_idx: usize, cur_ver: u64) -> Option<Candidate> {
        let set_idx = (self.id as usize).wrapping_mul(31).wrapping_add(group_idx) & TLS_PG_MASK;
        TLS_PG_CACHE.with(|cell| {
            let Ok(mut cache_opt) = cell.try_borrow_mut() else {
                let (_, pick) = self.load_group_pick(group_idx, cur_ver);
                return self.select_from_cached(group_idx, &pick);
            };
            let sets =
                cache_opt.get_or_insert_with(|| Box::new([const { [None, None] }; TLS_PG_SETS]));
            let ways = &mut sets[set_idx];

            if let Some(entry) = ways[0].as_mut()
                && entry.manager_id == self.id
                && entry.group_idx == group_idx
            {
                if entry.version != cur_ver {
                    let (fresh_ver, pick) = self.load_group_pick(group_idx, cur_ver);
                    entry.version = fresh_ver;
                    entry.pick = pick;
                }
                return self.select_from_cached(group_idx, &entry.pick);
            }

            if let Some(entry) = ways[1].as_mut()
                && entry.manager_id == self.id
                && entry.group_idx == group_idx
            {
                if entry.version != cur_ver {
                    let (fresh_ver, pick) = self.load_group_pick(group_idx, cur_ver);
                    entry.version = fresh_ver;
                    entry.pick = pick;
                }
                ways.swap(0, 1);
                return self.select_from_cached(group_idx, &ways[0].as_ref().unwrap().pick);
            }

            let (fresh_ver, pick) = self.load_group_pick(group_idx, cur_ver);
            let result = self.select_from_cached(group_idx, &pick);
            ways.swap(0, 1);
            ways[0] = Some(CachedGroupEntry {
                manager_id: self.id,
                group_idx,
                version: fresh_ver,
                pick,
            });
            result
        })
    }

    fn load_group_pick(&self, group_idx: usize, cur_ver: u64) -> (u64, CachedGroupPick) {
        let state = &self.groups[group_idx];
        match state.config.kind {
            ProxyGroupType::Select => {
                let guard = state.selected.read().expect("selected lock poisoned");
                let fresh_ver = self.version.load(Ordering::Acquire);
                (fresh_ver, CachedGroupPick::Single(guard.clone()))
            }
            ProxyGroupType::UrlTest => {
                let (ver, pick) = self.pick_url_test(state, cur_ver);
                (ver, CachedGroupPick::Single(pick))
            }
            ProxyGroupType::Fallback => {
                let (ver, pick) = self.pick_fallback(state, cur_ver);
                (ver, CachedGroupPick::Single(pick))
            }
            ProxyGroupType::LoadBalance => {
                let (ver, pool) = self.pick_load_balance_pool(state, cur_ver);
                (ver, CachedGroupPick::Pool(pool))
            }
        }
    }

    fn peek_current_member(
        &self,
        state: &GroupState,
        candidates: &[Candidate],
    ) -> Option<Candidate> {
        if candidates.is_empty() {
            return None;
        }
        match state.config.kind {
            ProxyGroupType::Select => {
                let sel = state
                    .selected
                    .read()
                    .expect("selected lock poisoned")
                    .clone();
                match sel {
                    Some(ref s) if candidates.iter().any(|c| c.tag.as_ref() == s.tag.as_ref()) => {
                        Some(s.clone())
                    }
                    _ => candidates.first().cloned(),
                }
            }
            ProxyGroupType::UrlTest => {
                let cur_ver = self.version.load(Ordering::Acquire);
                let sticky = {
                    let ut = state.url_test.read().expect("url_test lock poisoned");
                    if ut.cached_version >= cur_ver {
                        return ut.cached_pick.clone();
                    }
                    ut.sticky.clone()
                };
                let delays = self.delays.read().expect("delays lock poisoned");
                let (_, pick) = Self::compute_url_test(
                    candidates,
                    &delays,
                    state.config.tolerance_ms,
                    sticky.as_ref(),
                );
                pick
            }
            ProxyGroupType::Fallback => {
                let cur_ver = self.version.load(Ordering::Acquire);
                {
                    let fb = state
                        .fallback_cache
                        .read()
                        .expect("fallback_cache lock poisoned");
                    if fb.0 >= cur_ver {
                        return fb.1.clone();
                    }
                }
                let delays = self.delays.read().expect("delays lock poisoned");
                Self::compute_fallback(candidates, &delays)
            }
            ProxyGroupType::LoadBalance => {
                let cur_ver = self.version.load(Ordering::Acquire);
                {
                    let lb = state.lb_pool.read().expect("lb_pool lock poisoned");
                    if lb.0 >= cur_ver {
                        return if lb.1.is_empty() {
                            None
                        } else {
                            let idx = state.rr_cursor.0.load(Ordering::Relaxed) % lb.1.len();
                            Some(lb.1[idx].clone())
                        };
                    }
                }
                let pool = self.compute_alive_or_untested(candidates);
                if pool.is_empty() {
                    None
                } else {
                    let idx = state.rr_cursor.0.load(Ordering::Relaxed) % pool.len();
                    Some(pool[idx].clone())
                }
            }
        }
    }

    fn compute_url_test(
        candidates: &[Candidate],
        delays: &HashMap<String, Option<u32>>,
        tolerance_ms: u32,
        current_sticky: Option<&Candidate>,
    ) -> (Option<Candidate>, Option<Candidate>) {
        let mut best: Option<(&Candidate, u32)> = None;
        for c in candidates {
            if let Some(Some(ms)) = delays.get(c.tag.as_ref()) {
                if best.is_none_or(|(_, best_ms)| *ms < best_ms) {
                    best = Some((c, *ms));
                }
            }
        }

        if let Some((best_cand, best_ms)) = best {
            if let Some(current) = current_sticky {
                if candidates
                    .iter()
                    .any(|c| c.tag.as_ref() == current.tag.as_ref())
                {
                    if let Some(Some(cur_ms)) = delays.get(current.tag.as_ref()) {
                        if *cur_ms <= best_ms.saturating_add(tolerance_ms) {
                            return (Some(current.clone()), Some(current.clone()));
                        }
                    }
                }
            }
            return (Some(best_cand.clone()), Some(best_cand.clone()));
        }

        // No candidate has an alive measurement yet: fall back to first untested candidate,
        // preserving any existing sticky member.
        let pick = candidates
            .iter()
            .find(|c| !delays.contains_key(c.tag.as_ref()))
            .cloned();
        (current_sticky.cloned(), pick)
    }

    fn pick_url_test(&self, state: &GroupState, cur_ver: u64) -> (u64, Option<Candidate>) {
        let prev_sticky = {
            let ut = state.url_test.read().expect("url_test lock poisoned");
            if ut.cached_version >= cur_ver {
                return (ut.cached_version, ut.cached_pick.clone());
            }
            ut.sticky.clone()
        };

        let candidates = self.candidates_arc(state);
        if candidates.is_empty() {
            let mut ut = state.url_test.write().expect("url_test lock poisoned");
            if ut.cached_version < cur_ver {
                ut.cached_version = cur_ver;
                ut.cached_pick = None;
            }
            return (ut.cached_version, ut.cached_pick.clone());
        }

        let (new_sticky, pick) = {
            let delays = self.delays.read().expect("delays lock poisoned");
            Self::compute_url_test(
                &candidates,
                &delays,
                state.config.tolerance_ms,
                prev_sticky.as_ref(),
            )
        };

        let mut ut = state.url_test.write().expect("url_test lock poisoned");
        if ut.cached_version >= cur_ver {
            return (ut.cached_version, ut.cached_pick.clone());
        }
        ut.sticky = new_sticky;
        ut.cached_version = cur_ver;
        ut.cached_pick = pick.clone();
        (cur_ver, pick)
    }

    fn compute_fallback(
        candidates: &[Candidate],
        delays: &HashMap<String, Option<u32>>,
    ) -> Option<Candidate> {
        // First explicitly alive candidate in configured order.
        if let Some(alive) = candidates
            .iter()
            .find(|c| matches!(delays.get(c.tag.as_ref()), Some(Some(_))))
        {
            return Some(alive.clone());
        }

        // Otherwise, first untested candidate (if any).
        candidates
            .iter()
            .find(|c| !delays.contains_key(c.tag.as_ref()))
            .cloned()
    }

    fn pick_fallback(&self, state: &GroupState, cur_ver: u64) -> (u64, Option<Candidate>) {
        {
            let fb = state
                .fallback_cache
                .read()
                .expect("fallback_cache lock poisoned");
            if fb.0 >= cur_ver {
                return (fb.0, fb.1.clone());
            }
        }

        let candidates = self.candidates_arc(state);
        let pick = if candidates.is_empty() {
            None
        } else {
            let delays = self.delays.read().expect("delays lock poisoned");
            Self::compute_fallback(&candidates, &delays)
        };

        let mut fb = state
            .fallback_cache
            .write()
            .expect("fallback_cache lock poisoned");
        if fb.0 < cur_ver {
            *fb = (cur_ver, pick);
        }
        (fb.0, fb.1.clone())
    }

    fn pick_load_balance_pool(&self, state: &GroupState, cur_ver: u64) -> (u64, Arc<[Candidate]>) {
        {
            let lb = state.lb_pool.read().expect("lb_pool lock poisoned");
            if lb.0 >= cur_ver {
                return (lb.0, Arc::clone(&lb.1));
            }
        }

        let candidates = self.candidates_arc(state);
        let pool: Arc<[Candidate]> = if candidates.is_empty() {
            Arc::from([] as [Candidate; 0])
        } else {
            Arc::from(self.compute_alive_or_untested(&candidates))
        };

        let mut lb = state.lb_pool.write().expect("lb_pool lock poisoned");
        if lb.0 < cur_ver {
            *lb = (cur_ver, pool);
        }
        (lb.0, Arc::clone(&lb.1))
    }

    fn compute_alive_or_untested(&self, candidates: &[Candidate]) -> Vec<Candidate> {
        let delays = self.delays.read().expect("delays lock poisoned");
        let alive: Vec<Candidate> = candidates
            .iter()
            .filter(|c| matches!(delays.get(c.tag.as_ref()), Some(Some(_))))
            .cloned()
            .collect();
        if !alive.is_empty() {
            return alive;
        }
        candidates
            .iter()
            .filter(|c| !delays.contains_key(c.tag.as_ref()))
            .cloned()
            .collect()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_group(
        name: &str,
        kind: ProxyGroupType,
        proxies: &[&str],
        tolerance_ms: u32,
    ) -> ProxyGroupConfig {
        ProxyGroupConfig {
            name: name.to_owned(),
            kind,
            proxies: proxies.iter().map(|s| (*s).to_owned()).collect(),
            use_providers: Vec::new(),
            url: Some("https://www.gstatic.com/generate_204".to_owned()),
            interval_secs: 300,
            tolerance_ms,
            lazy: true,
        }
    }

    #[test]
    fn parse_plain_subscription_all_schemes() {
        let ss_userinfo = STANDARD_NO_PAD.encode("aes-256-gcm:secretpass");
        let legacy_ss = STANDARD.encode("chacha20-ietf-poly1305:pw@ss2.example.com:8388");
        let input = format!(
            "\
# comment line
vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=reality&sni=example.com#US%20VLESS
ss://{ss_userinfo}@ss1.example.com:8388#JP-SS
ss://{legacy_ss}#Legacy-SS
hysteria2://my-pass@[2001:db8::1]:8443/?sni=hy.example.com#EU-HY2
hy2://pass2@hy2.example.com:443?insecure=1#SG-HY2
tuic://uuid:pass@tuic.example.com:443?alpn=h3#TUIC-Node
anytls://token123@any.example.com:443?sni=any.example.com#AnyTLS-Node
"
        );

        let nodes = parse_subscription(&input).expect("plain subscription should parse");
        assert_eq!(nodes.len(), 7);

        assert_eq!(nodes[0].scheme, "vless");
        assert_eq!(nodes[0].tag, "US VLESS");
        assert_eq!(nodes[0].server, "vless.example.com");
        assert_eq!(nodes[0].port, 443);
        assert_eq!(
            nodes[0].params.get("security").map(String::as_str),
            Some("reality")
        );

        assert_eq!(nodes[1].scheme, "ss");
        assert_eq!(nodes[1].user_info, "aes-256-gcm:secretpass");
        assert_eq!(nodes[1].tag, "JP-SS");

        assert_eq!(nodes[2].scheme, "ss");
        assert_eq!(nodes[2].user_info, "chacha20-ietf-poly1305:pw");
        assert_eq!(nodes[2].server, "ss2.example.com");
        assert_eq!(nodes[2].port, 8388);
        assert_eq!(nodes[2].tag, "Legacy-SS");

        assert_eq!(nodes[3].scheme, "hysteria2");
        assert_eq!(nodes[3].server, "2001:db8::1");
        assert_eq!(nodes[3].port, 8443);
        assert_eq!(nodes[3].tag, "EU-HY2");

        assert_eq!(nodes[4].scheme, "hysteria2");
        assert_eq!(nodes[4].tag, "SG-HY2");

        assert_eq!(nodes[5].scheme, "tuic");
        assert_eq!(nodes[5].tag, "TUIC-Node");

        assert_eq!(nodes[6].scheme, "anytls");
        assert_eq!(nodes[6].user_info, "token123");
        assert_eq!(nodes[6].tag, "AnyTLS-Node");
    }

    #[test]
    fn parse_base64_subscription() {
        let plain =
            "vless://abc@node1.example.com:443#Node1\nanytls://tok@node2.example.com:443#Node2\n";
        let encoded = STANDARD.encode(plain);
        let nodes = parse_subscription(&encoded).expect("base64 subscription should parse");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "Node1");
        assert_eq!(nodes[1].tag, "Node2");
    }

    #[test]
    fn select_group_and_live_switching() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "PROXY",
                ProxyGroupType::Select,
                &["us-1", "jp-1", "sg-1"],
                0,
            )],
            vec![],
        );

        assert_eq!(mgr.resolve("PROXY").as_deref(), Some("us-1"));

        mgr.select("PROXY", "jp-1").expect("valid switch");
        assert_eq!(mgr.resolve("PROXY").as_deref(), Some("jp-1"));

        // Invalid proxy member
        assert!(mgr.select("PROXY", "nonexistent").is_err());
        // Unknown group
        assert!(mgr.select("NO_SUCH_GROUP", "us-1").is_err());
    }

    #[test]
    fn url_test_picks_lowest_latency_with_tolerance() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "AUTO",
                ProxyGroupType::UrlTest,
                &["n1", "n2", "n3"],
                50,
            )],
            vec![],
        );

        // Before any delays recorded, falls back to first untested.
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n1"));

        mgr.record_delay("n1", Some(120));
        mgr.record_delay("n2", Some(80));
        mgr.record_delay("n3", None); // dead
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n2"));

        // n1 improves to 60ms, but n2 (80ms) is within 50ms tolerance -> stays on n2.
        mgr.record_delay("n1", Some(60));
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n2"));

        // n1 improves to 20ms (80 > 20 + 50) -> switches to n1.
        mgr.record_delay("n1", Some(20));
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n1"));
    }

    #[test]
    fn fallback_picks_first_alive() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "FB",
                ProxyGroupType::Fallback,
                &["a", "b", "c"],
                0,
            )],
            vec![],
        );

        mgr.record_delay("a", None);
        mgr.record_delay("b", Some(200));
        mgr.record_delay("c", Some(40));
        assert_eq!(mgr.resolve("FB").as_deref(), Some("b"));

        // All dead -> None
        mgr.record_delay("b", None);
        mgr.record_delay("c", None);
        assert_eq!(mgr.resolve("FB"), None);
    }

    #[test]
    fn load_balance_round_robins_alive_proxies() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "LB",
                ProxyGroupType::LoadBalance,
                &["a", "b", "c"],
                0,
            )],
            vec![],
        );

        mgr.record_delay("a", Some(30));
        mgr.record_delay("b", None); // dead, must be skipped
        mgr.record_delay("c", Some(50));

        let seq: Vec<_> = (0..4).map(|_| mgr.resolve("LB").unwrap()).collect();
        assert_eq!(seq, vec!["a", "c", "a", "c"]);
    }

    #[test]
    fn nested_groups_and_cycle_protection() {
        let mgr = ProxyGroupManager::new(
            vec![
                make_group("ROOT", ProxyGroupType::Select, &["CHILD", "direct"], 0),
                make_group("CHILD", ProxyGroupType::Fallback, &["node-1"], 0),
                make_group("CYCLE_A", ProxyGroupType::Select, &["CYCLE_B"], 0),
                make_group("CYCLE_B", ProxyGroupType::Select, &["CYCLE_A"], 0),
            ],
            vec![],
        );

        assert_eq!(mgr.resolve("ROOT").as_deref(), Some("node-1"));
        assert_eq!(mgr.resolve("CYCLE_A"), None);
    }

    #[test]
    fn provider_expansion_and_list_groups() {
        let mut group = make_group("SUB_SELECT", ProxyGroupType::Select, &["manual"], 0);
        group.use_providers = vec!["my-sub".to_owned()];

        let provider = ProxyProviderConfig {
            name: "my-sub".to_owned(),
            kind: ProxyProviderKind::Http,
            url: Some("https://example.com/sub".to_owned()),
            path: None,
            interval_secs: 3600,
        };

        let mgr = ProxyGroupManager::new(vec![group], vec![provider]);
        let nodes = parse_subscription(
            "vless://u@h1.example.com:443#Sub1\ntuic://u:p@h2.example.com:443#Sub2",
        )
        .unwrap();
        mgr.update_provider_nodes("my-sub", nodes).unwrap();

        mgr.select("SUB_SELECT", "Sub2").unwrap();
        assert_eq!(mgr.resolve("SUB_SELECT").as_deref(), Some("Sub2"));

        let listed = mgr.list_groups();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "SUB_SELECT");
        assert_eq!(listed[0].now.as_deref(), Some("Sub2"));
        assert_eq!(listed[0].all, vec!["manual", "Sub1", "Sub2"]);
    }

    #[test]
    fn resolve_arc_and_noop_record_delay_versioning() {
        let mgr = ProxyGroupManager::new(
            vec![
                make_group("AUTO", ProxyGroupType::UrlTest, &["n1", "n2"], 50),
                make_group("ROOT", ProxyGroupType::Select, &["AUTO"], 0),
            ],
            vec![],
        );

        let v0 = mgr.version.load(Ordering::Acquire);
        mgr.record_delay("n1", Some(100));
        let v1 = mgr.version.load(Ordering::Acquire);
        assert_eq!(v1, v0 + 1);

        // Recording the identical delay must not bump version.
        mgr.record_delay("n1", Some(100));
        assert_eq!(mgr.version.load(Ordering::Acquire), v1);

        // Read-only list_groups must not mutate cached url_test state.
        let listed = mgr.list_groups();
        assert_eq!(listed[0].now.as_deref(), Some("n1"));
        assert_eq!(mgr.groups[0].url_test.read().unwrap().cached_version, 0);

        // resolve_arc populates cache and resolves nested groups without String alloc.
        assert_eq!(mgr.resolve_arc("ROOT").as_deref(), Some("n1"));
        assert_eq!(mgr.resolve_arc("direct").as_deref(), Some("direct"));
        assert_eq!(mgr.groups[0].url_test.read().unwrap().cached_version, v1);

        // Updating delay bumps version and refreshes cached winner.
        mgr.record_delay("n2", Some(20));
        assert_eq!(mgr.version.load(Ordering::Acquire), v1 + 1);
        assert_eq!(mgr.resolve_arc("ROOT").as_deref(), Some("n2"));
    }

    #[test]
    fn cycle_protection_works_above_64_groups() {
        let mut groups = Vec::with_capacity(66);
        for i in 0..64 {
            groups.push(make_group(
                &format!("G{i}"),
                ProxyGroupType::Select,
                &["leaf"],
                0,
            ));
        }
        groups.push(make_group("C1", ProxyGroupType::Select, &["C2"], 0));
        groups.push(make_group("C2", ProxyGroupType::Select, &["C1"], 0));

        let mgr = ProxyGroupManager::new(groups, vec![]);
        assert_eq!(mgr.resolve_arc("G0").as_deref(), Some("leaf"));
        assert_eq!(mgr.resolve_arc("C1"), None);
    }

    #[test]
    fn select_group_revalidates_selected_on_provider_update() {
        let mut group = make_group("PROV_ONLY", ProxyGroupType::Select, &[], 0);
        group.use_providers = vec!["sub".to_owned()];

        let provider = ProxyProviderConfig {
            name: "sub".to_owned(),
            kind: ProxyProviderKind::Http,
            url: Some("https://example.com/sub".to_owned()),
            path: None,
            interval_secs: 3600,
        };

        let mgr = ProxyGroupManager::new(vec![group], vec![provider]);
        // Initially empty -> None.
        assert_eq!(mgr.resolve_arc("PROV_ONLY"), None);

        // First provider load initializes selected to the first candidate.
        let nodes1 = parse_subscription(
            "vless://u@h1.example.com:443#Sub1\nvless://u@h2.example.com:443#Sub2",
        )
        .unwrap();
        mgr.update_provider_nodes("sub", nodes1).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY").as_deref(), Some("Sub1"));

        // Switch to Sub2, then refresh keeping Sub2 -> selection preserved.
        mgr.select("PROV_ONLY", "Sub2").unwrap();
        let nodes2 = parse_subscription(
            "vless://u@h2.example.com:443#Sub2\nvless://u@h3.example.com:443#Sub3",
        )
        .unwrap();
        mgr.update_provider_nodes("sub", nodes2).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY").as_deref(), Some("Sub2"));

        // Refresh removing Sub2 -> falls back to new first candidate (Sub3).
        let nodes3 = parse_subscription(
            "vless://u@h3.example.com:443#Sub3\nvless://u@h4.example.com:443#Sub4",
        )
        .unwrap();
        mgr.update_provider_nodes("sub", nodes3).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY").as_deref(), Some("Sub3"));

        // Refresh clearing all candidates -> resets selected to None.
        mgr.update_provider_nodes("sub", Vec::new()).unwrap();
        assert_eq!(mgr.resolve_arc("PROV_ONLY"), None);
    }

    #[test]
    fn load_balance_rr_cursor_is_cache_line_padded() {
        assert_eq!(std::mem::align_of::<PaddedUsize>(), 128);
        assert_eq!(std::mem::size_of::<PaddedUsize>(), 128);
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "LB",
                ProxyGroupType::LoadBalance,
                &["a", "b"],
                0,
            )],
            vec![],
        );
        let state = &mgr.groups[0];
        let pool_addr = std::ptr::addr_of!(state.lb_pool) as usize;
        let pool_end = pool_addr + std::mem::size_of_val(&state.lb_pool) - 1;
        let cursor_addr = std::ptr::addr_of!(state.rr_cursor) as usize;
        assert_eq!(cursor_addr % 128, 0);
        assert_ne!(
            cursor_addr / 128,
            pool_addr / 128,
            "rr_cursor must not share a 128-byte cache line with lb_pool"
        );
        assert_ne!(
            cursor_addr / 128,
            pool_end / 128,
            "rr_cursor must not share a 128-byte cache line with lb_pool"
        );
    }

    #[test]
    fn resolve_group_arc_and_tls_cache_invalidation() {
        let mgr1 = ProxyGroupManager::new(
            vec![
                make_group("SEL", ProxyGroupType::Select, &["n1", "n2", "LB"], 0),
                make_group("LB", ProxyGroupType::LoadBalance, &["a", "b"], 0),
                make_group("CYCLE1", ProxyGroupType::Select, &["CYCLE2"], 0),
                make_group("CYCLE2", ProxyGroupType::Select, &["CYCLE1"], 0),
            ],
            vec![],
        );
        let mgr2 = ProxyGroupManager::new(
            vec![make_group("SEL", ProxyGroupType::Select, &["other"], 0)],
            vec![],
        );

        // Non-group tag returns None from resolve_group_arc, Some(tag) from resolve_arc.
        assert_eq!(mgr1.resolve_group_arc("direct"), None);
        assert_eq!(mgr1.resolve_arc("direct").as_deref(), Some("direct"));
        assert_eq!(mgr1.resolve_group_arc("CYCLE1"), None);

        // Warm TLS cache for both managers with identical group names & indices.
        assert_eq!(mgr1.resolve_group_arc("SEL").as_deref(), Some("n1"));
        assert_eq!(mgr2.resolve_group_arc("SEL").as_deref(), Some("other"));
        assert_eq!(mgr1.resolve_group_arc("SEL").as_deref(), Some("n1"));

        // select() must bump version and immediately invalidate TLS cache.
        let v_before = mgr1.version.load(Ordering::Acquire);
        mgr1.select("SEL", "n2").unwrap();
        assert_eq!(mgr1.version.load(Ordering::Acquire), v_before + 1);
        assert_eq!(mgr1.resolve_group_arc("SEL").as_deref(), Some("n2"));

        // Nested group resolution via LoadBalance advances rr_cursor on every TLS cache hit.
        mgr1.select("SEL", "LB").unwrap();
        let seq: Vec<_> = (0..4)
            .map(|_| mgr1.resolve_group_arc("SEL").unwrap().to_string())
            .collect();
        assert_eq!(seq, vec!["a", "b", "a", "b"]);

        // Marking "a" dead invalidates the cached LoadBalance pool immediately.
        mgr1.record_delay("a", None);
        mgr1.record_delay("b", Some(25));
        assert_eq!(mgr1.resolve_group_arc("SEL").as_deref(), Some("b"));
        assert_eq!(mgr1.resolve_group_arc("SEL").as_deref(), Some("b"));
    }

    #[test]
    fn parse_ss_uri_with_standard_base64_slash() {
        // "aes-256-gcm:ab?" in standard RFC 4648 §4 Base64 is "YWVzLTI1Ni1nY206YWI/"
        let node = parse_uri("ss://YWVzLTI1Ni1nY206YWI/@1.2.3.4:8388#SlashNode")
            .expect("SIP002 ss:// with '/' in standard Base64 userinfo must parse");
        assert_eq!(node.scheme, "ss");
        assert_eq!(node.user_info, "aes-256-gcm:ab?");
        assert_eq!(node.server, "1.2.3.4");
        assert_eq!(node.port, 8388);
        assert_eq!(node.tag, "SlashNode");

        // SIP002 with both '/' in Base64 userinfo and trailing path + query params.
        let with_path =
            parse_uri("ss://YWVzLTI1Ni1nY206YWI/@1.2.3.4:8388/?plugin=obfs-local#SlashPath")
                .expect("SIP002 ss:// with '/' in userinfo and path must parse");
        assert_eq!(with_path.user_info, "aes-256-gcm:ab?");
        assert_eq!(with_path.server, "1.2.3.4");
        assert_eq!(with_path.port, 8388);
        assert_eq!(
            with_path.params.get("plugin").map(String::as_str),
            Some("obfs-local")
        );

        // Legacy no-'@' ss:// whose Base64 payload contains '/'.
        let legacy_b64 = STANDARD.encode("aes-256-gcm:ab?@1.2.3.4:8388");
        assert!(legacy_b64.contains('/'));
        let legacy_node = parse_uri(&format!("ss://{legacy_b64}/#LegacySlash"))
            .expect("legacy ss:// with '/' inside Base64 payload must parse");
        assert_eq!(legacy_node.user_info, "aes-256-gcm:ab?");
        assert_eq!(legacy_node.server, "1.2.3.4");
        assert_eq!(legacy_node.port, 8388);
        assert_eq!(legacy_node.tag, "LegacySlash");
    }

    #[test]
    fn parse_subscription_skips_unsupported_schemes_and_errors_when_none_valid() {
        let mixed = "\
# comment
vmess://eyJhZGQiOiIxLjIuMy40In0=
trojan://pass@trojan.example.com:443#UnsupportedTrojan
vless://11111111-2222-3333-4444-555555555555@vless.example.com:443#ValidVLESS
ssr://invalid-scheme
ss://YWVzLTI1Ni1nY206YWI/@1.2.3.4:8388#ValidSS
";
        let nodes =
            parse_subscription(mixed).expect("mixed subscription should skip unsupported schemes");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "ValidVLESS");
        assert_eq!(nodes[1].tag, "ValidSS");

        // Base64-encoded subscription with unsupported schemes mixed in.
        let encoded_mixed = STANDARD.encode(mixed);
        let decoded_nodes = parse_subscription(&encoded_mixed)
            .expect("base64 mixed subscription should skip unsupported schemes");
        assert_eq!(decoded_nodes.len(), 2);
        assert_eq!(decoded_nodes[0].tag, "ValidVLESS");
        assert_eq!(decoded_nodes[1].tag, "ValidSS");

        // Subscription containing ONLY unsupported/invalid lines must return Err.
        let only_unsupported = "\
vmess://eyJhZGQiOiIxLjIuMy40In0=
trojan://pass@trojan.example.com:443#Trojan
";
        assert!(parse_subscription(only_unsupported).is_err());
    }

    #[test]
    fn nested_fallback_url_test_and_load_balance_fail_over_when_inner_unresolvable() {
        // 1. Nested Fallback: INNER has all dead nodes -> fails over to "direct".
        let mgr_fb = ProxyGroupManager::new(
            vec![
                make_group("OUTER", ProxyGroupType::Fallback, &["INNER", "direct"], 0),
                make_group("INNER", ProxyGroupType::Fallback, &["dead-1", "dead-2"], 0),
            ],
            vec![],
        );
        mgr_fb.record_delay("dead-1", None);
        mgr_fb.record_delay("dead-2", None);
        assert_eq!(mgr_fb.resolve("OUTER").as_deref(), Some("direct"));
        assert_eq!(mgr_fb.resolve_arc("OUTER").as_deref(), Some("direct"));

        // 2. Nested UrlTest: EMPTY and CYCLE_A fail -> fails over to "direct";
        //    and when an alive nested group fails, fails over to next fastest alive leaf.
        let mgr_ut = ProxyGroupManager::new(
            vec![
                make_group(
                    "UT_OUTER",
                    ProxyGroupType::UrlTest,
                    &["EMPTY", "CYCLE_A", "direct"],
                    50,
                ),
                make_group("EMPTY", ProxyGroupType::UrlTest, &[], 50),
                make_group("CYCLE_A", ProxyGroupType::Select, &["CYCLE_B"], 0),
                make_group("CYCLE_B", ProxyGroupType::Select, &["CYCLE_A"], 0),
                make_group(
                    "UT_ALIVE_FAIL",
                    ProxyGroupType::UrlTest,
                    &["DEAD_INNER", "slow-leaf", "fast-leaf"],
                    10,
                ),
                make_group("DEAD_INNER", ProxyGroupType::Fallback, &["d1"], 0),
            ],
            vec![],
        );
        assert_eq!(mgr_ut.resolve("UT_OUTER").as_deref(), Some("direct"));
        mgr_ut.record_delay("d1", None);
        mgr_ut.record_delay("DEAD_INNER", Some(5));
        mgr_ut.record_delay("slow-leaf", Some(120));
        mgr_ut.record_delay("fast-leaf", Some(40));
        assert_eq!(
            mgr_ut.resolve("UT_ALIVE_FAIL").as_deref(),
            Some("fast-leaf")
        );

        // 3. Nested LoadBalance: INNER has all dead nodes -> every pick fails over to "direct".
        let mgr_lb = ProxyGroupManager::new(
            vec![
                make_group(
                    "LB_OUTER",
                    ProxyGroupType::LoadBalance,
                    &["INNER_DEAD", "INNER_CYCLE", "direct"],
                    0,
                ),
                make_group("INNER_DEAD", ProxyGroupType::Fallback, &["d1"], 0),
                make_group("INNER_CYCLE", ProxyGroupType::Select, &["LB_OUTER"], 0),
            ],
            vec![],
        );
        mgr_lb.record_delay("d1", None);
        for _ in 0..6 {
            assert_eq!(mgr_lb.resolve("LB_OUTER").as_deref(), Some("direct"));
        }
    }
}
