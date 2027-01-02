//! Active probing defense: per-IP sliding-window tracker that detects and
//! temporarily bans repeated REALITY shortId/SNI probes, REALITY replay
//! attempts, VLESS unknown-UUID brute-force, and non-TLS scanners.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

const SHARDS: usize = 64;
const _: () = assert!(SHARDS.is_power_of_two());

/// Maximum concurrent in-flight probe-defense webhook notifications.
const MAX_INFLIGHT_WEBHOOKS: usize = 16;

/// Total timeout for a single probe-defense webhook delivery.
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum interval (ms) between opportunistic expired-ban sweeps triggered by
/// slow-path `is_banned` / `record_failure` calls when `active_bans > 0`.
const OPPORTUNISTIC_SWEEP_INTERVAL_MS: u64 = 5_000;

/// Upper bound on `window_secs` / `ban_secs` to prevent `Instant + Duration` overflow.
const MAX_DURATION_SECS: u64 = 365 * 24 * 3600;

fn default_enabled() -> bool {
    true
}

fn default_max_failures() -> u32 {
    10
}

fn default_window_secs() -> u64 {
    60
}

fn default_ban_secs() -> u64 {
    300
}

fn default_max_entries() -> usize {
    65_536
}

/// Configuration for [`ProbeDefense`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeDefenseConfig {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_ban_secs")]
    pub ban_secs: u64,
    #[serde(default)]
    pub tarpit_ms: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    #[serde(default)]
    pub webhook_url: Option<String>,
}

impl Default for ProbeDefenseConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            max_failures: default_max_failures(),
            window_secs: default_window_secs(),
            ban_secs: default_ban_secs(),
            tarpit_ms: 0,
            max_entries: default_max_entries(),
            webhook_url: None,
        }
    }
}

impl ProbeDefenseConfig {
    /// Validates configuration invariants (including `webhook_url` if set).
    pub fn validate(&self) -> Result<()> {
        if let Some(url) = self.webhook_url.as_deref()
            && !url.is_empty()
        {
            crate::webhook::validate_http_url(url)
                .map_err(|err| anyhow::anyhow!("invalid probeDefense.webhookUrl: {err}"))?;
        }
        Ok(())
    }
}

/// Classification of an active probing or authentication failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum ProbeCategory {
    RealityShortId = 0,
    RealityReplay = 1,
    VlessUnknownUuid = 2,
    Scanner = 3,
}

impl ProbeCategory {
    pub const ALL: [Self; 4] = [
        Self::RealityShortId,
        Self::RealityReplay,
        Self::VlessUnknownUuid,
        Self::Scanner,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RealityShortId => "reality_short_id",
            Self::RealityReplay => "reality_replay",
            Self::VlessUnknownUuid => "vless_unknown_uuid",
            Self::Scanner => "scanner",
        }
    }
}

/// Result of recording a failure for a peer IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureOutcome {
    Disabled,
    Recorded { count: u32, tarpit: Duration },
    Banned { ban_secs: u64, tarpit: Duration },
    AlreadyBanned { tarpit: Duration },
}

impl FailureOutcome {
    /// Returns the configured tarpit delay, if any.
    pub fn tarpit(self) -> Duration {
        match self {
            Self::Disabled => Duration::ZERO,
            Self::Recorded { tarpit, .. }
            | Self::Banned { tarpit, .. }
            | Self::AlreadyBanned { tarpit } => tarpit,
        }
    }
}

/// Point-in-time snapshot of probe defense counters for Prometheus export.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeDefenseMetrics {
    pub events: [u64; 4],
    pub bans: [u64; 4],
    pub active_bans: u64,
}

struct IpEntry {
    failures: VecDeque<Instant>,
    banned_until: Option<Instant>,
    last_seen: Instant,
}

#[derive(Default)]
struct Shard {
    entries: HashMap<IpAddr, IpEntry>,
}

#[repr(align(128))]
struct PaddedAtomicU64(AtomicU64);

impl PaddedAtomicU64 {
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
}

/// Sharded, bounded-memory per-IP active probing defense tracker.
pub struct ProbeDefense {
    enabled: AtomicBool,
    config: RwLock<ProbeDefenseConfig>,
    shards: Box<[Mutex<Shard>; SHARDS]>,
    active_bans: PaddedAtomicU64,
    events_total: [PaddedAtomicU64; 4],
    bans_total: [PaddedAtomicU64; 4],
    started_at: Instant,
    last_sweep_ms: AtomicU64,
    webhook_slots: Arc<Semaphore>,
}

static GLOBAL: LazyLock<ProbeDefense> =
    LazyLock::new(|| ProbeDefense::new(ProbeDefenseConfig::default()));

/// Returns the process-wide [`ProbeDefense`] instance.
pub fn global() -> &'static ProbeDefense {
    &GLOBAL
}

/// Updates the process-wide [`ProbeDefense`] configuration.
pub fn configure_global(config: ProbeDefenseConfig) {
    global().reconfigure(config);
}

#[inline]
fn shard_index(ip: IpAddr) -> usize {
    let ip = ip.to_canonical();
    let mut h: u64 = match ip {
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            (bits as u64) ^ ((bits >> 64) as u64).rotate_left(17)
        }
    };
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    (h as usize) & (SHARDS - 1)
}

impl ProbeDefense {
    pub fn new(config: ProbeDefenseConfig) -> Self {
        if let Err(err) = config.validate() {
            crate::log::warn("security/probe-defense", &format!("{err}"));
        }
        let enabled = config.enabled;
        Self {
            enabled: AtomicBool::new(enabled),
            config: RwLock::new(config),
            shards: Box::new(std::array::from_fn(|_| Mutex::new(Shard::default()))),
            active_bans: PaddedAtomicU64::new(0),
            events_total: std::array::from_fn(|_| PaddedAtomicU64::new(0)),
            bans_total: std::array::from_fn(|_| PaddedAtomicU64::new(0)),
            started_at: Instant::now(),
            last_sweep_ms: AtomicU64::new(0),
            webhook_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_WEBHOOKS)),
        }
    }

    /// Replaces the runtime configuration without discarding existing counters.
    pub fn reconfigure(&self, config: ProbeDefenseConfig) {
        if let Err(err) = config.validate() {
            crate::log::warn("security/probe-defense", &format!("{err}"));
        }
        self.enabled.store(config.enabled, Ordering::Release);
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = config;
    }

    /// Sweeps all shards for expired bans and stale failure entries,
    /// accurately decrementing `active_bans` so the zero-lock fast path is
    /// restored once all bans expire.
    pub fn sweep_expired(&self) {
        self.sweep_expired_at(Instant::now());
    }

    pub(crate) fn sweep_expired_at(&self, now: Instant) -> usize {
        let window = {
            let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            Duration::from_secs(cfg.window_secs.clamp(1, MAX_DURATION_SECS))
        };
        let mut expired_bans = 0u64;
        let mut removed = 0usize;
        for shard_mutex in self.shards.iter() {
            let mut shard = shard_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if shard.entries.is_empty() {
                continue;
            }
            let before = shard.entries.len();
            shard.entries.retain(|_, entry| {
                if let Some(until) = entry.banned_until {
                    if until > now {
                        return true;
                    }
                    expired_bans += 1;
                    entry.banned_until = None;
                }
                now.saturating_duration_since(entry.last_seen) < window
            });
            removed += before - shard.entries.len();
        }
        self.sub_active_bans(expired_bans);
        removed
    }

    fn maybe_opportunistic_sweep(&self, now: Instant) {
        let elapsed_ms = now
            .saturating_duration_since(self.started_at)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let last = self.last_sweep_ms.load(Ordering::Relaxed);
        if elapsed_ms.saturating_sub(last) < OPPORTUNISTIC_SWEEP_INTERVAL_MS {
            return;
        }
        if self
            .last_sweep_ms
            .compare_exchange(last, elapsed_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.sweep_expired_at(now);
        }
    }

    /// Fast-path check whether `ip` is currently banned.
    /// Zero-lock when disabled or when no bans are active.
    #[inline]
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_at(ip, Instant::now())
    }

    pub(crate) fn is_banned_at(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return false;
        }
        if self.active_bans.0.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.maybe_opportunistic_sweep(now);
        if self.active_bans.0.load(Ordering::Acquire) == 0 {
            return false;
        }
        let ip = ip.to_canonical();
        let mut shard = self.shards[shard_index(ip)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(entry) = shard.entries.get_mut(&ip) else {
            return false;
        };
        let Some(until) = entry.banned_until else {
            return false;
        };
        if until > now {
            true
        } else {
            entry.banned_until = None;
            self.dec_active_bans();
            false
        }
    }

    /// Records a probing / auth failure for `ip` under `category`.
    pub fn record_failure(&self, ip: IpAddr, category: ProbeCategory) -> FailureOutcome {
        self.record_failure_at(ip, category, Instant::now())
    }

    pub(crate) fn record_failure_at(
        &self,
        ip: IpAddr,
        category: ProbeCategory,
        now: Instant,
    ) -> FailureOutcome {
        if !self.enabled.load(Ordering::Acquire) {
            return FailureOutcome::Disabled;
        }
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !cfg.enabled {
            return FailureOutcome::Disabled;
        }

        let ip = ip.to_canonical();
        if self.active_bans.0.load(Ordering::Acquire) > 0 {
            self.maybe_opportunistic_sweep(now);
        }

        self.events_total[category as usize]
            .0
            .fetch_add(1, Ordering::Relaxed);

        let window = Duration::from_secs(cfg.window_secs.clamp(1, MAX_DURATION_SECS));
        let ban_duration = Duration::from_secs(cfg.ban_secs.clamp(1, MAX_DURATION_SECS));
        let max_failures = cfg.max_failures.max(1);
        let tarpit = Duration::from_millis(cfg.tarpit_ms);
        let max_per_shard = cfg.max_entries.max(SHARDS).div_ceil(SHARDS);

        let outcome = {
            let mut shard = self.shards[shard_index(ip)]
                .lock()
                .unwrap_or_else(|e| e.into_inner());

            if !shard.entries.contains_key(&ip) && shard.entries.len() >= max_per_shard {
                self.evict_shard(&mut shard, now, window, max_per_shard);
            }

            let entry = shard.entries.entry(ip).or_insert_with(|| IpEntry {
                failures: VecDeque::with_capacity(max_failures.min(16) as usize),
                banned_until: None,
                last_seen: now,
            });
            entry.last_seen = now;

            if let Some(until) = entry.banned_until {
                if until > now {
                    return FailureOutcome::AlreadyBanned { tarpit };
                }
                entry.banned_until = None;
                self.dec_active_bans();
            }

            while let Some(&ts) = entry.failures.front() {
                if now.saturating_duration_since(ts) >= window {
                    entry.failures.pop_front();
                } else {
                    break;
                }
            }
            entry.failures.push_back(now);
            let count = entry.failures.len() as u32;

            if count >= max_failures {
                entry.failures.clear();
                entry.banned_until = Some(now + ban_duration);
                self.active_bans.0.fetch_add(1, Ordering::AcqRel);
                self.bans_total[category as usize]
                    .0
                    .fetch_add(1, Ordering::Relaxed);
                FailureOutcome::Banned {
                    ban_secs: ban_duration.as_secs(),
                    tarpit,
                }
            } else {
                FailureOutcome::Recorded { count, tarpit }
            }
        };

        if let FailureOutcome::Banned { ban_secs, .. } = outcome {
            crate::log::warn(
                "security/probe-defense",
                &format!(
                    "banned peer {ip} for {ban_secs}s after repeated {} failures",
                    category.as_str()
                ),
            );
            if let Some(url) = cfg.webhook_url.as_deref()
                && !url.is_empty()
            {
                self.spawn_ban_webhook(url.to_owned(), ip, category, ban_secs);
            }
        }

        outcome
    }

    /// Returns a snapshot of all Prometheus counters.
    pub fn metrics_snapshot(&self) -> ProbeDefenseMetrics {
        ProbeDefenseMetrics {
            events: std::array::from_fn(|i| self.events_total[i].0.load(Ordering::Relaxed)),
            bans: std::array::from_fn(|i| self.bans_total[i].0.load(Ordering::Relaxed)),
            active_bans: self.active_bans.0.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    fn tracked_entries(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).entries.len())
            .sum()
    }

    fn dec_active_bans(&self) {
        self.sub_active_bans(1);
    }

    fn sub_active_bans(&self, count: u64) {
        if count == 0 {
            return;
        }
        let _ = self
            .active_bans
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(count))
            });
    }

    fn evict_shard(&self, shard: &mut Shard, now: Instant, window: Duration, max_per_shard: usize) {
        let mut expired_bans = 0u64;
        shard.entries.retain(|_, entry| {
            if let Some(until) = entry.banned_until {
                if until > now {
                    return true;
                }
                expired_bans += 1;
                entry.banned_until = None;
            }
            now.saturating_duration_since(entry.last_seen) < window
        });
        self.sub_active_bans(expired_bans);
        while shard.entries.len() >= max_per_shard {
            // Preferentially evict the oldest non-banned entry first so an attacker
            // flooding 1-failure probes cannot evict active bans early.
            // Only evict an active ban (preferring earliest `banned_until`) if
            // every remaining entry in the shard is actively banned.
            let victim = shard
                .entries
                .iter()
                .filter(|(_, entry)| entry.banned_until.is_none())
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(&ip, _)| ip)
                .or_else(|| {
                    shard
                        .entries
                        .iter()
                        .min_by_key(|(_, entry)| (entry.banned_until, entry.last_seen))
                        .map(|(&ip, _)| ip)
                });
            let Some(victim_ip) = victim else {
                break;
            };
            if let Some(removed) = shard.entries.remove(&victim_ip)
                && removed.banned_until.is_some_and(|until| until > now)
            {
                self.dec_active_bans();
            }
        }
    }

    fn spawn_ban_webhook(&self, url: String, ip: IpAddr, category: ProbeCategory, ban_secs: u64) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if let Err(err) = crate::webhook::validate_http_url(&url) {
            crate::log::warn(
                "security/probe-defense",
                &format!("dropping probe defense webhook with invalid URL: {err}"),
            );
            return;
        }
        let Ok(permit) = Arc::clone(&self.webhook_slots).try_acquire_owned() else {
            crate::log::warn(
                "security/probe-defense",
                "probe defense webhook dropped: too many in flight",
            );
            return;
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let body = serde_json::json!({
            "event": "probe_defense_ban",
            "ip": ip.to_string(),
            "category": category.as_str(),
            "banDurationSec": ban_secs,
            "ts": ts,
        })
        .to_string();

        handle.spawn(async move {
            let _permit = permit;
            if let Err(err) =
                crate::webhook::send_json_post(&url, body.as_bytes(), WEBHOOK_TIMEOUT).await
            {
                crate::log::warn(
                    "security/probe-defense",
                    &format!("probe defense webhook failed: {err}"),
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | n))
    }

    #[test]
    fn disabled_mode_never_tracks_or_bans() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: false,
            max_failures: 2,
            ..Default::default()
        });
        let peer = ip(1);
        let now = Instant::now();
        for _ in 0..5 {
            assert_eq!(
                defense.record_failure_at(peer, ProbeCategory::RealityShortId, now),
                FailureOutcome::Disabled
            );
        }
        assert!(!defense.is_banned_at(peer, now));
        assert_eq!(defense.tracked_entries(), 0);
        let snap = defense.metrics_snapshot();
        assert_eq!(snap.events, [0; 4]);
        assert_eq!(snap.bans, [0; 4]);
        assert_eq!(snap.active_bans, 0);
    }

    #[test]
    fn ban_threshold_and_expiry() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 3,
            window_secs: 60,
            ban_secs: 120,
            tarpit_ms: 50,
            max_entries: 1024,
            webhook_url: None,
        });
        let peer = ip(2);
        let t0 = Instant::now();

        assert_eq!(
            defense.record_failure_at(peer, ProbeCategory::VlessUnknownUuid, t0),
            FailureOutcome::Recorded {
                count: 1,
                tarpit: Duration::from_millis(50)
            }
        );
        assert!(!defense.is_banned_at(peer, t0));

        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::VlessUnknownUuid,
                t0 + Duration::from_secs(10)
            ),
            FailureOutcome::Recorded {
                count: 2,
                tarpit: Duration::from_millis(50)
            }
        );
        assert!(!defense.is_banned_at(peer, t0 + Duration::from_secs(10)));

        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::VlessUnknownUuid,
                t0 + Duration::from_secs(20)
            ),
            FailureOutcome::Banned {
                ban_secs: 120,
                tarpit: Duration::from_millis(50)
            }
        );
        assert!(defense.is_banned_at(peer, t0 + Duration::from_secs(21)));
        assert!(defense.is_banned_at(peer, t0 + Duration::from_secs(139)));

        // Already banned during ban window.
        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::VlessUnknownUuid,
                t0 + Duration::from_secs(30)
            ),
            FailureOutcome::AlreadyBanned {
                tarpit: Duration::from_millis(50)
            }
        );

        // Ban expires at t0 + 20 + 120 = t0 + 140.
        assert!(!defense.is_banned_at(peer, t0 + Duration::from_secs(141)));

        let snap = defense.metrics_snapshot();
        assert_eq!(snap.events[ProbeCategory::VlessUnknownUuid as usize], 4);
        assert_eq!(snap.bans[ProbeCategory::VlessUnknownUuid as usize], 1);
        assert_eq!(snap.active_bans, 0);
    }

    #[test]
    fn sliding_window_expiration_prevents_false_ban() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 3,
            window_secs: 30,
            ban_secs: 60,
            ..Default::default()
        });
        let peer = ip(3);
        let t0 = Instant::now();

        assert_eq!(
            defense.record_failure_at(peer, ProbeCategory::RealityReplay, t0),
            FailureOutcome::Recorded {
                count: 1,
                tarpit: Duration::ZERO
            }
        );
        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::RealityReplay,
                t0 + Duration::from_secs(20)
            ),
            FailureOutcome::Recorded {
                count: 2,
                tarpit: Duration::ZERO
            }
        );
        // At t0 + 35s, the first failure (t0) has expired from the 30s window.
        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::RealityReplay,
                t0 + Duration::from_secs(35)
            ),
            FailureOutcome::Recorded {
                count: 2,
                tarpit: Duration::ZERO
            }
        );
        assert!(!defense.is_banned_at(peer, t0 + Duration::from_secs(35)));
    }

    #[test]
    fn bounded_capacity_evicts_oldest_entries() {
        let max_entries = 128; // 2 entries per shard across 64 shards
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 10,
            window_secs: 60,
            ban_secs: 300,
            tarpit_ms: 0,
            max_entries,
            webhook_url: None,
        });
        let t0 = Instant::now();
        for i in 0..1000u32 {
            defense.record_failure_at(
                ip(i),
                ProbeCategory::Scanner,
                t0 + Duration::from_millis(u64::from(i)),
            );
        }
        assert!(
            defense.tracked_entries() <= max_entries,
            "tracked {} exceeded max_entries {max_entries}",
            defense.tracked_entries()
        );
    }

    /// Finds `count` distinct IPv4 addresses that all hash to the same shard.
    fn same_shard_ips(target_shard: usize, count: usize) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(count);
        let mut n = 1u32;
        while out.len() < count {
            let candidate = ip(n);
            if shard_index(candidate) == target_shard {
                out.push(candidate);
            }
            n += 1;
        }
        out
    }

    #[test]
    fn evict_shard_preserves_active_bans_over_unbanned_entries() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 2,
            window_secs: 60,
            ban_secs: 300,
            tarpit_ms: 0,
            max_entries: SHARDS * 2, // 2 entries per shard
            webhook_url: None,
        });
        let ips = same_shard_ips(7, 4);
        let t0 = Instant::now();

        // Ban ips[0] at t0 (freezes its last_seen at t0).
        assert!(matches!(
            defense.record_failure_at(ips[0], ProbeCategory::Scanner, t0),
            FailureOutcome::Recorded { count: 1, .. }
        ));
        assert!(matches!(
            defense.record_failure_at(ips[0], ProbeCategory::Scanner, t0),
            FailureOutcome::Banned { .. }
        ));
        assert!(defense.is_banned_at(ips[0], t0 + Duration::from_secs(1)));

        // Record 1 failure for ips[1] at t0 + 1s (newer last_seen, unbanned).
        assert!(matches!(
            defense.record_failure_at(ips[1], ProbeCategory::Scanner, t0 + Duration::from_secs(1)),
            FailureOutcome::Recorded { count: 1, .. }
        ));

        // Recording ips[2] at t0 + 2s forces eviction: ips[1] (unbanned) must be
        // evicted rather than ips[0] (actively banned, even though older last_seen).
        assert!(matches!(
            defense.record_failure_at(ips[2], ProbeCategory::Scanner, t0 + Duration::from_secs(2)),
            FailureOutcome::Recorded { count: 1, .. }
        ));
        assert!(
            defense.is_banned_at(ips[0], t0 + Duration::from_secs(3)),
            "active ban must not be evicted before unbanned entries"
        );
        assert_eq!(defense.metrics_snapshot().active_bans, 1);

        // Now ban ips[2] with a later expiry, filling the shard entirely with active bans.
        assert!(matches!(
            defense.record_failure_at(ips[2], ProbeCategory::Scanner, t0 + Duration::from_secs(3)),
            FailureOutcome::Banned { .. }
        ));
        assert_eq!(defense.metrics_snapshot().active_bans, 2);

        // Inserting ips[3] when all entries are banned evicts the earliest-expiring ban (ips[0]).
        assert!(matches!(
            defense.record_failure_at(ips[3], ProbeCategory::Scanner, t0 + Duration::from_secs(4)),
            FailureOutcome::Recorded { count: 1, .. }
        ));
        assert!(!defense.is_banned_at(ips[0], t0 + Duration::from_secs(4)));
        assert!(defense.is_banned_at(ips[2], t0 + Duration::from_secs(4)));
        assert_eq!(defense.metrics_snapshot().active_bans, 1);
    }

    #[test]
    fn sweep_expired_and_opportunistic_cleanup_restore_active_bans_to_zero() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 1,
            window_secs: 30,
            ban_secs: 10,
            tarpit_ms: 0,
            max_entries: 1024,
            webhook_url: None,
        });
        let t0 = Instant::now();
        let banned_ip = ip(10);
        let unrelated_ip = ip(99);

        assert!(matches!(
            defense.record_failure_at(banned_ip, ProbeCategory::RealityShortId, t0),
            FailureOutcome::Banned { .. }
        ));
        assert_eq!(defense.metrics_snapshot().active_bans, 1);

        // Explicit sweep after expiry drops active_bans back to 0 even though
        // banned_ip never reconnected.
        let removed = defense.sweep_expired_at(t0 + Duration::from_secs(35));
        assert_eq!(removed, 1);
        assert_eq!(defense.metrics_snapshot().active_bans, 0);
        assert_eq!(defense.tracked_entries(), 0);

        // Opportunistic sweep triggered by checking an unrelated IP after expiry.
        let t1 = t0 + Duration::from_secs(40);
        assert!(matches!(
            defense.record_failure_at(banned_ip, ProbeCategory::Scanner, t1),
            FailureOutcome::Banned { .. }
        ));
        assert_eq!(defense.metrics_snapshot().active_bans, 1);
        assert!(!defense.is_banned_at(unrelated_ip, t1 + Duration::from_secs(15)));
        assert_eq!(defense.metrics_snapshot().active_bans, 0);
    }

    #[test]
    fn ipv4_mapped_ipv6_canonicalizes_to_ipv4() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 2,
            window_secs: 60,
            ban_secs: 120,
            tarpit_ms: 0,
            max_entries: 1024,
            webhook_url: None,
        });
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let v6_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped());
        assert_eq!(shard_index(v4), shard_index(v6_mapped));

        let t0 = Instant::now();
        assert_eq!(
            defense.record_failure_at(v6_mapped, ProbeCategory::VlessUnknownUuid, t0),
            FailureOutcome::Recorded {
                count: 1,
                tarpit: Duration::ZERO
            }
        );
        // Second failure via plain IPv4 shares the same counter and triggers ban.
        assert_eq!(
            defense.record_failure_at(v4, ProbeCategory::VlessUnknownUuid, t0),
            FailureOutcome::Banned {
                ban_secs: 120,
                tarpit: Duration::ZERO
            }
        );
        assert!(defense.is_banned_at(v4, t0 + Duration::from_secs(1)));
        assert!(defense.is_banned_at(v6_mapped, t0 + Duration::from_secs(1)));
        assert_eq!(defense.tracked_entries(), 1);
    }

    #[test]
    fn config_validate_and_zero_or_extreme_bounds_are_safe() {
        for good in [
            None,
            Some(""),
            Some("http://127.0.0.1:8080/hook"),
            Some("https://hooks.example.com/ban?node=1#frag"),
            Some("http://[::1]/hook"),
            Some("http://host:8080?k=v"),
        ] {
            let cfg = ProbeDefenseConfig {
                webhook_url: good.map(str::to_owned),
                ..Default::default()
            };
            assert!(cfg.validate().is_ok(), "expected valid url: {good:?}");
        }
        for bad in [
            "ftp://example.com/hook",
            "http://example.com/hook\r\nEvil: 1",
            "http://example.com/hook with space",
            "http://example.com/hook\x00",
        ] {
            let cfg = ProbeDefenseConfig {
                webhook_url: Some(bad.to_owned()),
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "expected invalid url: {bad:?}");
        }

        // Zero / extreme numeric values must not panic.
        let zero_cfg = ProbeDefenseConfig {
            enabled: true,
            max_failures: 0,
            window_secs: 0,
            ban_secs: 0,
            tarpit_ms: 0,
            max_entries: 0,
            webhook_url: None,
        };
        let d_zero = ProbeDefense::new(zero_cfg);
        let now = Instant::now();
        assert_eq!(
            d_zero.record_failure_at(ip(50), ProbeCategory::Scanner, now),
            FailureOutcome::Banned {
                ban_secs: 1,
                tarpit: Duration::ZERO
            }
        );

        let max_cfg = ProbeDefenseConfig {
            enabled: true,
            max_failures: 1,
            window_secs: u64::MAX,
            ban_secs: u64::MAX,
            tarpit_ms: 0,
            max_entries: usize::MAX,
            webhook_url: None,
        };
        let d_max = ProbeDefense::new(max_cfg);
        assert!(matches!(
            d_max.record_failure_at(ip(51), ProbeCategory::Scanner, now),
            FailureOutcome::Banned { .. }
        ));
    }

    #[tokio::test]
    async fn ban_webhook_supports_query_urls_and_delivers_json() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 1,
            window_secs: 60,
            ban_secs: 120,
            tarpit_ms: 0,
            max_entries: 1024,
            webhook_url: Some(format!("http://{addr}?source=probe#ignored")),
        });

        let v6_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 42).to_ipv6_mapped());
        assert!(matches!(
            defense.record_failure(v6_mapped, ProbeCategory::RealityReplay),
            FailureOutcome::Banned { .. }
        ));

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
        assert!(req.starts_with("POST /?source=probe HTTP/1.1\r\n"), "{req}");
        assert!(!req.contains("#ignored"), "{req}");
        assert!(req.contains("\"event\":\"probe_defense_ban\""), "{req}");
        assert!(req.contains("\"ip\":\"198.51.100.42\""), "{req}");
        assert!(req.contains("\"category\":\"reality_replay\""), "{req}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    }
}
