//! CLI diagnostics (`xrust doctor`) and target prober (`xrust probe`).
//!
//! Output strictly follows Xray-core log severity style (`[Info]`, `[Warning]`,
//! `[Error]`) in English by default (`--lang en`), with optional terse technical
//! Russian (`--lang ru`) and machine-readable JSON (`--json`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::Hasher;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::future::join_all;
use rustls::ClientConfig;
use rustls::client::danger::{
    HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
    VerifiedIdentity,
};
use rustls::crypto::{
    SignatureScheme, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::enums::ProtocolVersion;
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::cli_tls::{load_cert_ders, run_single_ping};
use crate::config::RealityTarget;
use crate::config::{ConfigFormat, parse_config_str};
use crate::tls_stream::TlsStream;

const CERT_EXPIRY_WARN_SECS: i64 = 14 * 24 * 3600;
const REALITY_LATENCY_WARN_MS: u128 = 150;
const DNS_LATENCY_WARN_MS: u128 = 500;
const MIN_RMEM_WMEM_BYTES: u64 = 4 * 1024 * 1024;
const MIN_SOMAXCONN: u64 = 1024;
const FD_ERROR_THRESHOLD: u64 = 4096;
const FD_WARN_THRESHOLD: u64 = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ru,
}

impl Lang {
    fn from_i18n() -> Self {
        match crate::i18n::current_language() {
            crate::i18n::Language::En => Self::En,
            crate::i18n::Language::Ru => Self::Ru,
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "en" => Ok(Self::En),
            "ru" => Ok(Self::Ru),
            other => bail!("unsupported language '{other}' (expected 'en' or 'ru')"),
        }
    }

    fn pick<'a>(self, en: &'a str, ru: &'a str) -> &'a str {
        match self {
            Self::En => en,
            Self::Ru => ru,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    fn tag(self) -> &'static str {
        match self {
            Self::Info => "[Info]",
            Self::Warning => "[Warning]",
            Self::Error => "[Error]",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub category: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub findings: Vec<Finding>,
}

impl DoctorReport {
    pub fn new() -> Self {
        Self {
            errors: 0,
            warnings: 0,
            infos: 0,
            findings: Vec::new(),
        }
    }

    pub fn push(
        &mut self,
        severity: Severity,
        category: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) {
        match severity {
            Severity::Error => self.errors += 1,
            Severity::Warning => self.warnings += 1,
            Severity::Info => self.infos += 1,
        }
        self.findings.push(Finding {
            severity,
            category: category.into(),
            code: code.into(),
            message: message.into(),
        });
    }

    pub fn format_text(&self, lang: Lang) -> String {
        let mut out = String::new();
        for f in &self.findings {
            let _ = writeln!(
                &mut out,
                "{} [doctor/{}] {}: {}",
                f.severity.tag(),
                f.category,
                f.code,
                f.message
            );
        }
        let summary_label = lang.pick("summary", "итог");
        let _ = writeln!(
            &mut out,
            "[Info] [doctor] {summary_label}: errors={} warnings={} info={}",
            self.errors, self.warnings, self.infos
        );
        out
    }

    pub fn format_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("failed to serialize doctor report")
    }

    fn merge(&mut self, other: DoctorReport) {
        self.errors += other.errors;
        self.warnings += other.warnings;
        self.infos += other.infos;
        self.findings.extend(other.findings);
    }
}

impl Default for DoctorReport {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub config_path: Option<String>,
    pub json: bool,
    pub lang: Lang,
    pub offline: bool,
    pub timeout_secs: u64,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            config_path: None,
            json: false,
            lang: Lang::from_i18n(),
            offline: false,
            timeout_secs: 5,
        }
    }
}

pub fn doctor_help() -> &'static str {
    "usage: xrust doctor [--config PATH] [--json] [--lang en|ru] [--offline] [--timeout SEC]\n\n\
     Run configuration, system/OS, firewall, and web-server/fallback diagnostics."
}

pub fn probe_help() -> &'static str {
    "usage: xrust probe <host[:port]> [--sni NAME] [--alpn h2,http/1.1] [--timeout SEC] [--json] [--lang en|ru]\n\n\
     Probe a target host:port for DNS, TCP RTT, TLS 1.3, HTTP/2 ALPN, X25519MLKEM768, and REALITY suitability."
}

pub fn parse_doctor_args(args: &[String]) -> Result<DoctorOptions> {
    let mut opts = DoctorOptions::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" | "help" => {
                println!("{}", doctor_help());
                std::process::exit(0);
            }
            "-c" | "-config" | "--config" => {
                i += 1;
                let val = args.get(i).context("missing value for --config")?;
                opts.config_path = Some(val.clone());
            }
            "--json" | "-json" => opts.json = true,
            "--offline" | "--no-net" => opts.offline = true,
            "--lang" | "-lang" => {
                i += 1;
                let val = args.get(i).context("missing value for --lang")?;
                opts.lang = Lang::parse(val)?;
            }
            "--timeout" | "-timeout" => {
                i += 1;
                let val = args.get(i).context("missing value for --timeout")?;
                opts.timeout_secs = val.parse().context("invalid --timeout value")?;
            }
            _ => {
                if let Some(val) = arg
                    .strip_prefix("--config=")
                    .or_else(|| arg.strip_prefix("-config="))
                    .or_else(|| arg.strip_prefix("-c="))
                {
                    opts.config_path = Some(val.to_owned());
                } else if let Some(val) = arg
                    .strip_prefix("--lang=")
                    .or_else(|| arg.strip_prefix("-lang="))
                {
                    opts.lang = Lang::parse(val)?;
                } else if let Some(val) = arg
                    .strip_prefix("--timeout=")
                    .or_else(|| arg.strip_prefix("-timeout="))
                {
                    opts.timeout_secs = val.parse().context("invalid --timeout value")?;
                } else if arg.starts_with('-') {
                    bail!("unsupported doctor argument: {arg}");
                } else if opts.config_path.is_none() {
                    opts.config_path = Some(arg.to_owned());
                } else {
                    bail!("unexpected doctor argument: {arg}");
                }
            }
        }
        i += 1;
    }
    Ok(opts)
}

pub async fn run_doctor(args: &[String]) -> Result<()> {
    let opts = parse_doctor_args(args)?;
    let report = execute_doctor(&opts).await;
    if opts.json {
        println!("{}", report.format_json()?);
    } else {
        print!("{}", report.format_text(opts.lang));
    }
    if report.errors > 0 {
        bail!("doctor found {} error(s)", report.errors);
    }
    Ok(())
}

pub async fn execute_doctor(opts: &DoctorOptions) -> DoctorReport {
    let mut report = DoctorReport::new();
    let io_timeout = Duration::from_secs(opts.timeout_secs.max(1));

    let mut config_meta = ConfigMeta::default();

    // 1. Config static diagnostics (populates `config_meta` for downstream checks)
    if let Some(path) = &opts.config_path {
        load_and_analyze_config_file(path, opts.lang, &mut config_meta, &mut report).await;
    } else {
        report.push(
            Severity::Info,
            "config",
            "config.skipped",
            opts.lang.pick(
                "no --config path supplied; skipping config checks",
                "путь --config не указан; проверки конфигурации пропущены",
            ),
        );
    }

    let in_container = is_in_container();
    evaluate_container_env(in_container, opts.lang, &mut report);

    // Run independent async config network, system, firewall, and web-server checks
    // concurrently, then merge findings in deterministic section order.
    let config_net_fut = async {
        let mut sub = DoctorReport::new();
        if !opts.offline {
            check_config_network_targets(&config_meta, io_timeout, opts.lang, &mut sub).await;
        }
        sub
    };
    let ntp_fut = async {
        let mut sub = DoctorReport::new();
        check_ntp_sync(io_timeout, in_container, opts.lang, &mut sub).await;
        sub
    };
    let dns_fut = async {
        let mut sub = DoctorReport::new();
        if !opts.offline {
            check_dns_resolution(io_timeout, opts.lang, &mut sub).await;
        }
        sub
    };
    let outbound_fut = async {
        let mut sub = DoctorReport::new();
        if !opts.offline {
            check_outbound_ports(io_timeout, opts.lang, &mut sub).await;
        }
        sub
    };
    let fw_fut = async {
        let mut sub = DoctorReport::new();
        let fw_active = check_firewall(io_timeout, in_container, opts.lang, &mut sub).await;
        check_listening_exposure(&config_meta, fw_active, opts.lang, &mut sub);
        sub
    };
    let web_fut = async {
        let mut sub = DoctorReport::new();
        check_web_servers(
            &config_meta,
            io_timeout,
            in_container,
            opts.offline,
            opts.lang,
            &mut sub,
        )
        .await;
        sub
    };

    let (config_net_report, ntp_report, dns_report, outbound_report, fw_report, web_report) = tokio::join!(
        config_net_fut,
        ntp_fut,
        dns_fut,
        outbound_fut,
        fw_fut,
        web_fut
    );

    // 1b. Config network diagnostics (REALITY & fallback targets)
    report.merge(config_net_report);

    // 2. System / OS diagnostics
    check_sysctl(config_meta.uses_tun_or_tproxy, opts.lang, &mut report);
    check_fd_limits(opts.lang, &mut report);
    check_ktls(opts.lang, &mut report);
    check_io_uring(opts.lang, &mut report);
    check_mtu_pmtu(opts.lang, &mut report);
    report.merge(ntp_report);
    report.merge(dns_report);
    report.merge(outbound_report);

    // 3. Firewall diagnostics
    report.merge(fw_report);

    // 4. Web-server / reverse proxy diagnostics
    report.merge(web_report);

    report
}

// ---------------------------------------------------------------------------
// Config diagnostics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct InboundPortInfo {
    listen: String,
    port: u16,
    proto_family: &'static str,
    protocol: String,
}

#[derive(Debug, Clone)]
struct RealityProbeTarget {
    tag: String,
    target: RealityTarget,
    display: String,
    sni_hint: Option<String>,
    xver: u8,
}

#[derive(Debug, Default)]
struct ConfigMeta {
    uses_tun_or_tproxy: bool,
    inbound_ports: Vec<InboundPortInfo>,
    exposed_unauth_ports: Vec<(String, u16, String)>,
    reality_targets: Vec<RealityProbeTarget>,
    fallback_targets: Vec<(String, String)>, // (tag, dest)
}

const MAX_INBOUND_PORTS_LIMIT: usize = 1024;

#[derive(Debug, Clone)]
struct BoundPortEntry {
    listen: String,
    start: u16,
    end: u16,
    proto: String,
    tag: String,
}

async fn load_and_analyze_config_file(
    path: &str,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    let raw = match tokio::fs::read_to_string(path).await {
        Ok(s) => s,
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.read_failed",
                format!(
                    "{}: {path} ({e})",
                    lang.pick("failed to read config", "ошибка чтения конфигурации")
                ),
            );
            return;
        }
    };
    let root: Value = match parse_config_str(&raw, path, ConfigFormat::Auto) {
        Ok(v) => v,
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.parse_failed",
                format!(
                    "{}: {path} ({e})",
                    lang.pick("invalid config syntax", "ошибка синтаксиса конфигурации")
                ),
            );
            return;
        }
    };

    report.push(
        Severity::Info,
        "config",
        "config.loaded",
        format!(
            "{}: {path}",
            lang.pick("loaded config", "конфигурация загружена")
        ),
    );

    analyze_config_value(&root, lang, meta, report);
}

async fn check_config_network_targets(
    meta: &ConfigMeta,
    io_timeout: Duration,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let reality_futs = meta.reality_targets.iter().map(|spec| async move {
        let mut sub = DoctorReport::new();
        probe_reality_target(spec, io_timeout, lang, &mut sub).await;
        sub
    });
    let fallback_futs = meta.fallback_targets.iter().map(|(tag, dest)| async move {
        let mut sub = DoctorReport::new();
        check_fallback_target(tag, dest, io_timeout, lang, &mut sub).await;
        sub
    });
    let (reality_reports, fallback_reports) =
        tokio::join!(join_all(reality_futs), join_all(fallback_futs));
    for sub in reality_reports {
        report.merge(sub);
    }
    for sub in fallback_reports {
        report.merge(sub);
    }
}

fn analyze_config_value(
    root: &Value,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    let mut bound_ports: Vec<BoundPortEntry> = Vec::new();
    let mut bound_unix: BTreeMap<String, String> = BTreeMap::new();
    let mut vless_reverse_portals: HashSet<String> = HashSet::new();

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for (idx, inbound) in inbounds.iter().enumerate() {
            let tag = inbound
                .get("tag")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("inbound[{idx}]"));
            let protocol = inbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_ascii_lowercase();

            if let Some(retired_name) = crate::retired::named(&protocol) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.retired_protocol",
                    format!("{tag}: {}", crate::retired::message(retired_name)),
                );
            }

            if protocol == "tun" {
                meta.uses_tun_or_tproxy = true;
            }
            if let Some(tproxy) = inbound
                .pointer("/streamSettings/sockopt/tproxy")
                .and_then(Value::as_str)
            {
                if matches!(tproxy.to_ascii_lowercase().as_str(), "tproxy" | "redirect") {
                    meta.uses_tun_or_tproxy = true;
                }
            }

            // Stream settings: TLS, REALITY, network
            let stream = inbound.get("streamSettings");
            let security = stream
                .and_then(|s| s.get("security"))
                .and_then(Value::as_str)
                .unwrap_or("none")
                .trim()
                .to_ascii_lowercase();
            let network = resolve_vless_network(stream);

            // Unsupported streamSettings.security on anytls / naive
            if matches!(protocol.as_str(), "anytls" | "naive")
                && !security.is_empty()
                && security != "none"
            {
                report.push(
                    Severity::Error,
                    "config",
                    "config.inbound_unsupported_stream_security",
                    format!(
                        "{tag}: {} ({protocol}, security={security})",
                        lang.pick(
                            "inbound does not support streamSettings.security; remove it or terminate TLS in front",
                            "inbound не поддерживает streamSettings.security; удалите его или терминируйте TLS снаружи"
                        )
                    ),
                );
            }

            // Extract (listen, port_ranges) pairs and Unix socket paths for this inbound.
            let (endpoints, unix_socket) =
                extract_inbound_endpoints(&protocol, inbound, &tag, lang, report);
            let proto_families = inbound_proto_families(&protocol, inbound);
            let primary_listen = unix_socket
                .clone()
                .or_else(|| endpoints.first().map(|(l, _)| l.clone()))
                .unwrap_or_else(|| "0.0.0.0".to_owned());
            let is_unix = unix_socket.is_some();

            if let Some(ref unix_path) = unix_socket {
                if let Some(prev_tag) = bound_unix.insert(unix_path.clone(), tag.clone()) {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.unix_socket_conflict",
                        format!(
                            "{}: {unix_path} ({prev_tag}, {tag})",
                            lang.pick("Unix socket path conflict", "конфликт пути Unix-сокета")
                        ),
                    );
                }
            } else {
                for (listen, ranges) in &endpoints {
                    for &(start, end) in ranges {
                        for &proto_family in &proto_families {
                            register_bound_port(
                                &mut bound_ports,
                                listen,
                                start,
                                end,
                                proto_family,
                                &tag,
                                lang,
                                report,
                            );
                            // Track individual ports (capped) plus always 80/443 for web-server checks.
                            let count = usize::from(end.saturating_sub(start)) + 1;
                            if count <= MAX_INBOUND_PORTS_LIMIT {
                                for port in start..=end {
                                    meta.inbound_ports.push(InboundPortInfo {
                                        listen: listen.clone(),
                                        port,
                                        proto_family,
                                        protocol: protocol.clone(),
                                    });
                                }
                            } else {
                                for well_known in [80u16, 443u16] {
                                    if well_known >= start && well_known <= end {
                                        meta.inbound_ports.push(InboundPortInfo {
                                            listen: listen.clone(),
                                            port: well_known,
                                            proto_family,
                                            protocol: protocol.clone(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Auth & exposure checks for socks, mixed, http, naive
            check_inbound_auth_and_exposure(
                &tag, &protocol, inbound, &endpoints, is_unix, lang, meta, report,
            );

            // TLS & REALITY checks
            if security == "tls" {
                if let Some(tls) = stream.and_then(|s| s.get("tlsSettings")) {
                    check_tls_settings(&tag, tls, true, lang, report);
                } else {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.tls_missing_settings",
                        format!(
                            "{tag}: {}",
                            lang.pick(
                                "security=tls without tlsSettings",
                                "security=tls без секции tlsSettings"
                            )
                        ),
                    );
                }
            } else if matches!(protocol.as_str(), "hysteria" | "hysteria2") {
                if let Some(tls) = stream.and_then(|s| s.get("tlsSettings")) {
                    check_tls_settings(&tag, tls, true, lang, report);
                }
            } else if security == "reality" {
                if let Some(reality) = stream.and_then(|s| s.get("realitySettings")) {
                    check_reality_settings(
                        &tag,
                        reality,
                        &endpoints,
                        unix_socket.as_deref(),
                        lang,
                        meta,
                        report,
                    );
                } else {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.reality_missing_settings",
                        format!(
                            "{tag}: {}",
                            lang.pick(
                                "security=reality without realitySettings",
                                "security=reality без секции realitySettings"
                            )
                        ),
                    );
                }
            }

            // QUIC protocol-specific cert checks (tuic, tuic5, shadowquic, masque)
            check_quic_inbound_certs(&tag, &protocol, inbound, lang, report);

            // PROXY protocol / acceptProxyProtocol / finalmask / fallbacks checks
            check_proxy_protocol_and_fallbacks(
                &tag,
                &protocol,
                inbound,
                stream,
                &network,
                &security,
                &primary_listen,
                is_unix,
                lang,
                meta,
                report,
            );

            // VLESS Vision, decryption, encryption, sniffing & reverse portal checks
            if protocol == "vless" {
                check_vless_inbound(
                    &tag,
                    inbound,
                    &network,
                    &security,
                    &primary_listen,
                    is_unix,
                    &mut vless_reverse_portals,
                    lang,
                    report,
                );
            }

            // Shadowsocks weak cipher check
            if protocol == "shadowsocks" {
                if let Some(method) = inbound.pointer("/settings/method").and_then(Value::as_str) {
                    check_ss_cipher(&tag, method, lang, report);
                }
                for key in ["/settings/clients", "/settings/users"] {
                    if let Some(clients) = inbound.pointer(key).and_then(Value::as_array) {
                        for c in clients {
                            if let Some(method) = c.get("method").and_then(Value::as_str) {
                                check_ss_cipher(&tag, method, lang, report);
                            }
                        }
                    }
                }
            }
        }
    }

    // Collect outbound tags, check retired protocols, weak ciphers, outbound TLS, and dialerProxy.
    let mut outbound_tags: HashSet<String> = HashSet::new();
    let mut outbound_tag_list: Vec<String> = Vec::new();
    let mut dialer_edges: Vec<(String, String)> = Vec::new();

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for (idx, outbound) in outbounds.iter().enumerate() {
            let tag = outbound
                .get("tag")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("outbound[{idx}]"));
            if let Some(raw_tag) = outbound.get("tag").and_then(Value::as_str) {
                if !raw_tag.is_empty() {
                    if outbound_tags.insert(raw_tag.to_owned()) {
                        outbound_tag_list.push(raw_tag.to_owned());
                    }
                }
            }
            let protocol = outbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();

            if let Some(retired_name) = crate::retired::named(&protocol) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.retired_protocol",
                    format!("{tag}: {}", crate::retired::message(retired_name)),
                );
            }

            if protocol == "shadowsocks" {
                if let Some(method) = outbound.pointer("/settings/method").and_then(Value::as_str) {
                    check_ss_cipher(&tag, method, lang, report);
                }
                if let Some(servers) = outbound
                    .pointer("/settings/servers")
                    .and_then(Value::as_array)
                {
                    for s in servers {
                        if let Some(method) = s.get("method").and_then(Value::as_str) {
                            check_ss_cipher(&tag, method, lang, report);
                        }
                    }
                }
            }

            if protocol == "vless" {
                check_vless_outbound(&tag, outbound, lang, report);
            }

            // Outbound TLS checks (allowInsecure, version range, weak ciphers)
            if let Some(tls) = outbound.pointer("/streamSettings/tlsSettings") {
                if !tls.is_null() {
                    check_tls_settings(&tag, tls, false, lang, report);
                }
            }
            // Protocol-specific allowInsecure / insecure flags on QUIC outbounds
            if matches!(protocol.as_str(), "tuic" | "tuic5" | "shadowquic")
                && outbound
                    .pointer("/settings/allowInsecure")
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                report.push(
                    Severity::Error,
                    "config",
                    "config.tls_allow_insecure",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "allowInsecure=true disables TLS certificate verification",
                            "allowInsecure=true отключает проверку TLS-сертификата"
                        )
                    ),
                );
            }

            // dialerProxy collection
            if let Some(dialer) = outbound
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                dialer_edges.push((tag, dialer.to_owned()));
            }
        }
    }

    // Proxy groups & proxy providers
    let proxy_group_names = check_proxy_groups_and_providers(root, &outbound_tags, lang, report);

    // dialerProxy target & cycle checks
    check_dialer_proxies(
        &dialer_edges,
        &outbound_tags,
        &proxy_group_names,
        lang,
        report,
    );

    // Balancers, observatory & burstObservatory
    let balancer_tags = check_balancers_and_observatory(root, &outbound_tag_list, lang, report);

    // TUN / autoRoute / autoRedirect checks
    check_tun_and_auto_redirect(root, lang, meta, report);

    // Routing rules, .srs rule-sets, and FakeDNS checks
    check_routing_and_fakedns(
        root,
        &outbound_tags,
        &proxy_group_names,
        &balancer_tags,
        &vless_reverse_portals,
        lang,
        report,
    );

    // Clash API, gRPC API, and metrics exposure & port conflict checks
    check_clash_api(root, &mut bound_ports, lang, report);

    // Policy timeouts check
    check_policy_timeouts(root, lang, report);
}

fn resolve_vless_network(stream: Option<&Value>) -> String {
    let raw = stream
        .and_then(|s| s.get("method"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            stream
                .and_then(|s| s.get("network"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("raw");
    raw.trim().to_ascii_lowercase()
}

fn parse_network_list_families(val: Option<&Value>) -> Vec<&'static str> {
    let mut parts: Vec<String> = Vec::new();
    match val {
        Some(Value::String(s)) => {
            for p in s.split(',') {
                let p = p.trim().to_ascii_lowercase();
                if !p.is_empty() {
                    parts.push(p);
                }
            }
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    for p in s.split(',') {
                        let p = p.trim().to_ascii_lowercase();
                        if !p.is_empty() {
                            parts.push(p);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    let mut out = Vec::new();
    if parts.iter().any(|p| p == "tcp") {
        out.push("tcp");
    }
    if parts.iter().any(|p| p == "udp") {
        out.push("udp");
    }
    if out.is_empty() {
        out.push("tcp");
    }
    out
}

fn inbound_proto_families(protocol: &str, inbound: &Value) -> Vec<&'static str> {
    match protocol {
        "tun" => Vec::new(),
        "hysteria" | "hysteria2" | "tuic" | "tuic5" | "wireguard" | "masque" | "shadowquic" => {
            vec!["udp"]
        }
        "vless" => {
            let stream = inbound.get("streamSettings");
            let network = resolve_vless_network(stream);
            let security = stream
                .and_then(|s| s.get("security"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if matches!(network.as_str(), "xhttp" | "splithttp") && security == "tls" {
                // Runtime (`config.rs`) creates `Transport::Http3` (UDP-only) strictly when
                // `tlsSettings.alpn == ["h3"]`; any other ALPN list (including `["h3", "h2"]`)
                // creates `Transport::Tls` (TCP-only).
                let is_h3_only = match stream.and_then(|s| s.pointer("/tlsSettings/alpn")) {
                    Some(Value::Array(arr)) => {
                        arr.len() == 1
                            && arr[0]
                                .as_str()
                                .is_some_and(|a| a.trim().eq_ignore_ascii_case("h3"))
                    }
                    Some(Value::String(s)) => {
                        let parts: Vec<&str> = s
                            .split(',')
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                            .collect();
                        parts.len() == 1 && parts[0].eq_ignore_ascii_case("h3")
                    }
                    _ => false,
                };
                if is_h3_only {
                    return vec!["udp"];
                }
            }
            vec!["tcp"]
        }
        "shadowsocks" => parse_network_list_families(inbound.pointer("/settings/network")),
        "dokodemo-door" | "tunnel" => parse_network_list_families(
            inbound
                .pointer("/settings/network")
                .or_else(|| inbound.pointer("/settings/allowedNetwork")),
        ),
        "mieru" => parse_network_list_families(
            inbound
                .pointer("/settings/transport")
                .or_else(|| inbound.pointer("/settings/network")),
        ),
        _ => vec!["tcp"],
    }
}

fn extract_inbound_endpoints(
    protocol: &str,
    inbound: &Value,
    tag: &str,
    lang: Lang,
    report: &mut DoctorReport,
) -> (Vec<(String, Vec<(u16, u16)>)>, Option<String>) {
    if protocol == "tun" {
        return (Vec::new(), None);
    }

    // TUIC / ShadowQUIC use `settings.addresses` (or flat top-level `addresses`).
    if matches!(protocol, "tuic" | "tuic5" | "shadowquic") {
        let addrs_val = inbound
            .pointer("/settings/addresses")
            .or_else(|| inbound.get("addresses"))
            .and_then(Value::as_array);
        if let Some(arr) = addrs_val {
            let mut out = Vec::new();
            for item in arr {
                if let Some(raw) = item.as_str() {
                    let (host, port) = split_host_port(raw, 0);
                    if port != 0 {
                        out.push((host, vec![(port, port)]));
                    } else {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.invalid_port",
                            format!(
                                "{tag}: {} ({raw})",
                                lang.pick(
                                    "invalid inbound port (must be 1..=65535)",
                                    "некорректный порт inbound (допустимо 1..=65535)"
                                )
                            ),
                        );
                    }
                }
            }
            if !out.is_empty() {
                return (out, None);
            }
        }
    }

    let default_listen = match protocol {
        "socks" | "http" | "mixed" => "127.0.0.1",
        "masque" => "::",
        _ => "0.0.0.0",
    };

    let listen = if matches!(
        protocol,
        "anytls" | "shadowtls" | "naive" | "mieru" | "masque"
    ) {
        inbound
            .pointer("/settings/listen")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                inbound
                    .get("listen")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(default_listen)
            .to_owned()
    } else {
        inbound
            .get("listen")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_listen)
            .to_owned()
    };

    if listen.starts_with('/') || listen.starts_with('@') {
        let clean_path = listen
            .split_once(',')
            .map_or(listen.as_str(), |(p, _)| p)
            .to_owned();
        return (Vec::new(), Some(clean_path));
    }

    let port_val = if matches!(
        protocol,
        "anytls" | "shadowtls" | "naive" | "mieru" | "masque"
    ) {
        inbound
            .pointer("/settings/port")
            .filter(|v| !v.is_null() && v.as_u64() != Some(0))
            .or_else(|| inbound.get("port").filter(|v| !v.is_null()))
            .or_else(|| inbound.pointer("/settings/port").filter(|v| !v.is_null()))
    } else {
        inbound.get("port").filter(|v| !v.is_null())
    };

    let Some(port_val) = port_val else {
        return (Vec::new(), None);
    };

    let parsed = parse_port_ranges(port_val);
    if !parsed.invalid_ports.is_empty() {
        report.push(
            Severity::Error,
            "config",
            "config.invalid_port",
            format!(
                "{tag}: {} ({})",
                lang.pick(
                    "invalid inbound port (must be 1..=65535)",
                    "некорректный порт inbound (допустимо 1..=65535)"
                ),
                parsed.invalid_ports.join(", ")
            ),
        );
    }
    if !parsed.invalid_ranges.is_empty() {
        report.push(
            Severity::Error,
            "config",
            "config.invalid_port_range",
            format!(
                "{tag}: {} ({})",
                lang.pick(
                    "invalid or reversed inbound port range (expected start..=end within 1..=65535)",
                    "некорректный или перевёрнутый диапазон портов inbound (ожидается start..=end в пределах 1..=65535)"
                ),
                parsed.invalid_ranges.join(", ")
            ),
        );
    }
    if parsed.overflowed {
        report.push(
            Severity::Error,
            "config",
            "config.port_range_too_large",
            format!(
                "{tag}: {} ({} > {MAX_INBOUND_PORTS_LIMIT})",
                lang.pick(
                    "inbound port count exceeds maximum limit",
                    "количество портов inbound превышает лимит"
                ),
                parsed.total
            ),
        );
    }
    if parsed.ranges.is_empty() {
        return (Vec::new(), None);
    }
    (vec![(listen, parsed.ranges)], None)
}

struct PortRangeParse {
    ranges: Vec<(u16, u16)>,
    total: usize,
    overflowed: bool,
    invalid_ports: Vec<String>,
    invalid_ranges: Vec<String>,
}

fn parse_port_ranges(v: &Value) -> PortRangeParse {
    fn collect(v: &Value, out: &mut PortRangeParse) {
        match v {
            Value::Number(n) => {
                if let Some(p) = n.as_u64().and_then(|p| u16::try_from(p).ok()) {
                    if p != 0 {
                        out.ranges.push((p, p));
                        out.total = out.total.saturating_add(1);
                    } else {
                        out.invalid_ports.push("0".to_owned());
                    }
                } else {
                    out.invalid_ports.push(n.to_string());
                }
            }
            Value::String(s) => {
                let mut any_part = false;
                for raw_part in s.split(',') {
                    any_part = true;
                    let part = raw_part.trim();
                    if part.is_empty() {
                        out.invalid_ports.push(format!("{s:?}"));
                        continue;
                    }
                    if let Some((a, b)) = part.split_once('-') {
                        match (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
                            (Ok(start), Ok(end))
                                if start >= 1
                                    && end >= 1
                                    && start <= u64::from(u16::MAX)
                                    && end <= u64::from(u16::MAX)
                                    && start <= end =>
                            {
                                out.ranges.push((start as u16, end as u16));
                                out.total = out.total.saturating_add((end - start) as usize + 1);
                            }
                            _ => {
                                out.invalid_ranges.push(part.to_owned());
                            }
                        }
                    } else {
                        match part.parse::<u64>() {
                            Ok(p) if (1..=u64::from(u16::MAX)).contains(&p) => {
                                out.ranges.push((p as u16, p as u16));
                                out.total = out.total.saturating_add(1);
                            }
                            _ => {
                                out.invalid_ports.push(part.to_owned());
                            }
                        }
                    }
                }
                if !any_part {
                    out.invalid_ports.push(format!("{s:?}"));
                }
            }
            Value::Array(items) => {
                if items.is_empty() {
                    out.invalid_ports.push("[]".to_owned());
                } else {
                    for item in items {
                        collect(item, out);
                    }
                }
            }
            other => {
                out.invalid_ports.push(other.to_string());
            }
        }
    }

    let mut out = PortRangeParse {
        ranges: Vec::new(),
        total: 0,
        overflowed: false,
        invalid_ports: Vec::new(),
        invalid_ranges: Vec::new(),
    };
    collect(v, &mut out);
    out.overflowed = out.total > MAX_INBOUND_PORTS_LIMIT;
    out
}

fn extract_port_ranges(v: &Value) -> (Vec<(u16, u16)>, usize, bool) {
    let parsed = parse_port_ranges(v);
    (parsed.ranges, parsed.total, parsed.overflowed)
}

#[allow(clippy::too_many_arguments)]
fn register_bound_port(
    bound_ports: &mut Vec<BoundPortEntry>,
    listen: &str,
    start: u16,
    end: u16,
    proto: &str,
    tag: &str,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let norm_listen = normalize_listen(listen);
    for existing in bound_ports.iter() {
        if existing.proto == proto
            && existing.start <= end
            && start <= existing.end
            && listens_overlap(&existing.listen, &norm_listen)
        {
            let overlap_port = start.max(existing.start);
            let detail = if existing.listen == norm_listen {
                format!(
                    "{norm_listen}:{overlap_port}/{proto} ({}, {tag})",
                    existing.tag
                )
            } else if norm_listen == "0.0.0.0" {
                format!(
                    "{norm_listen}:{overlap_port}/{proto} overlaps {}:{overlap_port}/{proto} ({}, {tag})",
                    existing.listen, existing.tag
                )
            } else {
                format!(
                    "{norm_listen}:{overlap_port}/{proto} overlaps wildcard ({}, {tag})",
                    existing.tag
                )
            };
            report.push(
                Severity::Error,
                "config",
                "config.port_conflict",
                format!("{}: {detail}", lang.pick("port conflict", "конфликт порта")),
            );
            break;
        }
    }
    bound_ports.push(BoundPortEntry {
        listen: norm_listen,
        start,
        end,
        proto: proto.to_owned(),
        tag: tag.to_owned(),
    });
}

fn listens_overlap(a: &str, b: &str) -> bool {
    let na = normalize_listen(a);
    let nb = normalize_listen(b);
    na == nb || na == "0.0.0.0" || nb == "0.0.0.0"
}

fn normalize_listen(listen: &str) -> String {
    let trimmed = listen.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return "127.0.0.1".to_owned();
    }
    match trimmed {
        "" | "*" | "0.0.0.0" | "::" | "[::]" => "0.0.0.0".to_owned(),
        other => other.trim_matches(['[', ']']).to_owned(),
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(['[', ']']);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

pub(crate) fn is_loopback_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if let Ok(ip) = trimmed.trim_matches(['[', ']']).parse::<IpAddr>() {
        return ip.is_loopback();
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some((host, _)) = trimmed.rsplit_once(':') {
        let host = host.trim().trim_matches(['[', ']']);
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        return host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn check_inbound_auth_and_exposure(
    tag: &str,
    protocol: &str,
    inbound: &Value,
    endpoints: &[(String, Vec<(u16, u16)>)],
    is_unix: bool,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    match protocol {
        "socks" | "mixed" | "http" => {
            let auth = inbound
                .pointer("/settings/auth")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            // Matching client.rs: `accounts` takes precedence over `users` when set.
            let configured_accounts = inbound
                .pointer("/settings/accounts")
                .and_then(Value::as_array)
                .or_else(|| inbound.pointer("/settings/users").and_then(Value::as_array));
            let has_accounts = configured_accounts.is_some_and(|a| !a.is_empty());

            if auth == "password" && !has_accounts {
                report.push(
                    Severity::Error,
                    "config",
                    "config.local_auth_empty_accounts",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "auth=\"password\" requires non-empty settings.accounts or settings.users",
                            "auth=\"password\" требует непустой список settings.accounts или settings.users"
                        )
                    ),
                );
            }

            let is_authenticated = auth != "noauth" && has_accounts;
            if !is_unix && !is_authenticated {
                for (listen, ranges) in endpoints {
                    if !is_loopback_addr(listen) {
                        for &(start, _) in ranges {
                            meta.exposed_unauth_ports.push((
                                listen.clone(),
                                start,
                                protocol.to_owned(),
                            ));
                        }
                    }
                }
            }
        }
        "naive" => {
            let users_empty = inbound
                .pointer("/settings/users")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty);
            let allow_anon = inbound
                .pointer("/settings/allowAnonymous")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if users_empty && !allow_anon {
                report.push(
                    Severity::Error,
                    "config",
                    "config.naive_missing_users",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "naive inbound requires non-empty settings.users (or allowAnonymous=true)",
                            "naive inbound требует непустой список settings.users (или allowAnonymous=true)"
                        )
                    ),
                );
            } else if users_empty && allow_anon && !is_unix {
                for (listen, ranges) in endpoints {
                    if !is_loopback_addr(listen) {
                        for &(start, _) in ranges {
                            meta.exposed_unauth_ports.push((
                                listen.clone(),
                                start,
                                protocol.to_owned(),
                            ));
                        }
                        report.push(
                            Severity::Warning,
                            "config",
                            "config.naive_anonymous_public",
                            format!(
                                "{tag}: {}",
                                lang.pick(
                                    "naive inbound allows anonymous access on non-loopback address",
                                    "naive inbound разрешает анонимный доступ на внешнем адресе"
                                )
                            ),
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn check_vless_inbound(
    tag: &str,
    inbound: &Value,
    network: &str,
    security: &str,
    listen: &str,
    is_unix: bool,
    vless_reverse_portals: &mut HashSet<String>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let raw_decryption = inbound
        .pointer("/settings/decryption")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let decryption_active = if !raw_decryption.is_empty() && raw_decryption != "none" {
        match crate::vless_enc::ServerInstance::parse(raw_decryption) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                report.push(
                    Severity::Error,
                    "config",
                    "config.vless_invalid_decryption",
                    format!(
                        "{tag}: {} ({e})",
                        lang.pick(
                            "invalid VLESS settings.decryption",
                            "некорректный параметр VLESS settings.decryption"
                        )
                    ),
                );
                true
            }
        }
    } else {
        false
    };

    // Default flow precedence: settings.flow -> settings.clientsDefaults.flow -> ""
    let default_flow = inbound
        .pointer("/settings/flow")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            inbound
                .pointer("/settings/clientsDefaults/flow")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");

    let mut invalid_flow_reported = false;
    if !matches!(default_flow, "" | "xtls-rprx-vision") {
        invalid_flow_reported = true;
        report.push(
            Severity::Error,
            "config",
            "config.vless_invalid_flow",
            format!(
                "{tag}: {} ({default_flow:?})",
                lang.pick(
                    "unsupported VLESS flow (expected \"\" or \"xtls-rprx-vision\")",
                    "неподдерживаемый VLESS flow (ожидается \"\" или \"xtls-rprx-vision\")"
                )
            ),
        );
    }

    // Xray: `clients` takes precedence over `users` when both are present.
    let clients = inbound
        .pointer("/settings/clients")
        .and_then(Value::as_array)
        .or_else(|| inbound.pointer("/settings/users").and_then(Value::as_array));

    let mut any_vision = default_flow == "xtls-rprx-vision";
    let mut any_vision_flow =
        matches!(default_flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443");
    let mut any_missing_vision = false;
    let mut client_encryption_reported = false;
    let mut invalid_uuid_reported = false;

    if let Some(clients) = clients {
        for c in clients {
            let valid_uuid = c
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok());
            if !valid_uuid && !invalid_uuid_reported {
                invalid_uuid_reported = true;
                let shown = c.get("id").map_or_else(
                    || "<missing>".to_owned(),
                    |v| {
                        v.as_str()
                            .map_or_else(|| v.to_string(), |s| format!("{s:?}"))
                    },
                );
                report.push(
                    Severity::Error,
                    "config",
                    "config.vless_invalid_uuid",
                    format!(
                        "{tag}: {} ({shown})",
                        lang.pick(
                            "invalid VLESS client UUID",
                            "некорректный UUID клиента VLESS"
                        )
                    ),
                );
            }
            if let Some(enc) = c.get("encryption").and_then(Value::as_str) {
                if !enc.is_empty()
                    && !enc.eq_ignore_ascii_case("none")
                    && !client_encryption_reported
                {
                    client_encryption_reported = true;
                    report.push(
                        Severity::Error,
                        "config",
                        "config.vless_inbound_client_encryption",
                        format!(
                            "{tag}: {} ({enc:?})",
                            lang.pick(
                                "VLESS inbound client.encryption must not be set (use settings.decryption)",
                                "VLESS inbound client.encryption не должен задаваться (используйте settings.decryption)"
                            )
                        ),
                    );
                }
            }
            if let Some(rev_tag) = c.pointer("/reverse/tag").and_then(Value::as_str) {
                let trimmed = rev_tag.trim();
                if !trimmed.is_empty() {
                    vless_reverse_portals.insert(trimmed.to_owned());
                }
            }
            let flow = c
                .get("flow")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_flow);
            if matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
                any_vision_flow = true;
            }
            if !matches!(flow, "" | "xtls-rprx-vision") {
                if !invalid_flow_reported {
                    invalid_flow_reported = true;
                    report.push(
                        Severity::Error,
                        "config",
                        "config.vless_invalid_flow",
                        format!(
                            "{tag}: {} ({flow:?})",
                            lang.pick(
                                "unsupported VLESS flow (expected \"\" or \"xtls-rprx-vision\")",
                                "неподдерживаемый VLESS flow (ожидается \"\" или \"xtls-rprx-vision\")"
                            )
                        ),
                    );
                }
            } else if flow == "xtls-rprx-vision" {
                any_vision = true;
            } else {
                any_missing_vision = true;
            }
        }
    }

    if any_vision_flow {
        if !matches!(network, "raw" | "tcp") {
            report.push(
                Severity::Error,
                "config",
                "config.vless_vision_incompatible_transport",
                format!(
                    "{tag}: {} (network={network})",
                    lang.pick(
                        "VLESS Vision flow requires raw/tcp transport",
                        "VLESS flow Vision требует транспорт raw/tcp"
                    )
                ),
            );
        }
        if !matches!(security, "tls" | "reality") {
            report.push(
                Severity::Error,
                "config",
                "config.vless_vision_requires_tls_or_reality",
                format!(
                    "{tag}: {} (security={security})",
                    lang.pick(
                        "VLESS Vision flow requires TLS or REALITY security",
                        "VLESS flow Vision требует security=\"tls\" или \"reality\""
                    )
                ),
            );
        }
    }

    let has_fallbacks = inbound
        .pointer("/settings/fallbacks")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());

    if decryption_active {
        if any_vision {
            report.push(
                Severity::Error,
                "config",
                "config.vless_decryption_vision_conflict",
                format!(
                    "{tag}: {}",
                    lang.pick(
                        "VLESS decryption cannot be combined with xtls-rprx-vision flow",
                        "VLESS decryption несовместим с flow xtls-rprx-vision"
                    )
                ),
            );
        }
        if has_fallbacks {
            report.push(
                Severity::Error,
                "config",
                "config.vless_decryption_fallbacks_conflict",
                format!(
                    "{tag}: {}",
                    lang.pick(
                        "VLESS decryption cannot be combined with fallbacks",
                        "VLESS decryption несовместим с fallbacks"
                    )
                ),
            );
        }
    } else {
        let is_tcp_or_raw = matches!(network, "tcp" | "raw");
        if is_tcp_or_raw
            && matches!(security, "reality" | "tls")
            && clients.is_some_and(|c| !c.is_empty())
            && any_missing_vision
        {
            report.push(
                Severity::Warning,
                "config",
                "config.vless_missing_vision",
                format!(
                    "{tag}: {}",
                    lang.pick(
                        "VLESS over TCP/TLS/REALITY without xtls-rprx-vision flow",
                        "VLESS поверх TCP/TLS/REALITY без flow xtls-rprx-vision"
                    )
                ),
            );
        }
        if matches!(security, "" | "none") && !is_unix && !is_loopback_addr(listen) {
            report.push(
                Severity::Warning,
                "config",
                "config.vless_plaintext_public",
                format!(
                    "{tag}: {}",
                    lang.pick(
                        "VLESS inbound bound to non-loopback with security=\"none\" and no decryption",
                        "VLESS inbound на внешнем адресе с security=\"none\" и без decryption"
                    )
                ),
            );
        }
    }

    let sniffing_enabled = inbound
        .pointer("/sniffing/enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !sniffing_enabled {
        report.push(
            Severity::Warning,
            "config",
            "config.vless_missing_sniffing",
            format!(
                "{tag}: {}",
                lang.pick(
                    "sniffing disabled on VLESS inbound",
                    "sniffing отключён на VLESS inbound"
                )
            ),
        );
    }
}

fn check_vless_outbound(tag: &str, outbound: &Value, lang: Lang, report: &mut DoctorReport) {
    let stream = outbound.get("streamSettings");
    let network = resolve_vless_network(stream);
    let security = stream
        .and_then(|s| s.get("security"))
        .and_then(Value::as_str)
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();

    let Some(vnext) = outbound
        .pointer("/settings/vnext")
        .and_then(Value::as_array)
    else {
        return;
    };

    let mut invalid_uuid_reported = false;
    let mut invalid_encryption_reported = false;
    let mut invalid_flow_reported = false;
    let mut encryption_vision_conflict_reported = false;
    let mut vision_transport_reported = false;
    let mut vision_security_reported = false;

    for server in vnext {
        let Some(users) = server.get("users").and_then(Value::as_array) else {
            continue;
        };
        for user in users {
            let valid_uuid = user
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok());
            if !valid_uuid && !invalid_uuid_reported {
                invalid_uuid_reported = true;
                let shown = user.get("id").map_or_else(
                    || "<missing>".to_owned(),
                    |v| {
                        v.as_str()
                            .map_or_else(|| v.to_string(), |s| format!("{s:?}"))
                    },
                );
                report.push(
                    Severity::Error,
                    "config",
                    "config.vless_invalid_uuid",
                    format!(
                        "{tag}: {} ({shown})",
                        lang.pick(
                            "invalid VLESS user UUID",
                            "некорректный UUID пользователя VLESS"
                        )
                    ),
                );
            }

            let mut encryption_active = false;
            if let Some(enc_val) = user.get("encryption") {
                match enc_val.as_str() {
                    Some(raw_enc) => match crate::vless_enc::ClientInstance::parse(raw_enc) {
                        Ok(Some(_)) => encryption_active = true,
                        Ok(None) => {}
                        Err(e) => {
                            if !invalid_encryption_reported {
                                invalid_encryption_reported = true;
                                report.push(
                                    Severity::Error,
                                    "config",
                                    "config.vless_invalid_encryption",
                                    format!(
                                        "{tag}: {} ({e})",
                                        lang.pick(
                                            "invalid VLESS outbound user.encryption",
                                            "некорректный параметр VLESS outbound user.encryption"
                                        )
                                    ),
                                );
                            }
                        }
                    },
                    None => {
                        if !invalid_encryption_reported {
                            invalid_encryption_reported = true;
                            report.push(
                                Severity::Error,
                                "config",
                                "config.vless_invalid_encryption",
                                format!(
                                    "{tag}: {} ({enc_val})",
                                    lang.pick(
                                        "invalid VLESS outbound user.encryption",
                                        "некорректный параметр VLESS outbound user.encryption"
                                    )
                                ),
                            );
                        }
                    }
                }
            }

            let flow = user.get("flow").and_then(Value::as_str).unwrap_or("");
            if !matches!(flow, "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
                if !invalid_flow_reported {
                    invalid_flow_reported = true;
                    report.push(
                        Severity::Error,
                        "config",
                        "config.vless_invalid_flow",
                        format!(
                            "{tag}: {} ({flow:?})",
                            lang.pick(
                                "unsupported VLESS outbound flow (expected \"\", \"xtls-rprx-vision\", or \"xtls-rprx-vision-udp443\")",
                                "неподдерживаемый VLESS outbound flow (ожидается \"\", \"xtls-rprx-vision\" или \"xtls-rprx-vision-udp443\")"
                            )
                        ),
                    );
                }
            } else if matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
                if encryption_active && !encryption_vision_conflict_reported {
                    encryption_vision_conflict_reported = true;
                    report.push(
                        Severity::Error,
                        "config",
                        "config.vless_encryption_vision_conflict",
                        format!(
                            "{tag}: {}",
                            lang.pick(
                                "VLESS outbound encryption cannot be combined with Vision flow",
                                "VLESS outbound encryption несовместим с flow Vision"
                            )
                        ),
                    );
                }
                if !matches!(network.as_str(), "raw" | "tcp") && !vision_transport_reported {
                    vision_transport_reported = true;
                    report.push(
                        Severity::Error,
                        "config",
                        "config.vless_vision_incompatible_transport",
                        format!(
                            "{tag}: {} (network={network})",
                            lang.pick(
                                "VLESS Vision flow requires raw/tcp transport",
                                "VLESS flow Vision требует транспорт raw/tcp"
                            )
                        ),
                    );
                }
                if !matches!(security.as_str(), "tls" | "reality") && !vision_security_reported {
                    vision_security_reported = true;
                    report.push(
                        Severity::Error,
                        "config",
                        "config.vless_vision_requires_tls_or_reality",
                        format!(
                            "{tag}: {} (security={security})",
                            lang.pick(
                                "VLESS Vision flow requires TLS or REALITY security",
                                "VLESS flow Vision требует security=\"tls\" или \"reality\""
                            )
                        ),
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_proxy_protocol_and_fallbacks(
    tag: &str,
    protocol: &str,
    inbound: &Value,
    stream: Option<&Value>,
    network: &str,
    security: &str,
    listen: &str,
    is_unix: bool,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    let accept_pp = stream.is_some_and(|s| {
        s.pointer("/sockopt/acceptProxyProtocol")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || s.pointer("/tcpSettings/acceptProxyProtocol")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || s.pointer("/rawSettings/acceptProxyProtocol")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || s.pointer("/wsSettings/acceptProxyProtocol")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || s.pointer("/httpupgradeSettings/acceptProxyProtocol")
                .and_then(Value::as_bool)
                .unwrap_or(false)
    });
    let has_trusted_sources = stream
        .and_then(|s| s.pointer("/sockopt/trustedProxyProtocolSources"))
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_finalmask_pp = stream
        .and_then(|s| s.pointer("/finalmask/tcp"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|m| {
                m.get("type").and_then(Value::as_str).is_some_and(|t| {
                    matches!(
                        t.to_ascii_lowercase().as_str(),
                        "proxy-protocol" | "proxy_protocol"
                    )
                })
            })
        });

    if protocol != "vless" {
        if accept_pp {
            report.push(
                Severity::Warning,
                "config",
                "config.proxy_protocol_unsupported_protocol",
                format!(
                    "{tag}: {} ({protocol})",
                    lang.pick(
                        "acceptProxyProtocol is not implemented for this inbound protocol",
                        "acceptProxyProtocol не поддерживается для данного протокола inbound"
                    )
                ),
            );
        }
    } else {
        let is_public = !is_unix && !is_loopback_addr(listen);
        if has_finalmask_pp {
            if accept_pp {
                report.push(
                    Severity::Error,
                    "config",
                    "config.proxy_protocol_finalmask_conflict",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "finalmask.tcp proxy-protocol cannot be combined with acceptProxyProtocol",
                            "finalmask.tcp proxy-protocol несовместим с acceptProxyProtocol"
                        )
                    ),
                );
            }
            if !has_trusted_sources {
                report.push(
                    Severity::Error,
                    "config",
                    "config.proxy_protocol_missing_trusted_sources",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "finalmask.tcp proxy-protocol requires trustedProxyProtocolSources",
                            "finalmask.tcp proxy-protocol требует trustedProxyProtocolSources"
                        )
                    ),
                );
            }
        }
        if accept_pp {
            let unsupported_combo = (matches!(network, "ws" | "websocket" | "httpupgrade")
                && matches!(security, "" | "none")
                && is_public)
                || (network == "grpc" && matches!(security, "" | "none") && !is_unix)
                || (security == "tls"
                    && matches!(network, "raw" | "tcp" | "xhttp" | "splithttp" | "grpc"));
            if unsupported_combo {
                report.push(
                    Severity::Error,
                    "config",
                    "config.proxy_protocol_unsupported_transport",
                    format!(
                        "{tag}: {} (network={network}, security={security})",
                        lang.pick(
                            "acceptProxyProtocol is not supported on this transport/security combination",
                            "acceptProxyProtocol не поддерживается для данной комбинации transport/security"
                        )
                    ),
                );
            } else if is_public && !has_trusted_sources {
                report.push(
                    Severity::Error,
                    "config",
                    "config.proxy_protocol_missing_trusted_sources",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "acceptProxyProtocol on non-loopback listener without trustedProxyProtocolSources",
                            "acceptProxyProtocol на внешнем адресе без trustedProxyProtocolSources"
                        )
                    ),
                );
            }
        }
    }

    // Fallbacks checks
    if let Some(fallbacks) = inbound
        .pointer("/settings/fallbacks")
        .and_then(Value::as_array)
    {
        if !fallbacks.is_empty() && protocol == "vless" {
            if !matches!(security, "tls" | "reality") {
                report.push(
                    Severity::Error,
                    "config",
                    "config.fallbacks_require_tls_or_reality",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "fallbacks require a TLS or REALITY inbound",
                            "fallbacks требуют TLS или REALITY inbound"
                        )
                    ),
                );
            } else if security == "reality" && !matches!(network, "tcp" | "raw") {
                report.push(
                    Severity::Error,
                    "config",
                    "config.fallbacks_require_tcp",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "REALITY fallbacks require TCP/raw transport",
                            "REALITY fallbacks требуют транспорт TCP/raw"
                        )
                    ),
                );
            }
        }
        for fb in fallbacks {
            if let Some(xver_val) = fb.get("xver").filter(|v| !v.is_null()) {
                let valid = xver_val.as_u64().is_some_and(|v| v <= 2);
                if !valid {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.fallback_invalid_xver",
                        format!(
                            "{tag}: {} (xver={xver_val})",
                            lang.pick(
                                "fallback xver must be 0, 1, or 2",
                                "fallback xver должен быть 0, 1 или 2"
                            )
                        ),
                    );
                }
            }
            if let Some(dest) = fb.get("dest") {
                let dest_str = match dest {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => format!("127.0.0.1:{n}"),
                    _ => continue,
                };
                if !dest_str.is_empty() {
                    meta.fallback_targets.push((tag.to_owned(), dest_str));
                }
            }
        }
    }
}

fn tls_version_rank(v: &str) -> std::result::Result<Option<u8>, ()> {
    match v.trim() {
        "" => Ok(None),
        "1.0" | "TLS1.0" => Ok(Some(10)),
        "1.1" | "TLS1.1" => Ok(Some(11)),
        "1.2" | "TLS1.2" => Ok(Some(12)),
        "1.3" | "TLS1.3" => Ok(Some(13)),
        _ => Err(()),
    }
}

fn check_tls_settings(
    tag: &str,
    tls: &Value,
    is_inbound: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
        report.push(
            Severity::Error,
            "config",
            "config.tls_allow_insecure",
            format!(
                "{tag}: {}",
                lang.pick(
                    "allowInsecure=true is forbidden; use pinnedPeerCertSha256 and verifyPeerCertByName",
                    "allowInsecure=true запрещён; используйте pinnedPeerCertSha256 и verifyPeerCertByName"
                )
            ),
        );
    }

    let min_ver_raw = tls.get("minVersion").and_then(Value::as_str).unwrap_or("");
    let max_ver_raw = tls.get("maxVersion").and_then(Value::as_str).unwrap_or("");
    let min_rank = match tls_version_rank(min_ver_raw) {
        Ok(rank) => {
            if matches!(rank, Some(10) | Some(11)) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.tls_weak_min_version",
                    format!(
                        "{tag}: {} ({min_ver_raw})",
                        lang.pick(
                            "unsupported/weak TLS minVersion",
                            "неподдерживаемая/слабая минимальная версия TLS"
                        )
                    ),
                );
            }
            rank
        }
        Err(()) => {
            report.push(
                Severity::Error,
                "config",
                "config.tls_invalid_version",
                format!(
                    "{tag}: {} (minVersion={min_ver_raw:?})",
                    lang.pick("invalid TLS minVersion", "некорректная minVersion TLS")
                ),
            );
            None
        }
    };
    let max_rank = match tls_version_rank(max_ver_raw) {
        Ok(rank) => {
            if matches!(rank, Some(10) | Some(11)) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.tls_invalid_max_version",
                    format!(
                        "{tag}: {} ({max_ver_raw})",
                        lang.pick(
                            "unsupported TLS maxVersion",
                            "неподдерживаемая максимальная версия TLS"
                        )
                    ),
                );
            }
            rank
        }
        Err(()) => {
            report.push(
                Severity::Error,
                "config",
                "config.tls_invalid_version",
                format!(
                    "{tag}: {} (maxVersion={max_ver_raw:?})",
                    lang.pick("invalid TLS maxVersion", "некорректная maxVersion TLS")
                ),
            );
            None
        }
    };
    if let (Some(min_r), Some(max_r)) = (min_rank, max_rank) {
        if max_r < min_r {
            report.push(
                Severity::Error,
                "config",
                "config.tls_invalid_version_range",
                format!(
                    "{tag}: {} (minVersion={min_ver_raw}, maxVersion={max_ver_raw})",
                    lang.pick(
                        "TLS maxVersion is lower than minVersion",
                        "TLS maxVersion ниже minVersion"
                    )
                ),
            );
        }
    }

    if let Some(ciphers) = tls.get("cipherSuites").and_then(Value::as_str) {
        let upper = ciphers.to_ascii_uppercase();
        for weak in [
            "RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "SHA1", "_CBC_",
        ] {
            if upper.contains(weak) {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.tls_weak_cipher",
                    format!(
                        "{tag}: {} ({weak})",
                        lang.pick("weak TLS cipher suite", "слабый шифр TLS")
                    ),
                );
                break;
            }
        }
    }

    if !is_inbound {
        return;
    }

    let acme_enabled = tls
        .pointer("/acme/enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let certs = tls.get("certificates").and_then(Value::as_array);
    let server_certs: Vec<&Value> = certs
        .map(|arr| {
            arr.iter()
                .filter(|c| {
                    let usage = c
                        .get("usage")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    !matches!(usage.as_str(), "verify" | "issue")
                })
                .collect()
        })
        .unwrap_or_default();

    if server_certs.is_empty() && !acme_enabled {
        report.push(
            Severity::Error,
            "config",
            "config.tls_missing_certificates",
            format!(
                "{tag}: {}",
                lang.pick(
                    "inbound TLS has no server certificates and ACME is disabled",
                    "у TLS inbound нет серверных сертификатов и ACME отключён"
                )
            ),
        );
    }

    for cert in server_certs {
        check_cert_entry(tag, cert, acme_enabled, lang, report);
    }
}

fn check_cert_entry(
    tag: &str,
    cert: &Value,
    acme_enabled: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if let Some(key_file) = cert.get("keyFile").and_then(Value::as_str) {
        if !key_file.is_empty() && !Path::new(key_file).exists() {
            if acme_enabled {
                report.push(
                    Severity::Info,
                    "config",
                    "config.tls_acme_key_pending",
                    format!(
                        "{tag}: {} ({key_file})",
                        lang.pick(
                            "ACME enabled; TLS keyFile not yet present on disk",
                            "ACME включён; файл ключа TLS ещё не создан на диске"
                        )
                    ),
                );
            } else {
                report.push(
                    Severity::Error,
                    "config",
                    "config.tls_key_missing",
                    format!(
                        "{tag}: {} ({key_file})",
                        lang.pick("TLS keyFile not found", "файл ключа TLS не найден")
                    ),
                );
            }
        }
    }
    if let Some(cert_file) = cert.get("certificateFile").and_then(Value::as_str) {
        if !cert_file.is_empty() {
            check_cert_file(tag, cert_file, acme_enabled, lang, report);
        }
    }
    if let Some(inline_cert) = cert.get("certificate") {
        let pem = match inline_cert {
            Value::Array(lines) => {
                let joined: Vec<&str> = lines.iter().filter_map(Value::as_str).collect();
                if joined.is_empty() {
                    None
                } else {
                    Some(joined.join("\n"))
                }
            }
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            _ => None,
        };
        if let Some(pem) = pem {
            match load_cert_ders(pem.as_bytes()) {
                Ok(ders) => {
                    if let Some(leaf_der) = ders.first() {
                        check_cert_der_validity(tag, "inline certificate", leaf_der, lang, report);
                    }
                }
                Err(e) => {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.tls_cert_invalid",
                        format!(
                            "{tag}: {} (inline certificate: {e})",
                            lang.pick("invalid TLS certificate", "некорректный сертификат TLS")
                        ),
                    );
                }
            }
        }
    }
}

fn check_quic_inbound_certs(
    tag: &str,
    protocol: &str,
    inbound: &Value,
    lang: Lang,
    report: &mut DoctorReport,
) {
    match protocol {
        "tuic" | "tuic5" | "shadowquic" => {
            let certs = inbound
                .pointer("/settings/certificates")
                .or_else(|| inbound.get("certificates"))
                .and_then(Value::as_array);
            if certs.is_none_or(Vec::is_empty) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.tls_missing_certificates",
                    format!(
                        "{tag}: {} ({protocol})",
                        lang.pick(
                            "QUIC inbound missing certificates",
                            "у QUIC inbound отсутствуют сертификаты"
                        )
                    ),
                );
            } else if let Some(certs) = certs {
                for cert in certs {
                    check_cert_entry(tag, cert, false, lang, report);
                }
            }
        }
        "masque" => {
            let cert_file = inbound
                .pointer("/settings/certificate")
                .or_else(|| inbound.get("certificate"))
                .and_then(Value::as_str);
            let key_file = inbound
                .pointer("/settings/key")
                .or_else(|| inbound.get("key"))
                .and_then(Value::as_str);
            if let Some(cf) = cert_file.filter(|s| !s.is_empty()) {
                check_cert_file(tag, cf, false, lang, report);
            }
            if let Some(kf) = key_file.filter(|s| !s.is_empty()) {
                if !Path::new(kf).exists() {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.tls_key_missing",
                        format!(
                            "{tag}: {} ({kf})",
                            lang.pick("TLS keyFile not found", "файл ключа TLS не найден")
                        ),
                    );
                }
            }
        }
        _ => {}
    }
}

fn check_cert_file(
    tag: &str,
    cert_file: &str,
    acme_enabled: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let raw = match std::fs::read(cert_file) {
        Ok(b) => b,
        Err(e) => {
            if acme_enabled && e.kind() == std::io::ErrorKind::NotFound {
                report.push(
                    Severity::Info,
                    "config",
                    "config.tls_acme_cert_pending",
                    format!(
                        "{tag}: {} ({cert_file})",
                        lang.pick(
                            "ACME enabled; TLS certificateFile not yet present on disk",
                            "ACME включён; файл сертификата TLS ещё не создан на диске"
                        )
                    ),
                );
            } else {
                report.push(
                    Severity::Error,
                    "config",
                    "config.tls_cert_missing",
                    format!(
                        "{tag}: {} ({cert_file}: {e})",
                        lang.pick(
                            "TLS certificateFile unreadable",
                            "не удалось прочитать сертификат TLS"
                        )
                    ),
                );
            }
            return;
        }
    };
    let ders = match load_cert_ders(&raw) {
        Ok(d) => d,
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.tls_cert_invalid",
                format!(
                    "{tag}: {} ({cert_file}: {e})",
                    lang.pick("invalid TLS certificate", "некорректный сертификат TLS")
                ),
            );
            return;
        }
    };
    if let Some(leaf_der) = ders.first() {
        check_cert_der_validity(tag, cert_file, leaf_der, lang, report);
    }
}

fn check_cert_der_validity(
    tag: &str,
    label: &str,
    der: &[u8],
    lang: Lang,
    report: &mut DoctorReport,
) {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        report.push(
            Severity::Error,
            "config",
            "config.tls_cert_invalid",
            format!(
                "{tag}: {} ({label})",
                lang.pick(
                    "failed to parse X.509 certificate",
                    "ошибка разбора сертификата X.509"
                )
            ),
        );
        return;
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let not_before = cert.validity().not_before.timestamp();
    if now > not_after {
        report.push(
            Severity::Error,
            "config",
            "config.tls_cert_expired",
            format!(
                "{tag}: {} ({label}, notAfter={})",
                lang.pick(
                    "TLS certificate expired",
                    "срок действия сертификата TLS истёк"
                ),
                cert.validity().not_after
            ),
        );
    } else if now < not_before {
        report.push(
            Severity::Error,
            "config",
            "config.tls_cert_not_yet_valid",
            format!(
                "{tag}: {} ({label}, notBefore={})",
                lang.pick(
                    "TLS certificate not yet valid",
                    "сертификат TLS ещё не вступил в силу"
                ),
                cert.validity().not_before
            ),
        );
    } else if not_after - now < CERT_EXPIRY_WARN_SECS {
        let days = (not_after - now) / 86400;
        report.push(
            Severity::Warning,
            "config",
            "config.tls_cert_expiring",
            format!(
                "{tag}: {} ({label}, remaining={}d)",
                lang.pick(
                    "TLS certificate expiring soon",
                    "срок действия сертификата TLS скоро истекает"
                ),
                days
            ),
        );
    }
}

fn parse_reality_client_version(value: &str, default: [u8; 3]) -> Result<[u8; 3]> {
    if value.is_empty() {
        return Ok(default);
    }
    let mut out = [0u8; 3];
    for (index, part) in value.split('.').enumerate() {
        if index >= 3 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid REALITY client version: {value}");
        }
        out[index] = part
            .parse::<u8>()
            .with_context(|| format!("invalid REALITY client version: {value}"))?;
    }
    Ok(out)
}

fn reality_target_display(target: &RealityTarget) -> String {
    match target {
        RealityTarget::Address(sa) => sa.to_string(),
        RealityTarget::Domain(t) => t.authority(),
        RealityTarget::Unix(path) => path.display().to_string(),
        RealityTarget::AbstractUnix(name) => format!("@{name}"),
    }
}

fn addr_matches_endpoints(ip: IpAddr, port: u16, endpoints: &[(String, Vec<(u16, u16)>)]) -> bool {
    for (listen, ranges) in endpoints {
        let port_matches = ranges.iter().any(|&(s, e)| port >= s && port <= e);
        if !port_matches {
            continue;
        }
        let Ok(listen_ip) =
            crate::config::listen_ip(Some(listen.as_str()), IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        else {
            continue;
        };
        if ip == listen_ip
            || (listen_ip.is_unspecified() && (ip.is_loopback() || ip.is_unspecified()))
        {
            return true;
        }
    }
    false
}

fn listen_matches_localhost(listen: &str) -> bool {
    let trimmed = listen.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn reality_target_self_loops(
    target: &RealityTarget,
    endpoints: &[(String, Vec<(u16, u16)>)],
    unix_socket: Option<&str>,
) -> bool {
    match target {
        RealityTarget::Address(addr) => addr_matches_endpoints(addr.ip(), addr.port(), endpoints),
        RealityTarget::Unix(path) => unix_socket.is_some_and(|u| Path::new(u) == path.as_path()),
        RealityTarget::AbstractUnix(name) => {
            unix_socket.is_some_and(|u| u.strip_prefix('@') == Some(name.as_str()))
        }
        RealityTarget::Domain(domain_target) => match &domain_target.host {
            crate::routing::Host::Ip(ip) => {
                addr_matches_endpoints(*ip, domain_target.port, endpoints)
            }
            crate::routing::Host::Name(name) => {
                let norm = name.trim().trim_end_matches('.');
                if !norm.eq_ignore_ascii_case("localhost") {
                    return false;
                }
                endpoints.iter().any(|(listen, ranges)| {
                    ranges
                        .iter()
                        .any(|&(s, e)| domain_target.port >= s && domain_target.port <= e)
                        && listen_matches_localhost(listen)
                })
            }
        },
    }
}

fn check_reality_settings(
    tag: &str,
    reality: &Value,
    endpoints: &[(String, Vec<(u16, u16)>)],
    unix_socket: Option<&str>,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    // privateKey
    let priv_key = reality
        .get("privateKey")
        .and_then(Value::as_str)
        .unwrap_or("");
    if priv_key.is_empty() {
        report.push(
            Severity::Error,
            "config",
            "config.reality_missing_private_key",
            format!(
                "{tag}: {}",
                lang.pick("REALITY privateKey is empty", "REALITY privateKey не задан")
            ),
        );
    } else if !URL_SAFE_NO_PAD
        .decode(priv_key)
        .is_ok_and(|bytes| bytes.len() == 32)
    {
        report.push(
            Severity::Error,
            "config",
            "config.reality_invalid_private_key",
            format!(
                "{tag}: {}",
                lang.pick(
                    "REALITY privateKey must be unpadded base64url encoding of 32 bytes",
                    "REALITY privateKey должен быть 32-байтным ключом в base64url без padding"
                )
            ),
        );
    }

    // serverNames
    let server_names = reality.get("serverNames").and_then(Value::as_array);
    let sni_hint = server_names.and_then(|arr| {
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    });
    let has_whitespace_or_non_string = server_names.is_some_and(|arr| {
        arr.iter().any(|v| {
            v.as_str()
                .is_none_or(|s| !s.is_empty() && s.trim().is_empty())
        })
    });
    let has_empty_sni =
        server_names.is_some_and(|arr| arr.iter().any(|v| v.as_str().is_some_and(str::is_empty)));
    if server_names.is_none_or(Vec::is_empty) || has_whitespace_or_non_string {
        report.push(
            Severity::Error,
            "config",
            "config.reality_empty_server_names",
            format!(
                "{tag}: {}",
                lang.pick(
                    "REALITY serverNames is missing, empty, or contains whitespace-only entries",
                    "REALITY serverNames отсутствует, пуст или содержит пробельные элементы"
                )
            ),
        );
    } else if has_empty_sni {
        report.push(
            Severity::Warning,
            "config",
            "config.reality_empty_server_names",
            format!(
                "{tag}: {}",
                lang.pick(
                    "REALITY serverNames contains an empty string (\"\"), which permits SNI-less REALITY connections; remove it unless intentionally targeting an IP/SNI-less decoy",
                    "REALITY serverNames содержит пустую строку (\"\"), что разрешает REALITY-подключения без SNI; удалите её, если не используется IP/без-SNI приманка"
                )
            ),
        );
    }

    // shortIds
    let short_ids = reality.get("shortIds").and_then(Value::as_array);
    if short_ids.is_none_or(Vec::is_empty) {
        report.push(
            Severity::Warning,
            "config",
            "config.reality_empty_short_ids",
            format!(
                "{tag}: {}",
                lang.pick("REALITY shortIds is empty", "REALITY shortIds пуст")
            ),
        );
    } else if let Some(ids) = short_ids {
        for item in ids {
            let valid = item.as_str().is_some_and(|id| {
                id.len() <= 16 && id.len() % 2 == 0 && id.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if !valid {
                report.push(
                    Severity::Error,
                    "config",
                    "config.reality_invalid_short_id",
                    format!(
                        "{tag}: {} ({item})",
                        lang.pick(
                            "REALITY shortId must be even-length hex <= 16 chars (or \"\")",
                            "REALITY shortId должен быть чётным hex <= 16 символов (или \"\")"
                        )
                    ),
                );
                break;
            }
        }
    }

    // xver
    let mut xver: u8 = 0;
    if let Some(xver_val) = reality.get("xver").filter(|v| !v.is_null()) {
        match xver_val.as_u64() {
            Some(v) if v <= 2 => xver = v as u8,
            _ => {
                report.push(
                    Severity::Error,
                    "config",
                    "config.reality_invalid_xver",
                    format!(
                        "{tag}: {} (xver={xver_val})",
                        lang.pick(
                            "REALITY xver must be 0, 1, or 2",
                            "REALITY xver должен быть 0, 1 или 2"
                        )
                    ),
                );
            }
        }
    }

    // maxTimeDiff
    if let Some(max_diff_val) = reality.get("maxTimeDiff").filter(|v| !v.is_null()) {
        match max_diff_val.as_u64() {
            Some(0) => {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.reality_zero_max_time_diff",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "REALITY maxTimeDiff=0 disables timestamp skew check",
                            "REALITY maxTimeDiff=0 отключает проверку расхождения времени"
                        )
                    ),
                );
            }
            Some(max_diff) if max_diff > 120_000 => {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.reality_max_time_diff",
                    format!(
                        "{tag}: {} ({max_diff}ms > 120000ms)",
                        lang.pick(
                            "REALITY maxTimeDiff is unusually large",
                            "REALITY maxTimeDiff превышает рекомендуемое значение"
                        )
                    ),
                );
            }
            Some(_) => {}
            None => {
                report.push(
                    Severity::Error,
                    "config",
                    "config.reality_invalid_max_time_diff",
                    format!(
                        "{tag}: {} (maxTimeDiff={max_diff_val})",
                        lang.pick(
                            "REALITY maxTimeDiff must be a non-negative integer",
                            "REALITY maxTimeDiff должен быть неотрицательным числом"
                        )
                    ),
                );
            }
        }
    }

    // mldsa65Seed
    if let Some(seed) = reality
        .get("mldsa65Seed")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if !priv_key.is_empty() && seed == priv_key {
            report.push(
                Severity::Error,
                "config",
                "config.reality_mldsa65_same_as_private_key",
                format!(
                    "{tag}: {}",
                    lang.pick(
                        "REALITY mldsa65Seed must not equal privateKey",
                        "REALITY mldsa65Seed не может совпадать с privateKey"
                    )
                ),
            );
        } else if !URL_SAFE_NO_PAD
            .decode(seed)
            .is_ok_and(|bytes| bytes.len() == 32)
        {
            report.push(
                Severity::Error,
                "config",
                "config.reality_invalid_mldsa65_seed",
                format!(
                    "{tag}: {}",
                    lang.pick(
                        "REALITY mldsa65Seed must be unpadded base64url encoding of 32 bytes",
                        "REALITY mldsa65Seed должен быть 32-байтным значением в base64url без padding"
                    )
                ),
            );
        }
    }

    // minClientVer / maxClientVer
    let min_ver_raw = reality
        .get("minClientVer")
        .and_then(Value::as_str)
        .unwrap_or("");
    let max_ver_raw = reality
        .get("maxClientVer")
        .and_then(Value::as_str)
        .unwrap_or("");
    let min_ver = match parse_reality_client_version(min_ver_raw, [0; 3]) {
        Ok(v) => Some(v),
        Err(_) => {
            report.push(
                Severity::Error,
                "config",
                "config.reality_invalid_client_ver",
                format!(
                    "{tag}: {} (minClientVer={min_ver_raw:?})",
                    lang.pick(
                        "invalid REALITY minClientVer",
                        "некорректный REALITY minClientVer"
                    )
                ),
            );
            None
        }
    };
    let max_ver = match parse_reality_client_version(max_ver_raw, [255; 3]) {
        Ok(v) => Some(v),
        Err(_) => {
            report.push(
                Severity::Error,
                "config",
                "config.reality_invalid_client_ver",
                format!(
                    "{tag}: {} (maxClientVer={max_ver_raw:?})",
                    lang.pick(
                        "invalid REALITY maxClientVer",
                        "некорректный REALITY maxClientVer"
                    )
                ),
            );
            None
        }
    };
    if let (Some(min_v), Some(max_v)) = (min_ver, max_ver) {
        if min_v > max_v {
            report.push(
                Severity::Error,
                "config",
                "config.reality_invalid_version_range",
                format!(
                    "{tag}: {} (minClientVer={min_ver_raw} > maxClientVer={max_ver_raw})",
                    lang.pick(
                        "REALITY minClientVer is greater than maxClientVer",
                        "REALITY minClientVer больше maxClientVer"
                    )
                ),
            );
        }
    }

    // Target precedence: `target` overrides `dest` (matching config.rs).
    let target_val = reality
        .get("target")
        .filter(|v| !v.is_null())
        .or_else(|| reality.get("dest").filter(|v| !v.is_null()));

    let Some(target_val) = target_val else {
        report.push(
            Severity::Error,
            "config",
            "config.reality_missing_dest",
            format!(
                "{tag}: {}",
                lang.pick(
                    "REALITY dest/target is empty",
                    "REALITY dest/target не задан"
                )
            ),
        );
        return;
    };

    if target_val.as_str().is_some_and(str::is_empty) {
        report.push(
            Severity::Error,
            "config",
            "config.reality_missing_dest",
            format!(
                "{tag}: {}",
                lang.pick(
                    "REALITY dest/target is empty",
                    "REALITY dest/target не задан"
                )
            ),
        );
        return;
    }

    match RealityTarget::from_value(target_val.clone()) {
        Ok(parsed) => {
            let display = reality_target_display(&parsed);
            if reality_target_self_loops(&parsed, endpoints, unix_socket) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.reality_self_loop",
                    format!(
                        "{tag}: {} ({display})",
                        lang.pick(
                            "REALITY target points to its own listener",
                            "REALITY target указывает на собственный слушатель"
                        )
                    ),
                );
            }
            meta.reality_targets.push(RealityProbeTarget {
                tag: tag.to_owned(),
                target: parsed,
                display,
                sni_hint,
                xver,
            });
        }
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.reality_invalid_dest",
                format!(
                    "{tag}: {} ({target_val}: {e})",
                    lang.pick(
                        "invalid REALITY dest/target",
                        "некорректный REALITY dest/target"
                    )
                ),
            );
        }
    }
}

fn check_ss_cipher(tag: &str, method: &str, lang: Lang, report: &mut DoctorReport) {
    let m = method.to_ascii_lowercase();
    if m == "none" || m == "plain" {
        report.push(
            Severity::Error,
            "config",
            "config.ss_cipher_none",
            format!(
                "{tag}: {} ({method})",
                lang.pick(
                    "unencrypted Shadowsocks cipher",
                    "нешифрованный метод Shadowsocks"
                )
            ),
        );
    } else if matches!(
        m.as_str(),
        "rc4-md5"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "chacha20"
            | "chacha20-ietf"
            | "bf-cfb"
            | "des-cfb"
            | "camellia-128-cfb"
            | "camellia-256-cfb"
    ) {
        report.push(
            Severity::Warning,
            "config",
            "config.ss_weak_cipher",
            format!(
                "{tag}: {} ({method})",
                lang.pick(
                    "legacy/non-AEAD Shadowsocks cipher",
                    "устаревший не-AEAD шифр Shadowsocks"
                )
            ),
        );
    }
}

fn check_clash_controller_exposure_and_port(
    controller: &str,
    secret: &str,
    label: &str,
    bound_ports: &mut Vec<BoundPortEntry>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if !is_loopback_addr(controller) {
        if secret.is_empty() {
            report.push(
                Severity::Error,
                "config",
                "config.clash_api_unauthenticated",
                format!(
                    "{}: {controller}",
                    lang.pick(
                        "Clash API bound to non-loopback without secret",
                        "Clash API привязан к внешнему адресу без secret"
                    )
                ),
            );
        } else if secret.len() < 16 {
            report.push(
                Severity::Warning,
                "config",
                "config.clash_api_weak_secret",
                format!(
                    "{}: {controller} (len={})",
                    lang.pick(
                        "Clash API secret shorter than 16 chars on non-loopback",
                        "длина secret Clash API меньше 16 символов на внешнем адресе"
                    ),
                    secret.len()
                ),
            );
        }
    }
    if controller
        .trim()
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_err()
    {
        if let Some((host, port_str)) = controller.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if port != 0 {
                    register_bound_port(bound_ports, host, port, port, "tcp", label, lang, report);
                }
            }
        }
    }
}

fn check_clash_api(
    root: &Value,
    bound_ports: &mut Vec<BoundPortEntry>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    // Canonical xrust /api configuration (gRPC + Clash REST)
    if let Some(api) = root.get("api").filter(|v| v.is_object()) {
        let mode_raw = api
            .get("type")
            .or_else(|| api.get("mode"))
            .or_else(|| api.get("protocol"))
            .and_then(Value::as_str)
            .unwrap_or("xray")
            .trim()
            .to_ascii_lowercase();

        let (clash_enabled, grpc_enabled) = match mode_raw.as_str() {
            "" | "xray" | "grpc" | "xray-grpc" | "xray_grpc" => (false, true),
            "clash" | "rest" | "clash-rest" | "clash_rest" | "sing-box" | "singbox" => {
                (true, false)
            }
            "both" | "all" | "xray+clash" | "grpc+rest" => (true, true),
            other => {
                report.push(
                    Severity::Error,
                    "config",
                    "config.api_invalid_mode",
                    format!(
                        "api.type={other:?}: {}",
                        lang.pick(
                            "unsupported API mode (expected \"xray\", \"clash\", or \"both\")",
                            "неподдерживаемый режим API (ожидается \"xray\", \"clash\" или \"both\")"
                        )
                    ),
                );
                (false, false)
            }
        };

        if clash_enabled {
            let clash = api.get("clash");
            let listen = clash
                .and_then(|c| c.get("listen"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1:9090");
            let secret = clash
                .and_then(|c| c.get("secret"))
                .and_then(Value::as_str)
                .unwrap_or("");
            check_clash_controller_exposure_and_port(
                listen,
                secret,
                "api.clash",
                bound_ports,
                lang,
                report,
            );
        }

        if grpc_enabled {
            let api_listen = api
                .get("listen")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !api_listen.is_empty() && !api_listen.starts_with('@') {
                let allow_remote = api
                    .get("allowRemote")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !is_loopback_addr(api_listen) {
                    if !allow_remote {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.grpc_api_remote_denied",
                            format!(
                                "{}: {api_listen}",
                                lang.pick(
                                    "gRPC API bound to non-loopback without api.allowRemote=true",
                                    "gRPC API привязан к внешнему адресу без api.allowRemote=true"
                                )
                            ),
                        );
                    } else {
                        report.push(
                            Severity::Warning,
                            "config",
                            "config.grpc_api_unauthenticated",
                            format!(
                                "{}: {api_listen}",
                                lang.pick(
                                    "gRPC API exposed on non-loopback without authentication (allowRemote=true)",
                                    "gRPC API открыт на внешнем адресе без аутентификации (allowRemote=true)"
                                )
                            ),
                        );
                    }
                }
                if let Some((host, port_str)) = api_listen.rsplit_once(':') {
                    if let Ok(port) = port_str.parse::<u16>() {
                        if port != 0 {
                            register_bound_port(
                                bound_ports,
                                host,
                                port,
                                port,
                                "tcp",
                                "api.listen",
                                lang,
                                report,
                            );
                        }
                    }
                }
            }
        }
    }

    // Legacy Clash API paths (/experimental/clash_api, /clash_api, etc.)
    let legacy_clash = root
        .pointer("/experimental/clash_api")
        .or_else(|| root.pointer("/experimental/clashApi"))
        .or_else(|| root.get("clashApi"))
        .or_else(|| root.get("clash_api"));
    if let Some(clash) = legacy_clash {
        report.push(
            Severity::Warning,
            "config",
            "config.clash_api_legacy_path",
            lang.pick(
                "legacy Clash API path detected; xrust reads Clash API from api.clash with api.type=\"clash\" or \"both\"",
                "обнаружен устаревший путь Clash API; xrust читает Clash API из api.clash с api.type=\"clash\" или \"both\"",
            ),
        );
        let controller = clash
            .get("external_controller")
            .or_else(|| clash.get("externalController"))
            .or_else(|| clash.get("listen"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !controller.is_empty() {
            let secret = clash.get("secret").and_then(Value::as_str).unwrap_or("");
            check_clash_controller_exposure_and_port(
                controller,
                secret,
                "clash_api",
                bound_ports,
                lang,
                report,
            );
        }
    }

    // Metrics endpoint port conflict check
    if let Some(metrics_listen) = root
        .pointer("/metrics/listen")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match metrics_listen.parse::<SocketAddr>() {
            Ok(sa) => {
                if sa.port() != 0 {
                    register_bound_port(
                        bound_ports,
                        &sa.ip().to_string(),
                        sa.port(),
                        sa.port(),
                        "tcp",
                        "metrics.listen",
                        lang,
                        report,
                    );
                }
            }
            Err(_) => {
                if let Some((host, port_str)) = metrics_listen.rsplit_once(':') {
                    if let Ok(port) = port_str.parse::<u16>() {
                        if port != 0 {
                            register_bound_port(
                                bound_ports,
                                host,
                                port,
                                port,
                                "tcp",
                                "metrics.listen",
                                lang,
                                report,
                            );
                        } else {
                            report.push(
                                Severity::Error,
                                "config",
                                "config.metrics_invalid_listen",
                                format!(
                                    "{}: {metrics_listen}",
                                    lang.pick(
                                        "invalid metrics.listen address",
                                        "некорректный адрес metrics.listen"
                                    )
                                ),
                            );
                        }
                    } else {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.metrics_invalid_listen",
                            format!(
                                "{}: {metrics_listen}",
                                lang.pick(
                                    "invalid metrics.listen address",
                                    "некорректный адрес metrics.listen"
                                )
                            ),
                        );
                    }
                } else {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.metrics_invalid_listen",
                        format!(
                            "{}: {metrics_listen}",
                            lang.pick(
                                "invalid metrics.listen address",
                                "некорректный адрес metrics.listen"
                            )
                        ),
                    );
                }
            }
        }
    }
}

fn check_proxy_groups_and_providers(
    root: &Value,
    outbound_tags: &HashSet<String>,
    lang: Lang,
    report: &mut DoctorReport,
) -> HashSet<String> {
    let mut provider_names: HashSet<String> = HashSet::new();
    let providers = root
        .get("proxyProviders")
        .or_else(|| root.get("proxy_providers"))
        .or_else(|| root.get("proxy-providers"))
        .and_then(Value::as_array);
    if let Some(providers) = providers {
        for (idx, p) in providers.iter().enumerate() {
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let label = if name.is_empty() {
                format!("proxyProviders[{idx}]")
            } else {
                provider_names.insert(name.clone());
                name
            };
            let kind = p
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match kind.as_str() {
                "file" => {
                    let path = p
                        .get("path")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    if path.is_empty() {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.proxy_provider_missing_path",
                            format!(
                                "{label}: {}",
                                lang.pick(
                                    "file proxyProvider missing path",
                                    "у файлового proxyProvider не указан path"
                                )
                            ),
                        );
                    } else if !Path::new(path).exists() {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.proxy_provider_file_missing",
                            format!(
                                "{label}: {} ({path})",
                                lang.pick(
                                    "proxyProvider file not found",
                                    "файл proxyProvider не найден"
                                )
                            ),
                        );
                    }
                }
                "http" => {
                    let url = p
                        .get("url")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    if url.is_empty() {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.proxy_provider_missing_url",
                            format!(
                                "{label}: {}",
                                lang.pick(
                                    "http proxyProvider missing url",
                                    "у http proxyProvider не указан url"
                                )
                            ),
                        );
                    }
                }
                other => {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.proxy_provider_invalid_type",
                        format!(
                            "{label}: {} ({other:?})",
                            lang.pick(
                                "unknown proxyProvider type (expected \"http\" or \"file\")",
                                "неизвестный тип proxyProvider (ожидается \"http\" или \"file\")"
                            )
                        ),
                    );
                }
            }
        }
    }

    let mut group_names: HashSet<String> = HashSet::new();
    let groups = root
        .get("proxyGroups")
        .or_else(|| root.get("proxy_groups"))
        .or_else(|| root.get("proxy-groups"))
        .and_then(Value::as_array);
    let Some(groups) = groups else {
        return group_names;
    };

    for g in groups {
        if let Some(name) = g
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            group_names.insert(name.to_owned());
        }
    }

    let mut group_edges: HashMap<String, Vec<String>> = HashMap::new();
    for (idx, g) in groups.iter().enumerate() {
        let name = g
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("proxyGroups[{idx}]"));
        let kind = g
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            kind.as_str(),
            "select" | "url-test" | "fallback" | "load-balance"
        ) {
            report.push(
                Severity::Error,
                "config",
                "config.proxy_group_invalid_type",
                format!(
                    "{name}: {} ({kind:?})",
                    lang.pick(
                        "unknown proxyGroup type (expected select, url-test, fallback, or load-balance)",
                        "неизвестный тип proxyGroup (ожидается select, url-test, fallback или load-balance)"
                    )
                ),
            );
        }

        let proxies: Vec<&str> = g
            .get("proxies")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let use_providers: Vec<&str> = g
            .get("use")
            .or_else(|| g.get("use_providers"))
            .or_else(|| g.get("useProviders"))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        if proxies.is_empty() && use_providers.is_empty() {
            report.push(
                Severity::Error,
                "config",
                "config.proxy_group_empty",
                format!(
                    "{name}: {}",
                    lang.pick(
                        "proxyGroup has no proxies or providers",
                        "proxyGroup не содержит ни прокси, ни провайдеров"
                    )
                ),
            );
        }

        let mut edges = Vec::new();
        for member in &proxies {
            let is_builtin =
                member.eq_ignore_ascii_case("DIRECT") || member.eq_ignore_ascii_case("REJECT");
            if group_names.contains(*member) {
                edges.push((*member).to_owned());
            } else if !is_builtin && !outbound_tags.contains(*member) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.proxy_group_unknown_member",
                    format!(
                        "{name}: {} ({member:?})",
                        lang.pick(
                            "proxyGroup references unknown outbound or group",
                            "proxyGroup ссылается на неизвестный outbound или группу"
                        )
                    ),
                );
            }
        }
        group_edges.insert(name.clone(), edges);

        for prov in &use_providers {
            if !provider_names.contains(*prov) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.proxy_group_unknown_provider",
                    format!(
                        "{name}: {} ({prov:?})",
                        lang.pick(
                            "proxyGroup references unknown proxyProvider",
                            "proxyGroup ссылается на неизвестный proxyProvider"
                        )
                    ),
                );
            }
        }
    }

    // Cycle detection across proxyGroups (3-color DFS)
    fn dfs_cycle<'a>(
        node: &'a str,
        edges: &'a HashMap<String, Vec<String>>,
        state: &mut HashMap<&'a str, u8>,
    ) -> Option<String> {
        state.insert(node, 1);
        if let Some(neighbors) = edges.get(node) {
            for next in neighbors {
                match state.get(next.as_str()).copied().unwrap_or(0) {
                    1 => return Some(format!("{node} -> {next}")),
                    0 => {
                        if let Some(cyc) = dfs_cycle(next.as_str(), edges, state) {
                            return Some(cyc);
                        }
                    }
                    _ => {}
                }
            }
        }
        state.insert(node, 2);
        None
    }

    let mut visit_state: HashMap<&str, u8> = HashMap::new();
    let mut sorted_groups: Vec<&String> = group_edges.keys().collect();
    sorted_groups.sort();
    for name in sorted_groups {
        if visit_state.get(name.as_str()).copied().unwrap_or(0) == 0 {
            if let Some(cyc) = dfs_cycle(name.as_str(), &group_edges, &mut visit_state) {
                report.push(
                    Severity::Error,
                    "config",
                    "config.proxy_group_cycle",
                    format!(
                        "{}: {cyc}",
                        lang.pick(
                            "cyclic proxyGroups reference detected",
                            "обнаружена циклическая ссылка в proxyGroups"
                        )
                    ),
                );
            }
        }
    }

    group_names
}

fn check_dialer_proxies(
    dialer_edges: &[(String, String)],
    outbound_tags: &HashSet<String>,
    proxy_group_names: &HashSet<String>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if dialer_edges.is_empty() {
        return;
    }
    let mut edge_map: HashMap<&str, &str> = HashMap::new();
    for (src, dst) in dialer_edges {
        if !outbound_tags.contains(dst) && !proxy_group_names.contains(dst) {
            report.push(
                Severity::Error,
                "config",
                "config.dialer_proxy_unknown_target",
                format!(
                    "{src}: {} ({dst:?})",
                    lang.pick(
                        "dialerProxy references unknown outbound",
                        "dialerProxy ссылается на неизвестный outbound"
                    )
                ),
            );
        }
        edge_map.insert(src.as_str(), dst.as_str());
    }

    let mut reported_cycles: HashSet<&str> = HashSet::new();
    for (start, _) in dialer_edges {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut cur = start.as_str();
        seen.insert(cur);
        while let Some(&next) = edge_map.get(cur) {
            if !seen.insert(next) {
                if reported_cycles.insert(next) {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.dialer_proxy_cycle",
                        format!(
                            "{}: {cur} -> {next}",
                            lang.pick(
                                "cyclic dialerProxy chain detected",
                                "обнаружен цикл в цепочке dialerProxy"
                            )
                        ),
                    );
                }
                break;
            }
            cur = next;
        }
    }
}

fn extract_string_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => {
            s.split(',').map(|p| p.trim().to_owned()).collect()
        }
        _ => Vec::new(),
    }
}

fn selector_matches_any(outbounds: &[String], selectors: &[String]) -> bool {
    let positives: Vec<&str> = selectors
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && !s.starts_with('!'))
        .collect();
    let excludes: Vec<&str> = selectors
        .iter()
        .filter_map(|s| s.strip_prefix('!'))
        .filter(|s| !s.is_empty())
        .collect();
    outbounds.iter().any(|tag| {
        let matched = if positives.is_empty() {
            true
        } else {
            positives.iter().any(|prefix| tag.starts_with(prefix))
        };
        matched && !excludes.iter().any(|ex| tag.starts_with(ex))
    })
}

fn check_balancers_and_observatory(
    root: &Value,
    outbound_tags: &[String],
    lang: Lang,
    report: &mut DoctorReport,
) -> HashSet<String> {
    let mut balancer_tags: HashSet<String> = HashSet::new();

    let obs = root.get("observatory").filter(|v| !v.is_null());
    let burst_obs = root.get("burstObservatory").filter(|v| !v.is_null());
    let has_observatory = obs.is_some() || burst_obs.is_some();

    for (name, cfg) in [("observatory", obs), ("burstObservatory", burst_obs)] {
        if let Some(cfg) = cfg {
            let selectors = extract_string_list(cfg.get("subjectSelector"));
            if !selectors.is_empty() && !selector_matches_any(outbound_tags, &selectors) {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.observatory_empty_match",
                    format!(
                        "{name}: {}",
                        lang.pick(
                            "subjectSelector matches no configured outbounds",
                            "subjectSelector не совпадает ни с одним настроенным outbound"
                        )
                    ),
                );
            }
        }
    }

    let Some(balancers) = root.pointer("/routing/balancers").and_then(Value::as_array) else {
        return balancer_tags;
    };

    for (idx, bal) in balancers.iter().enumerate() {
        let raw_tag = bal.get("tag").and_then(Value::as_str).unwrap_or("").trim();
        let label = if raw_tag.is_empty() {
            report.push(
                Severity::Error,
                "config",
                "config.balancer_missing_tag",
                format!(
                    "routing.balancers[{idx}]: {}",
                    lang.pick("balancer missing tag", "у балансировщика не задан tag")
                ),
            );
            format!("routing.balancers[{idx}]")
        } else {
            balancer_tags.insert(raw_tag.to_owned());
            raw_tag.to_owned()
        };

        let selectors = extract_string_list(bal.get("selector"));
        if selectors.is_empty() {
            report.push(
                Severity::Error,
                "config",
                "config.balancer_empty_selector",
                format!(
                    "{label}: {}",
                    lang.pick(
                        "balancer selector list is empty",
                        "список selector у балансировщика пуст"
                    )
                ),
            );
        } else if !selector_matches_any(outbound_tags, &selectors) {
            report.push(
                Severity::Warning,
                "config",
                "config.balancer_zero_match",
                format!(
                    "{label}: {}",
                    lang.pick(
                        "balancer selector matches no configured outbounds",
                        "selector балансировщика не совпадает ни с одним outbound"
                    )
                ),
            );
        }

        if let Some(fb) = bal
            .get("fallbackTag")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !outbound_tags.iter().any(|t| t == fb) {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.balancer_unknown_fallback",
                    format!(
                        "{label}: {} ({fb:?})",
                        lang.pick(
                            "balancer fallbackTag references unknown outbound",
                            "fallbackTag балансировщика ссылается на неизвестный outbound"
                        )
                    ),
                );
            }
        }

        if let Some(strat) = bal
            .pointer("/strategy/type")
            .and_then(Value::as_str)
            .map(str::trim)
        {
            let lower = strat.to_ascii_lowercase();
            match lower.as_str() {
                "" | "random" | "roundrobin" => {}
                "leastping" | "leastload" => {
                    if !has_observatory {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.balancer_missing_observatory",
                            format!(
                                "{label}: {} ({strat})",
                                lang.pick(
                                    "balancer strategy requires observatory or burstObservatory",
                                    "стратегия балансировщика требует observatory или burstObservatory"
                                )
                            ),
                        );
                    }
                }
                _ => {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.balancer_invalid_strategy",
                        format!(
                            "{label}: {} ({strat:?})",
                            lang.pick(
                                "unsupported balancer strategy.type",
                                "неподдерживаемая стратегия strategy.type балансировщика"
                            )
                        ),
                    );
                }
            }
        }
    }

    balancer_tags
}

fn check_tun_and_auto_redirect(
    root: &Value,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    let mut any_tun = false;
    let mut any_tun_without_fd = false;
    let mut any_tun_auto_route = false;

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for (idx, inbound) in inbounds.iter().enumerate() {
            let protocol = inbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if protocol != "tun" {
                continue;
            }
            any_tun = true;
            meta.uses_tun_or_tproxy = true;
            let tag = inbound
                .get("tag")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("inbound[{idx}]"));

            let settings = inbound.get("settings");
            if settings
                .and_then(|s| s.get("autoSystemDnsToGateway"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                report.push(
                    Severity::Error,
                    "config",
                    "config.tun_unsupported_auto_system_dns",
                    format!(
                        "{tag}: {}",
                        lang.pick(
                            "tun autoSystemDnsToGateway=true is not supported by xrust",
                            "tun autoSystemDnsToGateway=true не поддерживается в xrust"
                        )
                    ),
                );
            }

            let has_tun_fd = settings
                .and_then(|s| s.get("tunFd"))
                .and_then(Value::as_i64)
                .is_some_and(|fd| fd >= 0);
            if !has_tun_fd {
                any_tun_without_fd = true;
            }

            let auto_route =
                settings.and_then(|s| s.get("autoRoute").or_else(|| s.get("auto_route")));
            let ar_enabled = match auto_route {
                Some(Value::Bool(b)) => *b,
                Some(Value::Object(obj)) => {
                    obj.get("enabled").and_then(Value::as_bool).unwrap_or(true)
                }
                _ => false,
            };
            if ar_enabled {
                any_tun_auto_route = true;
            }
        }
    }

    if any_tun
        && any_tun_without_fd
        && cfg!(target_os = "linux")
        && !Path::new("/dev/net/tun").exists()
    {
        report.push(
            Severity::Error,
            "config",
            "config.tun_device_missing",
            lang.pick(
                "TUN inbound configured without tunFd, but /dev/net/tun does not exist",
                "настроен TUN inbound без tunFd, но устройство /dev/net/tun отсутствует",
            ),
        );
    }

    let auto_redirect = root
        .get("autoRedirect")
        .or_else(|| root.get("auto_redirect"))
        .filter(|v| v.is_object());
    let Some(ar) = auto_redirect else {
        return;
    };
    let ar_enabled = ar.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    if !ar_enabled {
        return;
    }

    meta.uses_tun_or_tproxy = true;

    if !cfg!(target_os = "linux") {
        report.push(
            Severity::Warning,
            "config",
            "config.auto_redirect_non_linux",
            lang.pick(
                "autoRedirect (nftables TPROXY) is only supported on Linux",
                "autoRedirect (nftables TPROXY) поддерживается только на Linux",
            ),
        );
    }

    let mode = ar
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("tproxy")
        .trim()
        .to_ascii_lowercase();
    let tproxy_port = ar
        .get("tproxyPort")
        .and_then(Value::as_u64)
        .unwrap_or(12345);
    let fwmark = ar.get("fwmark").and_then(Value::as_u64).unwrap_or(1);
    let bypass_mark = ar.get("bypassMark").and_then(Value::as_u64).unwrap_or(255);

    if tproxy_port == 0 || tproxy_port > u64::from(u16::MAX) {
        report.push(
            Severity::Error,
            "config",
            "config.auto_redirect_invalid_port",
            format!(
                "autoRedirect.tproxyPort={tproxy_port}: {}",
                lang.pick(
                    "tproxyPort must be in 1..=65535",
                    "tproxyPort должен быть в диапазоне 1..=65535"
                )
            ),
        );
    }
    if mode != "redirect" {
        if fwmark == 0 {
            report.push(
                Severity::Error,
                "config",
                "config.auto_redirect_invalid_fwmark",
                lang.pick(
                    "autoRedirect.fwmark must be non-zero in tproxy mode",
                    "autoRedirect.fwmark должен быть ненулевым в режиме tproxy",
                ),
            );
        }
        if fwmark == bypass_mark {
            report.push(
                Severity::Error,
                "config",
                "config.auto_redirect_mark_conflict",
                format!(
                    "autoRedirect.fwmark={fwmark} == bypassMark={bypass_mark}: {}",
                    lang.pick(
                        "fwmark and bypassMark must differ to prevent routing loops",
                        "fwmark и bypassMark должны различаться во избежание петель маршрутизации"
                    )
                ),
            );
        }
    }

    if any_tun_auto_route {
        report.push(
            Severity::Warning,
            "config",
            "config.tun_auto_redirect_conflict",
            lang.pick(
                "both autoRedirect and tun.autoRoute are enabled (risk of routing table/nftables conflict)",
                "одновременно включены autoRedirect и tun.autoRoute (риск конфликта маршрутизации/nftables)",
            ),
        );
    }

    // Check for matching dokodemo-door / tunnel TPROXY inbound on tproxy_port
    if let Ok(port_u16) = u16::try_from(tproxy_port) {
        if port_u16 != 0 {
            let has_matching_tproxy =
                root.get("inbounds")
                    .and_then(Value::as_array)
                    .is_some_and(|inbounds| {
                        inbounds.iter().any(|inb| {
                            let proto = inb
                                .get("protocol")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            if !matches!(proto.as_str(), "dokodemo-door" | "tunnel") {
                                return false;
                            }
                            let follow = inb
                                .pointer("/settings/followRedirect")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            if !follow {
                                return false;
                            }
                            let port_matches = inb.get("port").is_some_and(|pv| {
                                let (ranges, _, _) = extract_port_ranges(pv);
                                ranges.iter().any(|&(s, e)| port_u16 >= s && port_u16 <= e)
                            });
                            if !port_matches {
                                return false;
                            }
                            let sock_tproxy = inb
                                .pointer("/streamSettings/sockopt/tproxy")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            if mode == "redirect" {
                                sock_tproxy == "redirect" || sock_tproxy.is_empty()
                            } else {
                                sock_tproxy == "tproxy"
                            }
                        })
                    });
            if !has_matching_tproxy {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.auto_redirect_missing_inbound",
                    format!(
                        "{} (port={port_u16}, mode={mode})",
                        lang.pick(
                            "autoRedirect enabled without matching dokodemo-door/tunnel followRedirect inbound",
                            "autoRedirect включён без соответствующего dokodemo-door/tunnel inbound с followRedirect"
                        )
                    ),
                );
            }
        }
    }
}

fn check_routing_and_fakedns(
    root: &Value,
    outbound_tags: &HashSet<String>,
    proxy_group_names: &HashSet<String>,
    balancer_tags: &HashSet<String>,
    vless_reverse_portals: &HashSet<String>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let mut valid_outbounds: HashSet<String> = outbound_tags.clone();
    valid_outbounds.extend(proxy_group_names.iter().cloned());
    valid_outbounds.extend(vless_reverse_portals.iter().cloned());
    valid_outbounds.insert("REMNAWAVE_API".to_owned());

    if let Some(api_tag) = root
        .pointer("/api/tag")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        valid_outbounds.insert(api_tag.to_owned());
    }
    if let Some(portals) = root.pointer("/reverse/portals").and_then(Value::as_array) {
        for p in portals {
            if let Some(tag) = p
                .get("tag")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                valid_outbounds.insert(tag.to_owned());
            }
        }
    }

    // Check routing.rules outboundTag / balancerTag
    if let Some(rules) = root.pointer("/routing/rules").and_then(Value::as_array) {
        for (idx, rule) in rules.iter().enumerate() {
            if rule.get("enabled").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            if let Some(out_tag) = rule
                .get("outboundTag")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !valid_outbounds.contains(out_tag) {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.routing_unknown_outbound",
                        format!(
                            "routing.rules[{idx}]: {} ({out_tag:?})",
                            lang.pick(
                                "outboundTag references unknown outbound or proxyGroup",
                                "outboundTag ссылается на неизвестный outbound или proxyGroup"
                            )
                        ),
                    );
                }
            }
            if let Some(bal_tag) = rule
                .get("balancerTag")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !balancer_tags.contains(bal_tag) {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.routing_unknown_balancer",
                        format!(
                            "routing.rules[{idx}]: {} ({bal_tag:?})",
                            lang.pick(
                                "balancerTag references unknown balancer",
                                "balancerTag ссылается на неизвестный балансировщик"
                            )
                        ),
                    );
                }
            }
        }
    }

    // Check local .srs rule-sets
    let rule_sets = root
        .pointer("/routing/ruleSet")
        .or_else(|| root.pointer("/routing/rule_set"))
        .or_else(|| root.pointer("/routing/ruleSets"))
        .and_then(Value::as_array);
    if let Some(rule_sets) = rule_sets {
        for (idx, rs) in rule_sets.iter().enumerate() {
            let tag = rs
                .get("tag")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("ruleSet[{idx}]"));
            let kind = rs
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("local")
                .trim()
                .to_ascii_lowercase();
            if kind == "local" || kind.is_empty() {
                let path = rs
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if path.is_empty() {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.ruleset_missing_path",
                        format!(
                            "{tag}: {}",
                            lang.pick(
                                "local .srs rule-set missing path",
                                "у локального .srs rule-set не указан path"
                            )
                        ),
                    );
                } else if !Path::new(path).exists() {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.ruleset_file_missing",
                        format!(
                            "{tag}: {} ({path})",
                            lang.pick(
                                "local .srs rule-set file not found",
                                "локальный файл .srs rule-set не найден"
                            )
                        ),
                    );
                }
            }
        }
    }

    // Check FakeDNS references without top-level fakedns config
    let has_fakedns = root
        .get("fakedns")
        .or_else(|| root.get("fakeDns"))
        .is_some_and(|v| !v.is_null());
    if !has_fakedns {
        let dns_uses_fakedns = root
            .pointer("/dns/servers")
            .and_then(Value::as_array)
            .is_some_and(|servers| {
                servers.iter().any(|s| match s {
                    Value::String(addr) => addr.eq_ignore_ascii_case("fakedns"),
                    Value::Object(obj) => obj
                        .get("address")
                        .and_then(Value::as_str)
                        .is_some_and(|a| a.eq_ignore_ascii_case("fakedns")),
                    _ => false,
                })
            });
        let sniffing_uses_fakedns =
            root.get("inbounds")
                .and_then(Value::as_array)
                .is_some_and(|inbounds| {
                    inbounds.iter().any(|inb| {
                        inb.pointer("/sniffing/destOverride")
                            .and_then(Value::as_array)
                            .is_some_and(|arr| {
                                arr.iter().filter_map(Value::as_str).any(|d| {
                                    d.eq_ignore_ascii_case("fakedns")
                                        || d.eq_ignore_ascii_case("fakedns+others")
                                })
                            })
                    })
                });
        if dns_uses_fakedns || sniffing_uses_fakedns {
            report.push(
                Severity::Error,
                "config",
                "config.fakedns_missing_config",
                lang.pick(
                    "\"fakedns\" is referenced in dns/sniffing without top-level \"fakedns\" config",
                    "\"fakedns\" используется в dns/sniffing без корневой секции \"fakedns\"",
                ),
            );
        }
    }
}

fn check_policy_timeouts(root: &Value, lang: Lang, report: &mut DoctorReport) {
    let Some(levels) = root.pointer("/policy/levels").and_then(Value::as_object) else {
        return;
    };
    for (level, cfg) in levels {
        if let Some(hs) = cfg.get("handshake").and_then(Value::as_u64) {
            if hs == 0 || hs > 30 {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.timeout_handshake",
                    format!(
                        "policy.levels.{level}.handshake={hs}s: {}",
                        lang.pick(
                            "outside recommended range (1..30s)",
                            "вне рекомендуемого диапазона (1..30s)"
                        )
                    ),
                );
            }
        }
        if let Some(idle) = cfg.get("connIdle").and_then(Value::as_u64) {
            if idle < 30 || idle > 3600 {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.timeout_conn_idle",
                    format!(
                        "policy.levels.{level}.connIdle={idle}s: {}",
                        lang.pick(
                            "outside recommended range (30..3600s)",
                            "вне рекомендуемого диапазона (30..3600s)"
                        )
                    ),
                );
            }
        }
        for field in ["uplinkOnly", "downlinkOnly"] {
            if let Some(val) = cfg.get(field).and_then(Value::as_u64) {
                if val > 60 {
                    report.push(
                        Severity::Warning,
                        "config",
                        "config.timeout_half_close",
                        format!(
                            "policy.levels.{level}.{field}={val}s: {}",
                            lang.pick(
                                "exceeds recommended maximum (60s)",
                                "превышает рекомендуемый максимум (60s)"
                            )
                        ),
                    );
                }
            }
        }
    }
}

#[derive(Debug)]
struct DoctorNoVerify {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerVerifier for DoctorNoVerify {
    fn verify_identity<'a>(
        &self,
        server: &ServerIdentity<'a, '_>,
    ) -> std::result::Result<VerifiedIdentity<'a>, rustls::Error> {
        Ok(VerifiedIdentity::assertion(server.identity.clone()))
    }

    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(input, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(input, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, hasher: &mut dyn Hasher) {
        hasher.write(b"xrust-doctor-reality-probe");
    }
}

struct TlsProbeResult {
    tls_version: String,
    is_tls13: bool,
    kx_group: String,
    is_pq_kx: bool,
    alpn: String,
}

#[allow(clippy::too_many_arguments)]
async fn probe_tls_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    sni: Option<&str>,
    fallback_ip: Option<IpAddr>,
    alpn: &[Vec<u8>],
    xver: u8,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    verify_cert: bool,
    io_timeout: Duration,
) -> Result<TlsProbeResult> {
    if xver == 1 || xver == 2 {
        let src = local_addr.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 12345)));
        let dst = peer_addr.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        let hdr = crate::proxy_protocol::encode(xver, src, dst)?;
        timeout(io_timeout, stream.write_all(&hdr))
            .await
            .context("PROXY protocol header write timed out")?
            .context("failed to write PROXY protocol header")?;
        timeout(io_timeout, stream.flush())
            .await
            .context("PROXY protocol header flush timed out")?
            .context("failed to flush PROXY protocol header")?;
    }

    let provider = Arc::new(crate::config::tls_provider("", "")?);
    let mut cfg = if verify_cert && sni.is_some() {
        let roots = crate::dns::system_roots_arc()?;
        ClientConfig::builder(provider)
            .with_root_certificates(roots)
            .with_no_client_auth()?
    } else {
        let algorithms = provider.signature_verification_algorithms;
        let mut c = ClientConfig::builder(provider)
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DoctorNoVerify { algorithms }))
            .with_no_client_auth()?;
        c.enable_sni = sni.is_some();
        c
    };
    cfg.alpn_protocols = alpn.iter().cloned().map(Into::into).collect();

    let server_name = match sni {
        Some(name) => ServerName::try_from(name.to_owned())
            .map_err(|e| anyhow!("invalid SNI {name:?}: {e}"))?,
        None => ServerName::IpAddress(
            fallback_ip
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .into(),
        ),
    };

    let mut tls = timeout(
        io_timeout,
        TlsStream::connect(stream, Arc::new(cfg), server_name),
    )
    .await
    .context("TLS handshake timed out")?
    .map_err(|e| anyhow!("{e}"))?;

    let (tls_version, is_tls13) = match tls.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => ("TLS 1.3".to_owned(), true),
        Some(ProtocolVersion::TLSv1_2) => ("TLS 1.2".to_owned(), false),
        Some(other) => (format!("{other:?}"), false),
        None => ("unknown".to_owned(), false),
    };
    let kx = tls.negotiated_key_exchange_group();
    let is_pq_kx = kx.is_some_and(|g| {
        matches!(
            g,
            rustls::crypto::kx::NamedGroup::X25519MLKEM768
                | rustls::crypto::kx::NamedGroup::secp256r1MLKEM768
                | rustls::crypto::kx::NamedGroup::secp384r1MLKEM1024
                | rustls::crypto::kx::NamedGroup::MLKEM512
                | rustls::crypto::kx::NamedGroup::MLKEM768
                | rustls::crypto::kx::NamedGroup::MLKEM1024
        )
    });
    let kx_group = kx
        .map(|g| format!("{g:?}"))
        .unwrap_or_else(|| "unknown".to_owned());
    let alpn_str = tls.alpn_protocol().unwrap_or("none").to_owned();
    let _ = timeout(Duration::from_millis(200), tls.shutdown()).await;

    Ok(TlsProbeResult {
        tls_version,
        is_tls13,
        kx_group,
        is_pq_kx,
        alpn: alpn_str,
    })
}

#[cfg(target_os = "linux")]
async fn connect_abstract_unix(name: &str) -> Result<tokio::net::UnixStream> {
    use std::os::linux::net::SocketAddrExt;
    let name_bytes = name.as_bytes().to_vec();
    let std_stream =
        tokio::task::spawn_blocking(move || -> std::io::Result<std::os::unix::net::UnixStream> {
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(&name_bytes)?;
            let stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
            stream.set_nonblocking(true)?;
            Ok(stream)
        })
        .await
        .context("abstract unix connect task failed")??;
    Ok(tokio::net::UnixStream::from_std(std_stream)?)
}

fn select_reality_probe_sni<'a>(host: &'a str, sni_hint: Option<&'a str>) -> Option<&'a str> {
    if let Some(hint) = sni_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(hint);
    }
    if host.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(host)
    }
}

async fn probe_reality_target(
    spec: &RealityProbeTarget,
    io_timeout: Duration,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let tag = &spec.tag;
    let dest = &spec.display;
    let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let t0 = Instant::now();

    let res: Result<TlsProbeResult> = match &spec.target {
        RealityTarget::Unix(path) => {
            #[cfg(unix)]
            {
                if !path.exists() {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.reality_dest_unreachable",
                        format!(
                            "{tag}: {} ({dest})",
                            lang.pick(
                                "REALITY target Unix socket not found",
                                "Unix-сокет REALITY target не найден"
                            )
                        ),
                    );
                    return;
                }
                match timeout(io_timeout, tokio::net::UnixStream::connect(path)).await {
                    Ok(Ok(stream)) => {
                        probe_tls_over_stream(
                            stream,
                            spec.sni_hint.as_deref(),
                            None,
                            &alpn,
                            spec.xver,
                            None,
                            None,
                            false,
                            io_timeout,
                        )
                        .await
                    }
                    Ok(Err(e)) => Err(anyhow!("unix connect failed: {e}")),
                    Err(_) => Err(anyhow!("unix connect timed out")),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                report.push(
                    Severity::Info,
                    "config",
                    "config.reality_dest_unix_unsupported",
                    format!("{tag}: Unix socket probe skipped on non-Unix host ({dest})"),
                );
                return;
            }
        }
        RealityTarget::AbstractUnix(name) => {
            #[cfg(target_os = "linux")]
            {
                match timeout(io_timeout, connect_abstract_unix(name)).await {
                    Ok(Ok(stream)) => {
                        probe_tls_over_stream(
                            stream,
                            spec.sni_hint.as_deref(),
                            None,
                            &alpn,
                            spec.xver,
                            None,
                            None,
                            false,
                            io_timeout,
                        )
                        .await
                    }
                    Ok(Err(e)) => Err(anyhow!("abstract unix connect failed: {e}")),
                    Err(_) => Err(anyhow!("abstract unix connect timed out")),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = name;
                report.push(
                    Severity::Info,
                    "config",
                    "config.reality_dest_abstract_unix_non_linux",
                    format!(
                        "{tag}: {} ({dest})",
                        lang.pick(
                            "abstract Unix socket probe skipped on non-Linux host",
                            "проверка абстрактного Unix-сокета пропущена на не-Linux системе"
                        )
                    ),
                );
                return;
            }
        }
        RealityTarget::Address(addr) => {
            let sni = spec.sni_hint.as_deref();
            let verify_cert = !addr.ip().is_loopback() && sni.is_some();
            match timeout(io_timeout, TcpStream::connect(*addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    let local_addr = tcp.local_addr().ok();
                    probe_tls_over_stream(
                        tcp,
                        sni,
                        Some(addr.ip()),
                        &alpn,
                        spec.xver,
                        local_addr,
                        Some(*addr),
                        verify_cert,
                        io_timeout,
                    )
                    .await
                }
                Ok(Err(e)) => Err(anyhow!("TCP connect to {addr} failed: {e}")),
                Err(_) => Err(anyhow!("TCP connect to {addr} timed out")),
            }
        }
        RealityTarget::Domain(target) => {
            let host = match &target.host {
                crate::routing::Host::Name(name) => name.clone(),
                crate::routing::Host::Ip(ip) => ip.to_string(),
            };
            let addr_str = format_host_port(&host, target.port);
            let resolved_addrs: Vec<SocketAddr> =
                match timeout(io_timeout, tokio::net::lookup_host(&addr_str)).await {
                    Ok(Ok(addrs)) => {
                        let list: Vec<SocketAddr> = addrs.collect();
                        if list.is_empty() {
                            report.push(
                                Severity::Error,
                                "config",
                                "config.reality_dest_dns",
                                format!(
                                    "{tag}: {} ({dest})",
                                    lang.pick(
                                        "REALITY target DNS returned no addresses",
                                        "DNS для REALITY target не вернул адресов"
                                    )
                                ),
                            );
                            return;
                        }
                        list
                    }
                    Ok(Err(e)) => {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.reality_dest_dns",
                            format!(
                                "{tag}: {} ({dest}: {e})",
                                lang.pick(
                                    "REALITY target DNS resolution failed",
                                    "ошибка DNS-разрешения REALITY target"
                                )
                            ),
                        );
                        return;
                    }
                    Err(_) => {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.reality_dest_timeout",
                            format!(
                                "{tag}: {} ({dest})",
                                lang.pick(
                                    "REALITY target DNS timed out",
                                    "таймаут DNS для REALITY target"
                                )
                            ),
                        );
                        return;
                    }
                };
            let sni = select_reality_probe_sni(&host, spec.sni_hint.as_deref());
            let mut connected: Option<(TcpStream, SocketAddr)> = None;
            let mut last_err: Option<anyhow::Error> = None;
            for addr in resolved_addrs {
                match timeout(io_timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(tcp)) => {
                        connected = Some((tcp, addr));
                        break;
                    }
                    Ok(Err(e)) => {
                        last_err = Some(anyhow!("TCP connect to {addr} failed: {e}"));
                    }
                    Err(_) => {
                        last_err = Some(anyhow!("TCP connect to {addr} timed out"));
                    }
                }
            }
            match connected {
                Some((tcp, resolved)) => {
                    let _ = tcp.set_nodelay(true);
                    let local_addr = tcp.local_addr().ok();
                    let verify_cert = !resolved.ip().is_loopback() && sni.is_some();
                    probe_tls_over_stream(
                        tcp,
                        sni,
                        Some(resolved.ip()),
                        &alpn,
                        spec.xver,
                        local_addr,
                        Some(resolved),
                        verify_cert,
                        io_timeout,
                    )
                    .await
                }
                None => Err(last_err.unwrap_or_else(|| anyhow!("TCP connect failed"))),
            }
        }
    };

    let rtt_ms = t0.elapsed().as_millis();
    match res {
        Ok(outcome) => {
            evaluate_reality_ping(tag, dest, &outcome, rtt_ms, lang, report);
        }
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.reality_dest_unreachable",
                format!(
                    "{tag}: {} ({dest}: {e})",
                    lang.pick(
                        "REALITY target TLS handshake failed",
                        "ошибка TLS-рукопожатия с REALITY target"
                    )
                ),
            );
        }
    }
}

fn evaluate_reality_ping(
    tag: &str,
    dest: &str,
    outcome: &TlsProbeResult,
    rtt_ms: u128,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if !outcome.is_tls13 {
        report.push(
            Severity::Error,
            "config",
            "config.reality_no_tls13",
            format!(
                "{tag}: {dest} {} ({})",
                lang.pick("does not negotiate TLS 1.3", "не поддерживает TLS 1.3"),
                outcome.tls_version
            ),
        );
    }
    if outcome.alpn != "h2" {
        report.push(
            Severity::Warning,
            "config",
            "config.reality_no_h2",
            format!(
                "{tag}: {dest} {} (alpn={})",
                lang.pick(
                    "does not negotiate HTTP/2 (h2)",
                    "не поддерживает HTTP/2 (h2)"
                ),
                outcome.alpn
            ),
        );
    }
    if !outcome.is_pq_kx {
        report.push(
            Severity::Info,
            "config",
            "config.reality_no_pq_kx",
            format!(
                "{tag}: {dest} {} (kx={})",
                lang.pick(
                    "no post-quantum key exchange (X25519MLKEM768)",
                    "нет постквантового обмена ключами (X25519MLKEM768)"
                ),
                outcome.kx_group
            ),
        );
    }
    if rtt_ms > REALITY_LATENCY_WARN_MS {
        report.push(
            Severity::Warning,
            "config",
            "config.reality_high_latency",
            format!(
                "{tag}: {dest} {} ({rtt_ms}ms > {REALITY_LATENCY_WARN_MS}ms)",
                lang.pick(
                    "high REALITY target latency",
                    "высокая задержка до REALITY target"
                )
            ),
        );
    }
    if outcome.is_tls13 {
        report.push(
            Severity::Info,
            "config",
            "config.reality_dest_ok",
            format!(
                "{tag}: {dest} tls={} alpn={} kx={} rtt={}ms",
                outcome.tls_version, outcome.alpn, outcome.kx_group, rtt_ms
            ),
        );
    }
}

async fn check_fallback_target(
    tag: &str,
    dest: &str,
    io_timeout: Duration,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if dest.starts_with('/') || dest.starts_with('@') {
        if dest.starts_with('/') && !Path::new(dest).exists() {
            report.push(
                Severity::Error,
                "webserver",
                "fallback.unix_missing",
                format!(
                    "{tag}: {} ({dest})",
                    lang.pick(
                        "fallback Unix socket not found",
                        "Unix-сокет fallback не найден"
                    )
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "webserver",
                "fallback.unix_ok",
                format!("{tag}: fallback unix={dest}"),
            );
        }
        return;
    }

    let addr = if let Ok(port) = dest.trim().parse::<u16>() {
        format!("127.0.0.1:{port}")
    } else {
        let (host, port) = split_host_port(dest, 80);
        format_host_port(&host, port)
    };
    match timeout(io_timeout, TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => {
            report.push(
                Severity::Info,
                "webserver",
                "fallback.tcp_ok",
                format!(
                    "{tag}: {} ({addr})",
                    lang.pick("fallback target reachable", "цель fallback доступна")
                ),
            );
        }
        Ok(Err(e)) => {
            report.push(
                Severity::Warning,
                "webserver",
                "fallback.tcp_unreachable",
                format!(
                    "{tag}: {} ({addr}: {e})",
                    lang.pick("fallback target unreachable", "цель fallback недоступна")
                ),
            );
        }
        Err(_) => {
            report.push(
                Severity::Warning,
                "webserver",
                "fallback.tcp_timeout",
                format!(
                    "{tag}: {} ({addr})",
                    lang.pick(
                        "fallback target timed out",
                        "таймаут подключения к fallback"
                    )
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// System / OS diagnostics
// ---------------------------------------------------------------------------

fn detect_container_from_signals(
    dockerenv: bool,
    containerenv: bool,
    cgroup: Option<&str>,
) -> bool {
    if dockerenv || containerenv {
        return true;
    }
    if let Some(cg) = cgroup {
        let lower = cg.to_ascii_lowercase();
        if lower.contains("docker")
            || lower.contains("containerd")
            || lower.contains("kubepods")
            || lower.contains("lxc")
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_in_container() -> bool {
    let dockerenv = Path::new("/.dockerenv").exists();
    let containerenv = Path::new("/run/.containerenv").exists();
    let cgroup = std::fs::read_to_string("/proc/1/cgroup").ok();
    detect_container_from_signals(dockerenv, containerenv, cgroup.as_deref())
}

fn evaluate_container_env(in_container: bool, lang: Lang, report: &mut DoctorReport) {
    if in_container {
        report.push(
            Severity::Info,
            "system",
            "system.container_env",
            lang.pick(
                "running inside a container; host-only checks (firewall, web servers, NTP daemon) are adapted",
                "запуск внутри контейнера; хостовые проверки (файрвол, веб-серверы, NTP-демон) адаптированы",
            ),
        );
    }
}

#[derive(Debug, Default)]
struct SysctlSnapshot {
    tcp_congestion_control: Option<String>,
    default_qdisc: Option<String>,
    rmem_max: Option<u64>,
    wmem_max: Option<u64>,
    tcp_fastopen: Option<u64>,
    ip_forward: Option<u64>,
    somaxconn: Option<u64>,
}

fn read_proc_sys(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
}

fn check_sysctl(uses_tun_or_tproxy: bool, lang: Lang, report: &mut DoctorReport) {
    if !cfg!(target_os = "linux") {
        report.push(
            Severity::Info,
            "system",
            "system.sysctl_non_linux",
            lang.pick(
                "Linux /proc/sys sysctl checks skipped on non-Linux host",
                "проверки Linux /proc/sys пропущены на не-Linux системе",
            ),
        );
        return;
    }

    let snap = SysctlSnapshot {
        tcp_congestion_control: read_proc_sys("/proc/sys/net/ipv4/tcp_congestion_control"),
        default_qdisc: read_proc_sys("/proc/sys/net/core/default_qdisc"),
        rmem_max: read_proc_sys("/proc/sys/net/core/rmem_max").and_then(|s| s.parse().ok()),
        wmem_max: read_proc_sys("/proc/sys/net/core/wmem_max").and_then(|s| s.parse().ok()),
        tcp_fastopen: read_proc_sys("/proc/sys/net/ipv4/tcp_fastopen").and_then(|s| s.parse().ok()),
        ip_forward: read_proc_sys("/proc/sys/net/ipv4/ip_forward").and_then(|s| s.parse().ok()),
        somaxconn: read_proc_sys("/proc/sys/net/core/somaxconn").and_then(|s| s.parse().ok()),
    };

    evaluate_sysctl(&snap, uses_tun_or_tproxy, lang, report);
}

fn evaluate_sysctl(
    snap: &SysctlSnapshot,
    uses_tun_or_tproxy: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if let Some(cc) = &snap.tcp_congestion_control {
        if cc != "bbr" {
            report.push(
                Severity::Warning,
                "system",
                "system.tcp_congestion_control",
                format!(
                    "net.ipv4.tcp_congestion_control={cc} ({})",
                    lang.pick("recommended: bbr", "рекомендуется: bbr")
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "system",
                "system.tcp_congestion_control",
                "net.ipv4.tcp_congestion_control=bbr",
            );
            if let Some(qdisc) = &snap.default_qdisc {
                if qdisc != "fq" {
                    report.push(
                        Severity::Warning,
                        "system",
                        "system.default_qdisc",
                        format!(
                            "net.core.default_qdisc={qdisc} ({})",
                            lang.pick("recommended with bbr: fq", "рекомендуется с bbr: fq")
                        ),
                    );
                }
            }
        }
    }

    if let Some(rmem) = snap.rmem_max {
        if rmem < MIN_RMEM_WMEM_BYTES {
            report.push(
                Severity::Warning,
                "system",
                "system.rmem_max",
                format!("net.core.rmem_max={rmem} (< {MIN_RMEM_WMEM_BYTES})"),
            );
        }
    }
    if let Some(wmem) = snap.wmem_max {
        if wmem < MIN_RMEM_WMEM_BYTES {
            report.push(
                Severity::Warning,
                "system",
                "system.wmem_max",
                format!("net.core.wmem_max={wmem} (< {MIN_RMEM_WMEM_BYTES})"),
            );
        }
    }
    if let Some(tfo) = snap.tcp_fastopen {
        if tfo == 0 {
            report.push(
                Severity::Warning,
                "system",
                "system.tcp_fastopen",
                format!(
                    "net.ipv4.tcp_fastopen=0 ({})",
                    lang.pick("recommended: 3", "рекомендуется: 3")
                ),
            );
        }
    }
    if let Some(fwd) = snap.ip_forward {
        if uses_tun_or_tproxy && fwd == 0 {
            report.push(
                Severity::Error,
                "system",
                "system.ip_forward_disabled",
                format!(
                    "net.ipv4.ip_forward=0 ({})",
                    lang.pick(
                        "required for TUN/TPROXY forwarding",
                        "требуется для маршрутизации TUN/TPROXY"
                    )
                ),
            );
        }
    }
    if let Some(somax) = snap.somaxconn {
        if somax < MIN_SOMAXCONN {
            report.push(
                Severity::Warning,
                "system",
                "system.somaxconn",
                format!("net.core.somaxconn={somax} (< {MIN_SOMAXCONN})"),
            );
        }
    }
}

fn check_fd_limits(lang: Lang, report: &mut DoctorReport) {
    #[cfg(unix)]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
        if rc == 0 {
            evaluate_fd_limit(rlim.rlim_cur as u64, rlim.rlim_max as u64, lang, report);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (lang, report);
    }
}

fn evaluate_fd_limit(soft: u64, hard: u64, lang: Lang, report: &mut DoctorReport) {
    if soft < FD_ERROR_THRESHOLD {
        report.push(
            Severity::Error,
            "system",
            "system.fd_limit_critical",
            format!(
                "RLIMIT_NOFILE soft={soft} hard={hard} ({})",
                lang.pick("minimum recommended: 65536", "рекомендуемый минимум: 65536")
            ),
        );
    } else if soft < FD_WARN_THRESHOLD {
        report.push(
            Severity::Warning,
            "system",
            "system.fd_limit_low",
            format!(
                "RLIMIT_NOFILE soft={soft} hard={hard} ({})",
                lang.pick("recommended: >= 65536", "рекомендуется: >= 65536")
            ),
        );
    } else {
        report.push(
            Severity::Info,
            "system",
            "system.fd_limit_ok",
            format!("RLIMIT_NOFILE soft={soft} hard={hard}"),
        );
    }
}

const MTU_WARN_THRESHOLD: u32 = 1400;

fn check_ktls(lang: Lang, report: &mut DoctorReport) {
    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            Severity::Info,
            "system",
            "system.ktls_non_linux",
            lang.pick(
                "kTLS check N/A on non-Linux host",
                "проверка kTLS неприменима на не-Linux системе",
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let module_loaded = Path::new("/sys/module/tls").exists()
            || std::fs::read_to_string("/proc/modules")
                .map(|m| m.lines().any(|l| l.starts_with("tls ")))
                .unwrap_or(false);
        let ulp_ok = probe_ktls_ulp();
        evaluate_ktls(module_loaded, ulp_ok, lang, report);
    }
}

#[cfg(target_os = "linux")]
fn probe_ktls_ulp() -> bool {
    const TCP_ULP: libc::c_int = 31;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let ulp = b"tls\0";
        let rc = libc::setsockopt(
            fd,
            libc::SOL_TCP,
            TCP_ULP,
            ulp.as_ptr().cast(),
            ulp.len() as libc::socklen_t,
        );
        libc::close(fd);
        rc == 0
    }
}

fn evaluate_ktls(module_loaded: bool, ulp_ok: bool, lang: Lang, report: &mut DoctorReport) {
    if module_loaded || ulp_ok {
        report.push(
            Severity::Info,
            "system",
            "system.ktls_available",
            lang.pick(
                "kernel TLS (kTLS) offload is available",
                "ядерный TLS (kTLS) offload доступен",
            ),
        );
    } else {
        report.push(
            Severity::Info,
            "system",
            "system.ktls_unavailable",
            lang.pick(
                "kernel TLS (kTLS) module not loaded (optional; enable with: modprobe tls)",
                "модуль kernel TLS (kTLS) не загружен (опционально; включите: modprobe tls)",
            ),
        );
    }
}

fn parse_kernel_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor_str = parts.next()?;
    let minor_digits: String = minor_str
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

fn check_io_uring(lang: Lang, report: &mut DoctorReport) {
    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            Severity::Info,
            "system",
            "system.io_uring_non_linux",
            lang.pick(
                "io_uring check N/A on non-Linux host",
                "проверка io_uring неприменима на не-Linux системе",
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let release = read_proc_sys("/proc/sys/kernel/osrelease");
        let disabled =
            read_proc_sys("/proc/sys/kernel/io_uring_disabled").and_then(|s| s.parse::<u64>().ok());
        evaluate_io_uring(release.as_deref(), disabled, lang, report);
    }
}

fn evaluate_io_uring(
    kernel_release: Option<&str>,
    io_uring_disabled: Option<u64>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if let Some(disabled) = io_uring_disabled {
        if disabled >= 2 {
            report.push(
                Severity::Warning,
                "system",
                "system.io_uring_disabled",
                format!(
                    "kernel.io_uring_disabled={disabled} ({})",
                    lang.pick(
                        "io_uring disabled by sysctl",
                        "io_uring отключён через sysctl"
                    )
                ),
            );
            return;
        } else if disabled == 1 {
            report.push(
                Severity::Warning,
                "system",
                "system.io_uring_restricted",
                format!(
                    "kernel.io_uring_disabled=1 ({})",
                    lang.pick(
                        "io_uring disabled for unprivileged processes",
                        "io_uring отключён для непривилегированных процессов"
                    )
                ),
            );
            return;
        }
    }

    if let Some(rel) = kernel_release {
        if let Some((major, minor)) = parse_kernel_major_minor(rel) {
            if (major, minor) < (5, 10) {
                report.push(
                    Severity::Warning,
                    "system",
                    "system.io_uring_old_kernel",
                    format!(
                        "kernel {rel} ({})",
                        lang.pick(
                            "io_uring recommended on Linux >= 5.10",
                            "io_uring рекомендуется на Linux >= 5.10"
                        )
                    ),
                );
                return;
            }
            let disabled_str = match io_uring_disabled {
                Some(v) => v.to_string(),
                None => "unreadable".to_owned(),
            };
            report.push(
                Severity::Info,
                "system",
                "system.io_uring_available",
                format!(
                    "io_uring available (kernel {rel}, kernel.io_uring_disabled={disabled_str})"
                ),
            );
            return;
        }
    }

    report.push(
        Severity::Info,
        "system",
        "system.io_uring_unknown",
        lang.pick(
            "io_uring availability could not be determined",
            "доступность io_uring не удалось определить",
        ),
    );
}

fn check_mtu_pmtu(lang: Lang, report: &mut DoctorReport) {
    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            Severity::Info,
            "system",
            "system.mtu_non_linux",
            lang.pick(
                "Linux interface MTU / PMTU checks skipped on non-Linux host",
                "проверки MTU / PMTU интерфейсов Linux пропущены на не-Linux системе",
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let mut ifaces = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "lo" {
                    continue;
                }
                let operstate =
                    std::fs::read_to_string(entry.path().join("operstate")).unwrap_or_default();
                let state = operstate.trim();
                if state == "down" {
                    continue;
                }
                if let Some(mtu) = std::fs::read_to_string(entry.path().join("mtu"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                {
                    ifaces.push((name, mtu));
                }
            }
        }
        ifaces.sort_by(|a, b| a.0.cmp(&b.0));
        let ip_no_pmtu_disc =
            read_proc_sys("/proc/sys/net/ipv4/ip_no_pmtu_disc").and_then(|s| s.parse::<u64>().ok());
        evaluate_mtu_pmtu(&ifaces, ip_no_pmtu_disc, lang, report);
    }
}

fn evaluate_mtu_pmtu(
    ifaces: &[(String, u32)],
    ip_no_pmtu_disc: Option<u64>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if let Some(val) = ip_no_pmtu_disc {
        if val != 0 {
            report.push(
                Severity::Warning,
                "system",
                "system.pmtu_disc_disabled",
                format!(
                    "net.ipv4.ip_no_pmtu_disc={val} ({})",
                    lang.pick(
                        "Path MTU discovery disabled; recommended: 0",
                        "обнаружение Path MTU отключено; рекомендуется: 0"
                    )
                ),
            );
        }
    }

    if ifaces.is_empty() {
        report.push(
            Severity::Info,
            "system",
            "system.mtu_none",
            lang.pick(
                "no active non-loopback network interfaces found",
                "активные не-loopback сетевые интерфейсы не найдены",
            ),
        );
        return;
    }

    let mut any_low = false;
    for (name, mtu) in ifaces {
        if *mtu < MTU_WARN_THRESHOLD {
            any_low = true;
            report.push(
                Severity::Warning,
                "system",
                "system.mtu_low",
                format!(
                    "interface {name} MTU={mtu} (< {MTU_WARN_THRESHOLD}; {})",
                    lang.pick(
                        "PPPoE/tunnel fragmentation risk for QUIC/WireGuard/Hysteria2",
                        "риск фрагментации PPPoE/туннеля для QUIC/WireGuard/Hysteria2"
                    )
                ),
            );
        }
    }
    if !any_low {
        let summary: Vec<String> = ifaces.iter().map(|(n, m)| format!("{n}={m}")).collect();
        report.push(
            Severity::Info,
            "system",
            "system.mtu_ok",
            format!("active interface MTUs ok: {}", summary.join(", ")),
        );
    }
}

async fn check_ntp_sync(
    io_timeout: Duration,
    in_container: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let (timedatectl_out, chronyc_out) = tokio::join!(
        run_cmd_capture(
            "timedatectl",
            &["show", "-p", "NTPSynchronized", "--value"],
            io_timeout,
        ),
        run_cmd_capture("chronyc", &["tracking"], io_timeout),
    );
    if let Some(out) = timedatectl_out {
        let val = out.trim();
        if val == "yes" {
            report.push(
                Severity::Info,
                "system",
                "system.ntp_synced",
                lang.pick(
                    "NTP clock synchronized",
                    "системные часы синхронизированы по NTP",
                ),
            );
        } else if val == "no" {
            report.push(
                Severity::Warning,
                "system",
                "system.ntp_unsynced",
                lang.pick(
                    "NTP clock not synchronized (affects REALITY maxTimeDiff and SS2022)",
                    "системные часы не синхронизированы по NTP (влияет на REALITY maxTimeDiff и SS2022)",
                ),
            );
        }
        return;
    }
    if let Some(out) = chronyc_out {
        if out.contains("Leap status     : Normal") || out.contains("Stratum") {
            report.push(
                Severity::Info,
                "system",
                "system.ntp_synced",
                lang.pick(
                    "NTP clock synchronized (chrony)",
                    "системные часы синхронизированы (chrony)",
                ),
            );
            return;
        }
    }
    if in_container {
        report.push(
            Severity::Info,
            "system",
            "system.ntp_container",
            lang.pick(
                "NTP daemon tools unavailable inside container (clock is shared with host)",
                "инструменты NTP недоступны внутри контейнера (часы общие с хостом)",
            ),
        );
    } else {
        report.push(
            Severity::Info,
            "system",
            "system.ntp_unknown",
            lang.pick(
                "NTP synchronization status unavailable",
                "статус синхронизации NTP недоступен",
            ),
        );
    }
}

async fn check_dns_resolution(io_timeout: Duration, lang: Lang, report: &mut DoctorReport) {
    let t0 = Instant::now();
    match timeout(io_timeout, tokio::net::lookup_host("cloudflare.com:443")).await {
        Ok(Ok(mut addrs)) => {
            let count = addrs.by_ref().count();
            let ms = t0.elapsed().as_millis();
            if count == 0 {
                report.push(
                    Severity::Error,
                    "system",
                    "system.dns_empty",
                    lang.pick(
                        "system DNS returned no records for cloudflare.com",
                        "системный DNS не вернул записей для cloudflare.com",
                    ),
                );
            } else if ms > DNS_LATENCY_WARN_MS {
                report.push(
                    Severity::Warning,
                    "system",
                    "system.dns_slow",
                    format!(
                        "{}: cloudflare.com ({ms}ms > {DNS_LATENCY_WARN_MS}ms)",
                        lang.pick("slow system DNS resolution", "медленное разрешение DNS")
                    ),
                );
            } else {
                report.push(
                    Severity::Info,
                    "system",
                    "system.dns_ok",
                    format!("DNS cloudflare.com resolved ({count} addrs, {ms}ms)"),
                );
            }
        }
        Ok(Err(e)) => {
            report.push(
                Severity::Error,
                "system",
                "system.dns_failed",
                format!(
                    "{}: {e}",
                    lang.pick("system DNS resolution failed", "ошибка системного DNS")
                ),
            );
        }
        Err(_) => {
            report.push(
                Severity::Error,
                "system",
                "system.dns_timeout",
                lang.pick("system DNS resolution timed out", "таймаут системного DNS"),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound port & reachability matrix probe
// ---------------------------------------------------------------------------

const OUTBOUND_PORT_PROBE_TIMEOUT_MS: u64 = 2500;

#[derive(Debug, Clone)]
struct PortProbeResult {
    port: u16,
    label: &'static str,
    is_uncommon: bool,
    reachable_targets: Vec<String>,
    total_targets: usize,
}

#[derive(Debug, Clone)]
struct OutboundPortMatrix {
    ports: Vec<PortProbeResult>,
    rf_443_reachable: bool,
    global_443_reachable: bool,
}

fn pick_random_high_ports() -> [u16; 2] {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let mix1 = nanos
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let mix2 = mix1
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let p1 = 10000 + ((mix1 >> 16) % 50000) as u16;
    let mut p2 = 10000 + ((mix2 >> 16) % 50000) as u16;
    if p2 == p1 {
        p2 = if p1 < 59999 { p1 + 1 } else { 10000 };
    }
    [p1, p2]
}

async fn check_outbound_ports(io_timeout: Duration, lang: Lang, report: &mut DoctorReport) {
    let probe_timeout = io_timeout.min(Duration::from_millis(OUTBOUND_PORT_PROBE_TIMEOUT_MS));

    let rf_443_targets: &[&str] = &["ya.ru", "vk.com"];
    let global_443_targets: &[&str] =
        &["cloudflare.com", "google.com", "github.com", "discord.com"];

    let [rand_p1, rand_p2] = pick_random_high_ports();

    let port_specs: Vec<(u16, &'static str, bool, Vec<&'static str>)> = vec![
        (
            443,
            "HTTPS",
            false,
            vec![
                "cloudflare.com",
                "google.com",
                "github.com",
                "discord.com",
                "ya.ru",
                "vk.com",
            ],
        ),
        (
            80,
            "HTTP",
            false,
            vec!["cloudflare.com", "google.com", "ya.ru", "portquiz.net"],
        ),
        (
            53,
            "DNS TCP",
            false,
            vec!["1.1.1.1", "8.8.8.8", "77.88.8.8"],
        ),
        (
            8080,
            "alt HTTP",
            true,
            vec!["cloudflare.com", "1.1.1.1", "portquiz.net"],
        ),
        (
            8443,
            "alt HTTPS",
            true,
            vec!["cloudflare.com", "1.1.1.1", "portquiz.net"],
        ),
        (
            8880,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2052,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2053,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2082,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2083,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2086,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2087,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2095,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2096,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (rand_p1, "random high", true, vec!["portquiz.net"]),
        (rand_p2, "random high", true, vec!["portquiz.net"]),
    ];

    let port_futs = port_specs
        .into_iter()
        .map(|(port, label, is_uncommon, targets)| async move {
            let total_targets = targets.len();
            let target_futs = targets.into_iter().map(|host| async move {
                let addr = format!("{host}:{port}");
                let ok = matches!(
                    timeout(probe_timeout, TcpStream::connect(&addr)).await,
                    Ok(Ok(_))
                );
                (host, ok)
            });
            let results = join_all(target_futs).await;
            let reachable_targets: Vec<String> = results
                .into_iter()
                .filter_map(|(h, ok)| ok.then(|| h.to_owned()))
                .collect();
            PortProbeResult {
                port,
                label,
                is_uncommon,
                reachable_targets,
                total_targets,
            }
        });

    let ports = join_all(port_futs).await;

    let (rf_443_reachable, global_443_reachable) = ports
        .iter()
        .find(|p| p.port == 443)
        .map(|p| {
            let rf = p
                .reachable_targets
                .iter()
                .any(|t| rf_443_targets.contains(&t.as_str()));
            let global = p
                .reachable_targets
                .iter()
                .any(|t| global_443_targets.contains(&t.as_str()));
            (rf, global)
        })
        .unwrap_or((false, false));

    let matrix = OutboundPortMatrix {
        ports,
        rf_443_reachable,
        global_443_reachable,
    };
    evaluate_outbound_ports(&matrix, lang, report);
}

fn evaluate_outbound_ports(matrix: &OutboundPortMatrix, lang: Lang, report: &mut DoctorReport) {
    let mut uncommon_total = 0usize;
    let mut uncommon_open = 0usize;
    for p in &matrix.ports {
        if p.is_uncommon {
            uncommon_total += 1;
        }
        if !p.reachable_targets.is_empty() {
            if p.is_uncommon {
                uncommon_open += 1;
            }
            report.push(
                Severity::Info,
                "network",
                format!("network.port_{}_open", p.port),
                format!(
                    "port {}/tcp ({}) {}: {}/{} ({})",
                    p.port,
                    p.label,
                    lang.pick("open", "открыт"),
                    p.reachable_targets.len(),
                    p.total_targets,
                    p.reachable_targets.join(", ")
                ),
            );
        } else {
            report.push(
                Severity::Warning,
                "network",
                format!("network.port_{}_blocked", p.port),
                format!(
                    "port {}/tcp ({}) {}: 0/{}",
                    p.port,
                    p.label,
                    lang.pick(
                        "blocked/filtered (all targets failed)",
                        "заблокирован/фильтруется (все цели недоступны)"
                    ),
                    p.total_targets
                ),
            );
        }
    }

    if uncommon_total > 0 && (matrix.rf_443_reachable || matrix.global_443_reachable) {
        if uncommon_open == 0 {
            report.push(
                Severity::Warning,
                "network",
                "network.egress_uncommon_blocked",
                format!(
                    "{} (0/{uncommon_total})",
                    lang.pick(
                        "egress firewall likely blocking non-standard/high TCP ports",
                        "исходящий файрвол, вероятно, блокирует нестандартные/высокие TCP-порты"
                    )
                ),
            );
        } else if uncommon_open < uncommon_total {
            report.push(
                Severity::Info,
                "network",
                "network.egress_uncommon_partial",
                format!(
                    "{} ({uncommon_open}/{uncommon_total})",
                    lang.pick(
                        "non-standard/high TCP ports partially open",
                        "нестандартные/высокие TCP-порты частично открыты"
                    )
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "network",
                "network.egress_uncommon_open",
                format!(
                    "{} ({uncommon_open}/{uncommon_total})",
                    lang.pick(
                        "all tested non-standard/high TCP ports open (no restrictive egress firewall)",
                        "все проверенные нестандартные/высокие TCP-порты открыты (ограничивающего исходящего файрвола нет)"
                    )
                ),
            );
        }
    }

    match (matrix.rf_443_reachable, matrix.global_443_reachable) {
        (true, true) => {
            report.push(
                Severity::Info,
                "network",
                "network.reachability_unrestricted",
                lang.pick(
                    "outbound reachability: unrestricted (both RF and global HTTPS targets reachable)",
                    "исходящая доступность: без ограничений (доступны и РФ, и глобальные HTTPS-цели)",
                ),
            );
        }
        (true, false) => {
            report.push(
                Severity::Warning,
                "network",
                "network.reachability_rf_only",
                lang.pick(
                    "outbound reachability: RF-restricted / DPI network (RF targets reachable, global HTTPS targets blocked)",
                    "исходящая доступность: сеть с ограничениями РФ / DPI (цели РФ доступны, глобальные HTTPS-цели заблокированы)",
                ),
            );
        }
        (false, true) => {
            report.push(
                Severity::Info,
                "network",
                "network.reachability_global_only",
                lang.pick(
                    "outbound reachability: global HTTPS reachable (RF targets unreachable)",
                    "исходящая доступность: глобальный HTTPS доступен (цели РФ недоступны)",
                ),
            );
        }
        (false, false) => {
            report.push(
                Severity::Error,
                "network",
                "network.reachability_offline",
                lang.pick(
                    "outbound reachability: no outbound HTTPS connectivity (both RF and global targets failed)",
                    "исходящая доступность: нет исходящего HTTPS-соединения (недоступны ни РФ, ни глобальные цели)",
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Firewall diagnostics
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FirewallState {
    ufw_active: bool,
    firewalld_active: bool,
    nftables_active: bool,
    iptables_active: bool,
}

impl FirewallState {
    fn any_active(&self) -> bool {
        self.ufw_active || self.firewalld_active || self.nftables_active || self.iptables_active
    }

    fn active_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.ufw_active {
            names.push("ufw");
        }
        if self.firewalld_active {
            names.push("firewalld");
        }
        if self.nftables_active {
            names.push("nftables");
        }
        if self.iptables_active {
            names.push("iptables");
        }
        names
    }
}

async fn detect_firewall(io_timeout: Duration) -> FirewallState {
    let (ufw_out, fwd_out, nft_out, ipt_out) = tokio::join!(
        run_cmd_capture("ufw", &["status"], io_timeout),
        run_cmd_capture("firewall-cmd", &["--state"], io_timeout),
        run_cmd_capture("nft", &["list", "ruleset"], io_timeout),
        run_cmd_capture("iptables", &["-S"], io_timeout),
    );

    let mut st = FirewallState::default();

    if let Some(out) = ufw_out {
        if out.to_ascii_lowercase().contains("status: active") {
            st.ufw_active = true;
        }
    }
    if let Some(out) = fwd_out {
        if out.trim().eq_ignore_ascii_case("running") {
            st.firewalld_active = true;
        }
    }
    if let Some(out) = nft_out {
        if out.contains("chain ") {
            st.nftables_active = true;
        }
    }
    if let Some(out) = ipt_out {
        let non_default = out
            .lines()
            .any(|l| l.starts_with("-A ") || (l.starts_with("-P ") && !l.ends_with("ACCEPT")));
        if non_default {
            st.iptables_active = true;
        }
    }

    st
}

async fn check_firewall(
    io_timeout: Duration,
    in_container: bool,
    lang: Lang,
    report: &mut DoctorReport,
) -> bool {
    let st = detect_firewall(io_timeout).await;
    evaluate_firewall(&st, in_container, lang, report);
    st.any_active()
}

fn evaluate_firewall(
    st: &FirewallState,
    in_container: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if !st.any_active() {
        if in_container {
            report.push(
                Severity::Info,
                "firewall",
                "firewall.container_skipped",
                lang.pick(
                    "no firewall detected inside container (managed on host)",
                    "файрвол внутри контейнера не обнаружен (управляется на хосте)",
                ),
            );
        } else {
            report.push(
                Severity::Warning,
                "firewall",
                "firewall.none_active",
                lang.pick(
                    "no active firewall detected (ufw/nftables/iptables/firewalld)",
                    "активный файрвол не обнаружен (ufw/nftables/iptables/firewalld)",
                ),
            );
        }
    } else {
        report.push(
            Severity::Info,
            "firewall",
            "firewall.active",
            format!(
                "{}: {}",
                lang.pick("active firewall", "активный файрвол"),
                st.active_names().join(", ")
            ),
        );
    }
}

fn check_listening_exposure(
    meta: &ConfigMeta,
    fw_active: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    for (listen, port, proto) in &meta.exposed_unauth_ports {
        let sev = if fw_active {
            Severity::Warning
        } else {
            Severity::Error
        };
        report.push(
            sev,
            "firewall",
            "firewall.exposed_unauth_inbound",
            format!(
                "{}: {proto} on {listen}:{port}",
                lang.pick(
                    "unauthenticated proxy inbound bound to non-loopback",
                    "прокси inbound без аутентификации привязан к внешнему адресу"
                )
            ),
        );
    }
}

// ---------------------------------------------------------------------------
// Web-server / reverse proxy diagnostics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct TcpListenerEntry {
    proto_family: &'static str,
    listen: String,
    port: u16,
    is_xrust: bool,
}

async fn check_web_servers(
    meta: &ConfigMeta,
    io_timeout: Duration,
    in_container: bool,
    offline: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let (detected, listeners) = tokio::join!(detect_web_server_processes(io_timeout), async {
        if offline {
            Vec::new()
        } else {
            detect_listening_ports(&meta.inbound_ports, io_timeout).await
        }
    },);
    if detected.is_empty() {
        if in_container {
            report.push(
                Severity::Info,
                "webserver",
                "webserver.container_skipped",
                lang.pick(
                    "no web-server process detected inside container (host web servers are not visible)",
                    "процессы веб-серверов внутри контейнера не обнаружены (веб-серверы хоста не видны)",
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "webserver",
                "webserver.none_detected",
                lang.pick(
                    "no local web-server process detected (nginx/caddy/apache/haproxy)",
                    "локальные процессы веб-серверов не обнаружены (nginx/caddy/apache/haproxy)",
                ),
            );
        }
    } else {
        report.push(
            Severity::Info,
            "webserver",
            "webserver.detected",
            format!(
                "{}: {}",
                lang.pick(
                    "detected web-server processes",
                    "обнаружены процессы веб-серверов"
                ),
                detected.join(", ")
            ),
        );
    }

    if !offline {
        evaluate_web_server_occupancy(&meta.inbound_ports, &listeners, lang, report);
    }
}

fn evaluate_web_server_occupancy(
    inbounds: &[InboundPortInfo],
    listeners: &[TcpListenerEntry],
    lang: Lang,
    report: &mut DoctorReport,
) {
    let mut reported: HashSet<(&'static str, String, u16)> = HashSet::new();
    for inb in inbounds {
        let occupied = listeners.iter().any(|l| {
            !l.is_xrust
                && l.proto_family == inb.proto_family
                && l.port == inb.port
                && listens_overlap(&inb.listen, &l.listen)
        });
        if occupied {
            let key = (inb.proto_family, normalize_listen(&inb.listen), inb.port);
            if !reported.insert(key) {
                continue;
            }
            report.push(
                Severity::Warning,
                "webserver",
                "webserver.port_occupied",
                format!(
                    "{}: {}:{} ({}/{})",
                    lang.pick(
                        "port already bound by another process",
                        "порт уже занят другим процессом"
                    ),
                    inb.listen,
                    inb.port,
                    inb.protocol,
                    inb.proto_family
                ),
            );
        }
    }
}

async fn detect_web_server_processes(io_timeout: Duration) -> Vec<String> {
    let targets = ["nginx", "caddy", "apache2", "httpd", "haproxy"];
    let mut found = HashSet::new();

    if let Some(out) = run_cmd_capture("ps", &["-eo", "comm="], io_timeout).await {
        for line in out.lines() {
            let name = line
                .trim()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            for &t in &targets {
                if name == t {
                    found.insert(t.to_owned());
                }
            }
        }
    }

    let mut list: Vec<String> = found.into_iter().collect();
    list.sort();
    list
}

async fn detect_other_xrust_running(io_timeout: Duration) -> bool {
    let my_pid = std::process::id();
    let Some(out) = run_cmd_capture("ps", &["-eo", "pid=,comm="], io_timeout).await else {
        return false;
    };
    out.lines().any(|line| {
        let mut parts = line.split_whitespace();
        let Some(pid_str) = parts.next() else {
            return false;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            return false;
        };
        if pid == my_pid {
            return false;
        }
        let Some(comm) = parts.next() else {
            return false;
        };
        let name = comm.rsplit('/').next().unwrap_or(comm);
        name.eq_ignore_ascii_case("xrust")
    })
}

fn parse_ss_listening_lines(out: &str) -> Vec<TcpListenerEntry> {
    parse_ss_listening_lines_with_proto(out, "tcp")
}

fn parse_ss_listening_lines_with_proto(
    out: &str,
    proto_family: &'static str,
) -> Vec<TcpListenerEntry> {
    let mut entries = Vec::new();
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(local) = cols.get(3) else {
            continue;
        };
        let Some((raw_host, port_str)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let host_no_iface = raw_host
            .trim_matches(['[', ']'])
            .split('%')
            .next()
            .unwrap_or(raw_host);
        let listen = normalize_listen(host_no_iface);
        let proc_col = if cols.len() > 5 {
            cols[5..].join(" ")
        } else {
            String::new()
        };
        let lower_proc = proc_col.to_ascii_lowercase();
        let is_xrust = lower_proc.contains("\"xrust\"");
        entries.push(TcpListenerEntry {
            proto_family,
            listen,
            port,
            is_xrust,
        });
    }
    entries
}

fn parse_lsof_listening_lines(out: &str, proto_family: &'static str) -> Vec<TcpListenerEntry> {
    let expected_node = if proto_family == "udp" { "UDP" } else { "TCP" };
    let mut entries = Vec::new();
    for line in out.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(&cmd) = cols.first() else {
            continue;
        };
        let Some(node_idx) = cols
            .iter()
            .position(|c| c.eq_ignore_ascii_case(expected_node))
        else {
            continue;
        };
        let Some(&endpoint) = cols.get(node_idx + 1) else {
            continue;
        };
        if endpoint.contains("->") {
            continue;
        }
        let Some((raw_host, port_str)) = endpoint.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let host_no_iface = raw_host
            .trim_matches(['[', ']'])
            .split('%')
            .next()
            .unwrap_or(raw_host);
        let listen = normalize_listen(host_no_iface);
        let is_xrust = cmd.eq_ignore_ascii_case("xrust");
        entries.push(TcpListenerEntry {
            proto_family,
            listen,
            port,
            is_xrust,
        });
    }
    entries
}

async fn probe_port_occupied(inb: &InboundPortInfo, probe_timeout: Duration) -> bool {
    let Ok(ip) =
        crate::config::listen_ip(Some(inb.listen.as_str()), IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    else {
        return false;
    };
    let addr = SocketAddr::new(ip, inb.port);
    match inb.proto_family {
        "tcp" => match std::net::TcpListener::bind(addr) {
            Ok(listener) => {
                drop(listener);
                // On Unix, std::net::TcpListener::bind sets SO_REUSEADDR, so binding
                // 0.0.0.0/:: can succeed even when 127.0.0.1/[::1] already listens.
                if ip.is_unspecified() {
                    let loopbacks: &[IpAddr] = if ip.is_ipv6() {
                        &[
                            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                        ]
                    } else {
                        &[IpAddr::V4(Ipv4Addr::LOCALHOST)]
                    };
                    for &lb in loopbacks {
                        if matches!(
                            timeout(
                                probe_timeout,
                                TcpStream::connect(SocketAddr::new(lb, inb.port))
                            )
                            .await,
                            Ok(Ok(_))
                        ) {
                            return true;
                        }
                    }
                }
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => true,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if ip.is_loopback() || ip.is_unspecified() {
                    let target = if ip.is_unspecified() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        ip
                    };
                    matches!(
                        timeout(
                            probe_timeout,
                            TcpStream::connect(SocketAddr::new(target, inb.port))
                        )
                        .await,
                        Ok(Ok(_))
                    )
                } else {
                    false
                }
            }
            Err(_) => false,
        },
        "udp" => matches!(
            std::net::UdpSocket::bind(addr),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse
        ),
        _ => false,
    }
}

async fn detect_listening_ports(
    inbounds: &[InboundPortInfo],
    io_timeout: Duration,
) -> Vec<TcpListenerEntry> {
    if inbounds.is_empty() {
        return Vec::new();
    }
    let need_tcp = inbounds.iter().any(|i| i.proto_family == "tcp");
    let need_udp = inbounds.iter().any(|i| i.proto_family == "udp");

    let (ss_tcp, ss_udp) = tokio::join!(
        async {
            if !need_tcp {
                return None;
            }
            match run_cmd_capture("ss", &["-tlnpH"], io_timeout).await {
                Some(s) if !s.trim().is_empty() => Some(s),
                _ => run_cmd_capture("ss", &["-tlnH"], io_timeout).await,
            }
        },
        async {
            if !need_udp {
                return None;
            }
            match run_cmd_capture("ss", &["-ulnpH"], io_timeout).await {
                Some(s) if !s.trim().is_empty() => Some(s),
                _ => run_cmd_capture("ss", &["-ulnH"], io_timeout).await,
            }
        }
    );

    let ss_available = ss_tcp.is_some() || ss_udp.is_some();
    let mut entries = Vec::new();
    if let Some(s) = ss_tcp {
        entries.extend(parse_ss_listening_lines_with_proto(&s, "tcp"));
    }
    if let Some(s) = ss_udp {
        entries.extend(parse_ss_listening_lines_with_proto(&s, "udp"));
    }

    if !ss_available {
        let (lsof_tcp, lsof_udp) = tokio::join!(
            async {
                if !need_tcp {
                    return None;
                }
                run_cmd_capture("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN"], io_timeout).await
            },
            async {
                if !need_udp {
                    return None;
                }
                run_cmd_capture("lsof", &["-nP", "-iUDP"], io_timeout).await
            }
        );
        if let Some(s) = lsof_tcp {
            entries.extend(parse_lsof_listening_lines(&s, "tcp"));
        }
        if let Some(s) = lsof_udp {
            entries.extend(parse_lsof_listening_lines(&s, "udp"));
        }

        // Fallback active bind/connect probe for configured inbound ports not yet matched
        // by lsof (e.g. minimal containers without ss/lsof, or sockets owned by another UID).
        // Skip fallback when another xrust daemon is running so we never falsely flag xrust itself.
        let mut unmatched: Vec<&InboundPortInfo> = Vec::new();
        let mut seen: HashSet<(&'static str, String, u16)> = HashSet::new();
        for inb in inbounds {
            let norm = normalize_listen(&inb.listen);
            if !seen.insert((inb.proto_family, norm, inb.port)) {
                continue;
            }
            let already_seen = entries.iter().any(|l| {
                l.proto_family == inb.proto_family
                    && l.port == inb.port
                    && listens_overlap(&inb.listen, &l.listen)
            });
            if !already_seen {
                unmatched.push(inb);
                if unmatched.len() >= 64 {
                    break;
                }
            }
        }
        if !unmatched.is_empty() && !detect_other_xrust_running(io_timeout).await {
            let probe_timeout = io_timeout.min(Duration::from_millis(200));
            let futs = unmatched.into_iter().map(|inb| async move {
                let occupied = probe_port_occupied(inb, probe_timeout).await;
                (inb, occupied)
            });
            for (inb, occupied) in join_all(futs).await {
                if occupied {
                    entries.push(TcpListenerEntry {
                        proto_family: inb.proto_family,
                        listen: normalize_listen(&inb.listen),
                        port: inb.port,
                        is_xrust: false,
                    });
                }
            }
        }
    }

    entries
}

async fn run_cmd_capture(program: &str, args: &[&str], io_timeout: Duration) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).kill_on_drop(true);
    let output = timeout(io_timeout, cmd.output()).await.ok()?.ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() || !stdout.is_empty() {
        Some(stdout)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// xrust probe <host:port>
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub target: String,
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub timeout_secs: u64,
    pub json: bool,
    pub lang: Lang,
}

pub fn parse_probe_args(args: &[String]) -> Result<ProbeOptions> {
    let mut target: Option<String> = None;
    let mut sni: Option<String> = None;
    let mut alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut timeout_secs = 5u64;
    let mut json = false;
    let mut lang = Lang::from_i18n();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" | "help" => {
                println!("{}", probe_help());
                std::process::exit(0);
            }
            "--sni" | "-sni" => {
                i += 1;
                sni = Some(args.get(i).context("missing value for --sni")?.clone());
            }
            "--alpn" | "-alpn" => {
                i += 1;
                let val = args.get(i).context("missing value for --alpn")?;
                alpn = val
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.as_bytes().to_vec())
                    .collect();
            }
            "--timeout" | "-timeout" => {
                i += 1;
                let val = args.get(i).context("missing value for --timeout")?;
                timeout_secs = val.parse().context("invalid --timeout value")?;
            }
            "--json" | "-json" => json = true,
            "--lang" | "-lang" => {
                i += 1;
                let val = args.get(i).context("missing value for --lang")?;
                lang = Lang::parse(val)?;
            }
            _ => {
                if let Some(val) = arg
                    .strip_prefix("--sni=")
                    .or_else(|| arg.strip_prefix("-sni="))
                {
                    sni = Some(val.to_owned());
                } else if let Some(val) = arg
                    .strip_prefix("--alpn=")
                    .or_else(|| arg.strip_prefix("-alpn="))
                {
                    alpn = val
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(|s| s.as_bytes().to_vec())
                        .collect();
                } else if let Some(val) = arg
                    .strip_prefix("--lang=")
                    .or_else(|| arg.strip_prefix("-lang="))
                {
                    lang = Lang::parse(val)?;
                } else if let Some(val) = arg
                    .strip_prefix("--timeout=")
                    .or_else(|| arg.strip_prefix("-timeout="))
                {
                    timeout_secs = val.parse().context("invalid --timeout value")?;
                } else if arg.starts_with('-') {
                    bail!("unsupported probe argument: {arg}");
                } else if target.is_none() {
                    target = Some(arg.to_owned());
                } else {
                    bail!("unexpected probe argument: {arg}");
                }
            }
        }
        i += 1;
    }

    let target = target.context("missing <host:port> argument for probe")?;
    Ok(ProbeOptions {
        target,
        sni,
        alpn,
        timeout_secs: timeout_secs.max(1),
        json,
        lang,
    })
}

pub async fn run_probe(args: &[String]) -> Result<()> {
    let opts = parse_probe_args(args)?;
    let report = execute_probe(&opts).await;
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", format_probe_text(&report, opts.lang));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    pub target: String,
    pub resolved_addrs: Vec<String>,
    pub dns_ms: Option<u128>,
    pub tcp_ms: Option<u128>,
    pub tls_ms: Option<u128>,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub kx_group: Option<String>,
    pub is_pq_kx: bool,
    pub alpn: Option<String>,
    pub reality_suitable: bool,
    pub findings: Vec<Finding>,
}

pub async fn execute_probe(opts: &ProbeOptions) -> ProbeReport {
    let (host, port) = split_host_port(&opts.target, 443);
    let addr_str = format_host_port(&host, port);
    let io_timeout = Duration::from_secs(opts.timeout_secs);

    let mut report = ProbeReport {
        target: addr_str.clone(),
        resolved_addrs: Vec::new(),
        dns_ms: None,
        tcp_ms: None,
        tls_ms: None,
        tls_version: None,
        cipher_suite: None,
        kx_group: None,
        is_pq_kx: false,
        alpn: None,
        reality_suitable: false,
        findings: Vec::new(),
    };

    // 1. DNS
    let t_dns = Instant::now();
    let addrs: Vec<SocketAddr> = match timeout(io_timeout, tokio::net::lookup_host(&addr_str)).await
    {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(e)) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.dns_failed".to_owned(),
                message: format!(
                    "{}: {addr_str} ({e})",
                    opts.lang
                        .pick("DNS resolution failed", "ошибка DNS-разрешения")
                ),
            });
            return report;
        }
        Err(_) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.dns_timeout".to_owned(),
                message: format!(
                    "{}: {addr_str}",
                    opts.lang
                        .pick("DNS resolution timed out", "таймаут DNS-разрешения")
                ),
            });
            return report;
        }
    };
    let dns_ms = t_dns.elapsed().as_millis();
    report.dns_ms = Some(dns_ms);
    report.resolved_addrs = addrs.iter().map(ToString::to_string).collect();
    let Some(&connect_addr) = addrs.first() else {
        report.findings.push(Finding {
            severity: Severity::Error,
            category: "probe".to_owned(),
            code: "probe.dns_empty".to_owned(),
            message: format!(
                "{}: {addr_str}",
                opts.lang
                    .pick("DNS returned no addresses", "DNS не вернул адресов")
            ),
        });
        return report;
    };
    report.findings.push(Finding {
        severity: Severity::Info,
        category: "probe".to_owned(),
        code: "probe.dns_ok".to_owned(),
        message: format!("dns={connect_addr} count={} rtt={dns_ms}ms", addrs.len()),
    });

    // 2. TCP connect RTT
    let t_tcp = Instant::now();
    match timeout(io_timeout, TcpStream::connect(connect_addr)).await {
        Ok(Ok(_)) => {
            let tcp_ms = t_tcp.elapsed().as_millis();
            report.tcp_ms = Some(tcp_ms);
            report.findings.push(Finding {
                severity: Severity::Info,
                category: "probe".to_owned(),
                code: "probe.tcp_ok".to_owned(),
                message: format!("tcp={connect_addr} rtt={tcp_ms}ms"),
            });
            if tcp_ms > REALITY_LATENCY_WARN_MS {
                report.findings.push(Finding {
                    severity: Severity::Warning,
                    category: "probe".to_owned(),
                    code: "probe.tcp_high_latency".to_owned(),
                    message: format!(
                        "{}: {tcp_ms}ms > {REALITY_LATENCY_WARN_MS}ms",
                        opts.lang.pick("high TCP latency", "высокая задержка TCP")
                    ),
                });
            }
        }
        Ok(Err(e)) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.tcp_failed".to_owned(),
                message: format!(
                    "{}: {connect_addr} ({e})",
                    opts.lang
                        .pick("TCP connect failed", "ошибка подключения TCP")
                ),
            });
            return report;
        }
        Err(_) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.tcp_timeout".to_owned(),
                message: format!(
                    "{}: {connect_addr}",
                    opts.lang
                        .pick("TCP connect timed out", "таймаут подключения TCP")
                ),
            });
            return report;
        }
    }

    // 3. TLS handshake
    let sni_owned = opts
        .sni
        .clone()
        .or_else(|| (host.parse::<IpAddr>().is_err()).then_some(host.clone()));
    let t_tls = Instant::now();
    match run_single_ping(
        connect_addr,
        sni_owned.as_deref(),
        &opts.alpn,
        None,
        io_timeout,
    )
    .await
    {
        Ok(outcome) => {
            let tls_ms = t_tls.elapsed().as_millis();
            report.tls_ms = Some(tls_ms);
            report.tls_version = Some(outcome.tls_version.clone());
            report.cipher_suite = Some(outcome.cipher_suite.clone());
            report.kx_group = Some(outcome.kx_group.clone());
            report.is_pq_kx = outcome.is_pq_kx;
            report.alpn = Some(outcome.alpn.clone());
            report.reality_suitable = outcome.is_tls13 && outcome.alpn == "h2";

            report.findings.push(Finding {
                severity: Severity::Info,
                category: "probe".to_owned(),
                code: "probe.tls_ok".to_owned(),
                message: format!(
                    "tls={} cipher={} kx={} alpn={} rtt={tls_ms}ms",
                    outcome.tls_version, outcome.cipher_suite, outcome.kx_group, outcome.alpn
                ),
            });
            if !outcome.is_tls13 {
                report.findings.push(Finding {
                    severity: Severity::Error,
                    category: "probe".to_owned(),
                    code: "probe.no_tls13".to_owned(),
                    message: opts
                        .lang
                        .pick("TLS 1.3 not negotiated", "TLS 1.3 не согласован")
                        .to_owned(),
                });
            }
            if outcome.alpn != "h2" {
                report.findings.push(Finding {
                    severity: Severity::Warning,
                    category: "probe".to_owned(),
                    code: "probe.no_h2".to_owned(),
                    message: format!(
                        "{} (alpn={})",
                        opts.lang
                            .pick("HTTP/2 (h2) not negotiated", "HTTP/2 (h2) не согласован"),
                        outcome.alpn
                    ),
                });
            }
            if !outcome.is_pq_kx {
                report.findings.push(Finding {
                    severity: Severity::Info,
                    category: "probe".to_owned(),
                    code: "probe.no_pq_kx".to_owned(),
                    message: format!(
                        "{} (kx={})",
                        opts.lang.pick(
                            "post-quantum KX (X25519MLKEM768) not negotiated",
                            "постквантовый KX (X25519MLKEM768) не согласован"
                        ),
                        outcome.kx_group
                    ),
                });
            }
        }
        Err(e) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.tls_failed".to_owned(),
                message: format!(
                    "{}: {e}",
                    opts.lang
                        .pick("TLS handshake failed", "ошибка TLS-рукопожатия")
                ),
            });
        }
    }

    report
}

fn format_probe_text(report: &ProbeReport, lang: Lang) -> String {
    let mut out = String::new();
    for f in &report.findings {
        let _ = writeln!(
            &mut out,
            "{} [probe] {}: {}",
            f.severity.tag(),
            f.code,
            f.message
        );
    }
    let verdict = if report.reality_suitable {
        lang.pick("reality_suitable=true", "reality_suitable=true")
    } else {
        lang.pick("reality_suitable=false", "reality_suitable=false")
    };
    let _ = writeln!(
        &mut out,
        "[Info] [probe] target={} {verdict}",
        report.target
    );
    out
}

fn split_host_port(input: &str, default_port: u16) -> (String, u16) {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_owned(), port);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host.to_owned(), port);
            }
        }
    }
    (trimmed.to_owned(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn has_cyrillic(s: &str) -> bool {
        s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    }

    #[test]
    fn doctor_config_detects_port_conflict_weak_cipher_clash_api_and_vless_warnings() {
        let cfg = json!({
            "inbounds": [
                {
                    "tag": "vless-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001"}]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "dest": "example.com:443",
                            "privateKey": "",
                            "shortIds": [],
                            "maxTimeDiff": 300000
                        }
                    }
                },
                {
                    "tag": "ss-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "rc4-md5",
                        "password": "secret"
                    }
                }
            ],
            "experimental": {
                "clash_api": {
                    "external_controller": "0.0.0.0:9090"
                }
            },
            "policy": {
                "levels": {
                    "0": {
                        "handshake": 0,
                        "connIdle": 10,
                        "uplinkOnly": 120
                    }
                }
            }
        });

        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);

        let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains("config.port_conflict"), "{codes:?}");
        assert!(codes.contains("config.vless_missing_vision"), "{codes:?}");
        assert!(codes.contains("config.vless_missing_sniffing"), "{codes:?}");
        assert!(
            codes.contains("config.reality_missing_private_key"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.reality_empty_short_ids"),
            "{codes:?}"
        );
        assert!(codes.contains("config.reality_max_time_diff"), "{codes:?}");
        assert!(codes.contains("config.ss_weak_cipher"), "{codes:?}");
        assert!(
            codes.contains("config.clash_api_unauthenticated"),
            "{codes:?}"
        );
        assert!(codes.contains("config.timeout_handshake"), "{codes:?}");
        assert!(codes.contains("config.timeout_conn_idle"), "{codes:?}");
        assert!(codes.contains("config.timeout_half_close"), "{codes:?}");

        let text = report.format_text(Lang::En);
        assert!(
            !has_cyrillic(&text),
            "English output must not contain Cyrillic: {text}"
        );
        assert!(text.contains("[Error]"));
        assert!(text.contains("[Warning]"));
        assert!(text.contains("[Info]"));
    }

    #[test]
    fn doctor_firewall_warns_when_none_active() {
        let mut report = DoctorReport::new();
        evaluate_firewall(&FirewallState::default(), false, Lang::En, &mut report);
        assert_eq!(report.warnings, 1);
        assert_eq!(report.findings[0].severity, Severity::Warning);
        assert_eq!(report.findings[0].code, "firewall.none_active");

        let mut container_report = DoctorReport::new();
        evaluate_firewall(
            &FirewallState::default(),
            true,
            Lang::En,
            &mut container_report,
        );
        assert_eq!(container_report.warnings, 0);
        assert_eq!(container_report.findings[0].severity, Severity::Info);
        assert_eq!(
            container_report.findings[0].code,
            "firewall.container_skipped"
        );

        let mut active_report = DoctorReport::new();
        evaluate_firewall(
            &FirewallState {
                ufw_active: true,
                ..Default::default()
            },
            false,
            Lang::En,
            &mut active_report,
        );
        assert_eq!(active_report.warnings, 0);
        assert_eq!(active_report.findings[0].severity, Severity::Info);
    }

    #[test]
    fn doctor_sysctl_and_fd_limit_evaluation() {
        let snap = SysctlSnapshot {
            tcp_congestion_control: Some("cubic".to_owned()),
            default_qdisc: Some("pfifo_fast".to_owned()),
            rmem_max: Some(212_992),
            wmem_max: Some(212_992),
            tcp_fastopen: Some(0),
            ip_forward: Some(0),
            somaxconn: Some(128),
        };
        let mut report = DoctorReport::new();
        evaluate_sysctl(&snap, true, Lang::En, &mut report);
        let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains("system.tcp_congestion_control"));
        assert!(codes.contains("system.rmem_max"));
        assert!(codes.contains("system.wmem_max"));
        assert!(codes.contains("system.tcp_fastopen"));
        assert!(codes.contains("system.ip_forward_disabled"));
        assert!(codes.contains("system.somaxconn"));
        assert_eq!(report.errors, 1);

        let mut fd_err = DoctorReport::new();
        evaluate_fd_limit(1024, 4096, Lang::En, &mut fd_err);
        assert_eq!(fd_err.errors, 1);

        let mut fd_warn = DoctorReport::new();
        evaluate_fd_limit(8192, 65536, Lang::En, &mut fd_warn);
        assert_eq!(fd_warn.warnings, 1);

        let mut fd_ok = DoctorReport::new();
        evaluate_fd_limit(65536, 1_048_576, Lang::En, &mut fd_ok);
        assert_eq!(fd_ok.infos, 1);
    }

    #[test]
    fn doctor_ru_lang_and_json_output() {
        let mut report = DoctorReport::new();
        evaluate_firewall(&FirewallState::default(), false, Lang::Ru, &mut report);
        let ru_text = report.format_text(Lang::Ru);
        assert!(ru_text.contains("[Warning] [doctor/firewall] firewall.none_active:"));
        assert!(has_cyrillic(&ru_text));

        let json_str = report.format_json().unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["warnings"], 1);
        assert_eq!(parsed["findings"][0]["code"], "firewall.none_active");
    }

    #[test]
    fn doctor_split_host_port_and_loopback() {
        assert_eq!(
            split_host_port("example.com", 443),
            ("example.com".to_owned(), 443)
        );
        assert_eq!(
            split_host_port("example.com:8443", 443),
            ("example.com".to_owned(), 8443)
        );
        assert_eq!(split_host_port("[::1]:443", 443), ("::1".to_owned(), 443));
        assert!(is_loopback_addr("::1"));
        assert!(is_loopback_addr("[::1]"));
        assert!(is_loopback_addr("[::1]:443"));
        assert!(is_loopback_addr("[::1]:9090"));
        assert!(is_loopback_addr("127.0.0.1"));
        assert!(is_loopback_addr("127.0.0.1:443"));
        assert!(is_loopback_addr("127.0.0.1:9090"));
        assert!(is_loopback_addr("localhost"));
        assert!(is_loopback_addr("localhost:443"));
        assert!(is_loopback_addr("LOCALHOST:9090"));
        assert!(!is_loopback_addr("0.0.0.0"));
        assert!(!is_loopback_addr("0.0.0.0:9090"));
        assert!(!is_loopback_addr("::"));
        assert!(!is_loopback_addr("[::]:443"));
    }

    #[test]
    fn doctor_symmetric_wildcard_port_conflict() {
        // Specific listen before wildcard must be detected just like wildcard before specific.
        let cfg_specific_first = json!({
            "inbounds": [
                {
                    "tag": "local-in",
                    "listen": "127.0.0.1",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "wild-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "trojan"
                }
            ]
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg_specific_first, Lang::En, &mut meta, &mut report);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "config.port_conflict"),
            "expected symmetric wildcard port conflict, got: {:?}",
            report.findings
        );

        let cfg_wild_first = json!({
            "inbounds": [
                {
                    "tag": "wild-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "trojan"
                },
                {
                    "tag": "local-in",
                    "listen": "127.0.0.1",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                }
            ]
        });
        let mut meta2 = ConfigMeta::default();
        let mut report2 = DoctorReport::new();
        analyze_config_value(&cfg_wild_first, Lang::En, &mut meta2, &mut report2);
        assert!(
            report2
                .findings
                .iter()
                .any(|f| f.code == "config.port_conflict"),
            "expected wildcard-first port conflict, got: {:?}",
            report2.findings
        );

        // IPv6 loopback followed by IPv6 wildcard (:: normalizes to 0.0.0.0)
        let cfg_v6_symmetric = json!({
            "inbounds": [
                {
                    "tag": "v6-local",
                    "listen": "::1",
                    "port": 8443,
                    "protocol": "trojan"
                },
                {
                    "tag": "v6-wild",
                    "listen": "::",
                    "port": 8443,
                    "protocol": "trojan"
                }
            ]
        });
        let mut meta3 = ConfigMeta::default();
        let mut report3 = DoctorReport::new();
        analyze_config_value(&cfg_v6_symmetric, Lang::En, &mut meta3, &mut report3);
        assert!(
            report3
                .findings
                .iter()
                .any(|f| f.code == "config.port_conflict"),
            "expected IPv6 symmetric wildcard conflict, got: {:?}",
            report3.findings
        );
    }

    #[test]
    fn doctor_udp_protocol_family_classification() {
        // TCP 443 + MASQUE/TUIC5/ShadowQUIC UDP 443 should NOT conflict with TCP.
        for udp_proto in ["masque", "tuic5", "shadowquic"] {
            let cfg_ok = json!({
                "inbounds": [
                    {
                        "tag": "tcp-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": "trojan"
                    },
                    {
                        "tag": "udp-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": udp_proto
                    }
                ]
            });
            let mut meta = ConfigMeta::default();
            let mut report = DoctorReport::new();
            analyze_config_value(&cfg_ok, Lang::En, &mut meta, &mut report);
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.port_conflict"),
                "TCP 443 + {udp_proto} UDP 443 must not conflict, got: {:?}",
                report.findings
            );
        }

        // Hysteria2 UDP 443 + MASQUE/TUIC5/ShadowQUIC UDP 443 MUST conflict.
        for udp_proto in ["masque", "tuic5", "shadowquic"] {
            let cfg_conflict = json!({
                "inbounds": [
                    {
                        "tag": "hy2-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": "hysteria2"
                    },
                    {
                        "tag": "udp-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": udp_proto
                    }
                ]
            });
            let mut meta = ConfigMeta::default();
            let mut report = DoctorReport::new();
            analyze_config_value(&cfg_conflict, Lang::En, &mut meta, &mut report);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.port_conflict"),
                "hysteria2 UDP 443 + {udp_proto} UDP 443 must conflict, got: {:?}",
                report.findings
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_run_cmd_capture_enforces_timeout() {
        let start = Instant::now();
        let out = run_cmd_capture("sleep", &["10"], Duration::from_millis(100)).await;
        assert!(out.is_none());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "run_cmd_capture did not respect timeout: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn doctor_offline_runs_cleanly_without_config() {
        let opts = DoctorOptions {
            config_path: None,
            json: false,
            lang: Lang::En,
            offline: true,
            timeout_secs: 2,
        };
        let report = execute_doctor(&opts).await;
        let text = report.format_text(Lang::En);
        assert!(!has_cyrillic(&text));
        assert!(text.contains("[Info] [doctor] summary:"));
    }

    #[test]
    fn evaluate_ktls_reports_available_and_unavailable() {
        let mut r_ok = DoctorReport::new();
        evaluate_ktls(true, false, Lang::En, &mut r_ok);
        assert!(
            r_ok.findings
                .iter()
                .any(|f| f.code == "system.ktls_available")
        );

        let mut r_no = DoctorReport::new();
        evaluate_ktls(false, false, Lang::En, &mut r_no);
        assert!(
            r_no.findings
                .iter()
                .any(|f| f.code == "system.ktls_unavailable")
        );
    }

    #[test]
    fn evaluate_io_uring_checks_disabled_and_kernel_version() {
        assert_eq!(parse_kernel_major_minor("6.8.0-45-generic"), Some((6, 8)));
        assert_eq!(parse_kernel_major_minor("5.4.12-lts"), Some((5, 4)));

        let mut r_ok = DoctorReport::new();
        evaluate_io_uring(Some("6.6.12"), Some(0), Lang::En, &mut r_ok);
        assert!(
            r_ok.findings
                .iter()
                .any(|f| f.code == "system.io_uring_available")
        );

        let mut r_dis = DoctorReport::new();
        evaluate_io_uring(Some("6.6.12"), Some(2), Lang::En, &mut r_dis);
        assert!(
            r_dis
                .findings
                .iter()
                .any(|f| f.code == "system.io_uring_disabled")
        );
        assert_eq!(r_dis.warnings, 1);

        let mut r_old = DoctorReport::new();
        evaluate_io_uring(Some("5.4.0"), Some(0), Lang::En, &mut r_old);
        assert!(
            r_old
                .findings
                .iter()
                .any(|f| f.code == "system.io_uring_old_kernel")
        );
        assert_eq!(r_old.warnings, 1);
    }

    #[test]
    fn evaluate_mtu_pmtu_warns_on_low_mtu_and_disabled_pmtu() {
        let mut r_warn = DoctorReport::new();
        let ifaces = vec![("eth0".to_owned(), 1500), ("ppp0".to_owned(), 1380)];
        evaluate_mtu_pmtu(&ifaces, Some(1), Lang::En, &mut r_warn);
        assert!(r_warn.findings.iter().any(|f| f.code == "system.mtu_low"));
        assert!(
            r_warn
                .findings
                .iter()
                .any(|f| f.code == "system.pmtu_disc_disabled")
        );
        assert_eq!(r_warn.warnings, 2);

        let mut r_ok = DoctorReport::new();
        let ok_ifaces = vec![("eth0".to_owned(), 1500)];
        evaluate_mtu_pmtu(&ok_ifaces, Some(0), Lang::En, &mut r_ok);
        assert!(r_ok.findings.iter().any(|f| f.code == "system.mtu_ok"));
        assert_eq!(r_ok.warnings, 0);
    }

    #[test]
    fn evaluate_container_env_and_signals() {
        assert!(detect_container_from_signals(true, false, None));
        assert!(detect_container_from_signals(false, true, None));
        assert!(detect_container_from_signals(
            false,
            false,
            Some("0::/system.slice/docker-abc.scope")
        ));
        assert!(detect_container_from_signals(
            false,
            false,
            Some("12:pids:/kubepods/burstable/pod123")
        ));
        assert!(detect_container_from_signals(
            false,
            false,
            Some("0::/lxc.payload.ct1")
        ));
        assert!(!detect_container_from_signals(
            false,
            false,
            Some("0::/init.scope")
        ));
        assert!(!detect_container_from_signals(false, false, None));

        let mut r_host = DoctorReport::new();
        evaluate_container_env(false, Lang::En, &mut r_host);
        assert!(r_host.findings.is_empty());

        let mut r_cont = DoctorReport::new();
        evaluate_container_env(true, Lang::En, &mut r_cont);
        assert_eq!(r_cont.infos, 1);
        assert_eq!(r_cont.findings[0].code, "system.container_env");
        assert!(!has_cyrillic(&r_cont.findings[0].message));

        let mut r_cont_ru = DoctorReport::new();
        evaluate_container_env(true, Lang::Ru, &mut r_cont_ru);
        assert_eq!(r_cont_ru.infos, 1);
        assert!(has_cyrillic(&r_cont_ru.findings[0].message));
    }

    #[test]
    fn evaluate_outbound_ports_unrestricted_rf_only_and_offline() {
        // 1. All open, unrestricted
        let unrestricted = OutboundPortMatrix {
            ports: vec![
                PortProbeResult {
                    port: 443,
                    label: "HTTPS",
                    is_uncommon: false,
                    reachable_targets: vec!["cloudflare.com".into(), "ya.ru".into()],
                    total_targets: 6,
                },
                PortProbeResult {
                    port: 8443,
                    label: "alt HTTPS",
                    is_uncommon: true,
                    reachable_targets: vec!["1.1.1.1".into()],
                    total_targets: 3,
                },
            ],
            rf_443_reachable: true,
            global_443_reachable: true,
        };
        let mut r_open = DoctorReport::new();
        evaluate_outbound_ports(&unrestricted, Lang::En, &mut r_open);
        assert_eq!(r_open.errors, 0);
        assert_eq!(r_open.warnings, 0);
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.port_443_open")
        );
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.port_8443_open")
        );
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.egress_uncommon_open")
        );
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.reachability_unrestricted")
        );

        // 2. RF-only + uncommon ports blocked by egress firewall
        let rf_only = OutboundPortMatrix {
            ports: vec![
                PortProbeResult {
                    port: 443,
                    label: "HTTPS",
                    is_uncommon: false,
                    reachable_targets: vec!["ya.ru".into()],
                    total_targets: 6,
                },
                PortProbeResult {
                    port: 2053,
                    label: "CF alt TLS",
                    is_uncommon: true,
                    reachable_targets: vec![],
                    total_targets: 3,
                },
            ],
            rf_443_reachable: true,
            global_443_reachable: false,
        };
        let mut r_rf = DoctorReport::new();
        evaluate_outbound_ports(&rf_only, Lang::Ru, &mut r_rf);
        assert_eq!(r_rf.errors, 0);
        assert_eq!(r_rf.warnings, 3); // port 2053 blocked + egress_uncommon_blocked + rf_only
        assert!(
            r_rf.findings
                .iter()
                .any(|f| f.code == "network.port_2053_blocked" && f.severity == Severity::Warning)
        );
        assert!(r_rf.findings.iter().any(|f| {
            f.code == "network.egress_uncommon_blocked" && f.severity == Severity::Warning
        }));
        assert!(
            r_rf.findings.iter().any(
                |f| f.code == "network.reachability_rf_only" && f.severity == Severity::Warning
            )
        );
        assert!(has_cyrillic(&r_rf.format_text(Lang::Ru)));

        // 3. Offline (nothing reachable)
        let offline = OutboundPortMatrix {
            ports: vec![PortProbeResult {
                port: 443,
                label: "HTTPS",
                is_uncommon: false,
                reachable_targets: vec![],
                total_targets: 6,
            }],
            rf_443_reachable: false,
            global_443_reachable: false,
        };
        let mut r_off = DoctorReport::new();
        evaluate_outbound_ports(&offline, Lang::En, &mut r_off);
        assert_eq!(r_off.errors, 1);
        assert_eq!(r_off.warnings, 1);
        assert!(
            r_off
                .findings
                .iter()
                .any(|f| f.code == "network.reachability_offline" && f.severity == Severity::Error)
        );
    }

    #[test]
    fn doctor_api_clash_grpc_and_metrics_checks() {
        let cfg = json!({
            "inbounds": [
                {
                    "tag": "vless-9090",
                    "listen": "0.0.0.0",
                    "port": 9090,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "vless-9100",
                    "listen": "127.0.0.1",
                    "port": 9100,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                }
            ],
            "api": {
                "type": "both",
                "listen": "0.0.0.0:10085",
                "clash": {
                    "listen": "0.0.0.0:9090",
                    "secret": ""
                }
            },
            "metrics": {
                "listen": "127.0.0.1:9100"
            }
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);
        let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(
            codes.contains("config.clash_api_unauthenticated"),
            "{codes:?}"
        );
        assert!(codes.contains("config.grpc_api_remote_denied"), "{codes:?}");
        assert!(codes.contains("config.port_conflict"), "{codes:?}");
        let conflict_count = report
            .findings
            .iter()
            .filter(|f| f.code == "config.port_conflict")
            .count();
        assert_eq!(conflict_count, 2, "expected clash + metrics port conflicts");

        // allowRemote: true on non-loopback emits Warning (not Error)
        let cfg_remote_ok = json!({
            "api": {
                "type": "xray",
                "listen": "0.0.0.0:10085",
                "allowRemote": true
            }
        });
        let mut meta2 = ConfigMeta::default();
        let mut report2 = DoctorReport::new();
        analyze_config_value(&cfg_remote_ok, Lang::En, &mut meta2, &mut report2);
        assert!(report2.findings.iter().any(|f| {
            f.code == "config.grpc_api_unauthenticated" && f.severity == Severity::Warning
        }));
        assert!(
            !report2
                .findings
                .iter()
                .any(|f| f.code == "config.grpc_api_remote_denied")
        );
    }

    #[test]
    fn doctor_reality_static_checks_and_target_precedence() {
        let valid_key = URL_SAFE_NO_PAD.encode([7u8; 32]);
        // 1. target overrides dest; numeric port, UDS, abstract, IPv6 accepted cleanly.
        let cfg_good = json!({
            "inbounds": [
                {
                    "tag": "r-num",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": 8443,
                            "dest": "invalid-ignored",
                            "privateKey": valid_key,
                            "serverNames": ["example.com"],
                            "shortIds": ["", "0123abcd"],
                            "xver": 2,
                            "maxTimeDiff": 60000
                        }
                    }
                },
                {
                    "tag": "r-uds",
                    "listen": "0.0.0.0",
                    "port": 8444,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "clients": [{"id": "00000000-0000-0000-0000-000000000002", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": "/dev/shm/nginx.sock",
                            "privateKey": valid_key,
                            "serverNames": ["example.com"],
                            "shortIds": ["abcd"]
                        }
                    }
                },
                {
                    "tag": "r-abs",
                    "listen": "0.0.0.0",
                    "port": 8445,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "clients": [{"id": "00000000-0000-0000-0000-000000000003", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": "@nginx",
                            "privateKey": valid_key,
                            "serverNames": ["example.com"],
                            "shortIds": ["abcd"]
                        }
                    }
                }
            ]
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg_good, Lang::En, &mut meta, &mut report);
        assert_eq!(report.errors, 0, "unexpected errors: {:?}", report.findings);
        assert_eq!(meta.reality_targets.len(), 3);
        assert!(matches!(
            meta.reality_targets[0].target,
            RealityTarget::Address(sa) if sa == "127.0.0.1:8443".parse::<SocketAddr>().unwrap()
        ));
        assert_eq!(
            meta.reality_targets[0].sni_hint.as_deref(),
            Some("example.com")
        );
        assert_eq!(meta.reality_targets[0].xver, 2);
        assert!(matches!(
            meta.reality_targets[1].target,
            RealityTarget::Unix(_)
        ));
        assert!(matches!(
            meta.reality_targets[2].target,
            RealityTarget::AbstractUnix(_)
        ));

        // 2. All static REALITY violations
        let cfg_bad = json!({
            "inbounds": [
                {
                    "tag": "r-bad",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": "127.0.0.1:443",
                            "privateKey": "not-32-bytes",
                            "serverNames": [],
                            "shortIds": ["abc"],
                            "xver": 3,
                            "maxTimeDiff": 0,
                            "mldsa65Seed": "not-32-bytes",
                            "minClientVer": "26.0.0",
                            "maxClientVer": "25.0.0"
                        }
                    }
                }
            ]
        });
        let mut meta_bad = ConfigMeta::default();
        let mut report_bad = DoctorReport::new();
        analyze_config_value(&cfg_bad, Lang::En, &mut meta_bad, &mut report_bad);
        let codes: HashSet<&str> = report_bad
            .findings
            .iter()
            .map(|f| f.code.as_str())
            .collect();
        assert!(
            codes.contains("config.reality_invalid_private_key"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.reality_empty_server_names"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.reality_invalid_short_id"),
            "{codes:?}"
        );
        assert!(codes.contains("config.reality_invalid_xver"), "{codes:?}");
        assert!(codes.contains("config.reality_self_loop"), "{codes:?}");
        assert!(
            codes.contains("config.reality_zero_max_time_diff"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.reality_mldsa65_same_as_private_key"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.reality_invalid_version_range"),
            "{codes:?}"
        );
        assert_eq!(format_host_port("::1", 8443), "[::1]:8443");
        assert_eq!(format_host_port("example.com", 443), "example.com:443");
    }

    #[tokio::test]
    async fn doctor_reality_selfsteal_probe_sni_and_xver() {
        use rcgen::{CertificateParams, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256};
        use rustls::ServerConfig;
        use rustls::crypto::Identity;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let kp = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let params = CertificateParams::new(vec!["selfsteal.test".to_owned()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(kp.serialize_der()).unwrap();

        let provider = Arc::new(crate::config::tls_provider("1.3", "1.3").unwrap());
        let mut server_cfg = ServerConfig::builder(provider)
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![cert_der]).unwrap()),
                key_der,
            )
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".as_slice().into()];
        server_cfg.send_tls13_tickets = rustls::server::Tls13Tickets { default: 0, max: 0 };
        let server_cfg = Arc::new(server_cfg);

        for xver in [0u8, 1u8, 2u8] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cfg_clone = Arc::clone(&server_cfg);
            let server_task = tokio::spawn(async move {
                let (mut sock, peer) = listener.accept().await.unwrap();
                let local = sock.local_addr().unwrap();
                if xver == 1 || xver == 2 {
                    let (src, dst) = crate::proxy_protocol::addresses_tcp(&mut sock, peer, local)
                        .await
                        .expect("valid PROXY header expected");
                    assert_eq!(dst, addr);
                    assert!(src.ip().is_loopback());
                }
                let tls = TlsStream::accept(sock, cfg_clone, Vec::new())
                    .await
                    .unwrap();
                assert_eq!(tls.server_name(), "selfsteal.test");
            });

            let spec = RealityProbeTarget {
                tag: format!("selfsteal-xver{xver}"),
                target: RealityTarget::Address(addr),
                display: addr.to_string(),
                sni_hint: Some("selfsteal.test".to_owned()),
                xver,
            };
            let mut report = DoctorReport::new();
            probe_reality_target(&spec, Duration::from_secs(3), Lang::En, &mut report).await;
            server_task.await.unwrap();
            assert_eq!(
                report.errors, 0,
                "xver={xver} probe failed: {:?}",
                report.findings
            );
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.reality_dest_ok"),
                "xver={xver}: {:?}",
                report.findings
            );
        }

        #[cfg(unix)]
        {
            let short_id = &uuid::Uuid::new_v4().simple().to_string()[..12];
            let sock_path = std::env::temp_dir().join(format!("xr-doc-{short_id}.sock"));
            let _ = std::fs::remove_file(&sock_path);
            let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
            let cfg_clone = Arc::clone(&server_cfg);
            let server_task = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let tls = TlsStream::accept(sock, cfg_clone, Vec::new())
                    .await
                    .unwrap();
                assert_eq!(tls.server_name(), "selfsteal.test");
            });
            let spec = RealityProbeTarget {
                tag: "selfsteal-uds".to_owned(),
                target: RealityTarget::Unix(sock_path.clone()),
                display: sock_path.display().to_string(),
                sni_hint: Some("selfsteal.test".to_owned()),
                xver: 0,
            };
            let mut report = DoctorReport::new();
            probe_reality_target(&spec, Duration::from_secs(3), Lang::En, &mut report).await;
            server_task.await.unwrap();
            let _ = std::fs::remove_file(&sock_path);
            assert_eq!(report.errors, 0, "UDS probe failed: {:?}", report.findings);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.reality_dest_ok")
            );
        }
    }

    #[test]
    fn doctor_port_specs_families_uds_and_web_occupancy() {
        // Array PortSpec, range > 64 overlap, localhost normalization, VLESS H3 UDP, SS UDP, UDS collision
        let cfg = json!({
            "inbounds": [
                {
                    "tag": "arr-range",
                    "listen": "localhost",
                    "port": [443, "10000-10200"],
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "overlap-high",
                    "listen": "127.0.0.1",
                    "port": 10150,
                    "protocol": "anytls",
                    "settings": { "port": 10150 }
                },
                {
                    "tag": "vless-h3",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "alpn": ["h3"],
                            "acme": { "enabled": true }
                        }
                    }
                },
                {
                    "tag": "ss-udp",
                    "listen": "0.0.0.0",
                    "port": 8388,
                    "protocol": "shadowsocks",
                    "settings": {
                        "network": "udp",
                        "method": "aes-256-gcm",
                        "password": "secret"
                    }
                },
                {
                    "tag": "tcp-8388",
                    "listen": "0.0.0.0",
                    "port": 8388,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "uds-1",
                    "listen": "/tmp/xrust-test.sock,0660",
                    "port": 0,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "uds-2",
                    "listen": "/tmp/xrust-test.sock",
                    "port": 0,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "tuic-in",
                    "protocol": "tuic",
                    "settings": {
                        "addresses": ["0.0.0.0:443"],
                        "certificates": []
                    }
                }
            ]
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);

        // overlap-high vs arr-range on 10150/tcp, and tuic-in vs vless-h3 on 443/udp
        let port_conflicts: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.code == "config.port_conflict")
            .map(|f| f.message.as_str())
            .collect();
        assert!(
            port_conflicts.iter().any(|m| m.contains("10150/tcp")),
            "{port_conflicts:?}"
        );
        assert!(
            port_conflicts.iter().any(|m| m.contains("443/udp")),
            "{port_conflicts:?}"
        );
        // ss-udp (UDP 8388) + tcp-8388 (TCP 8388) must NOT conflict
        assert!(
            !port_conflicts.iter().any(|m| m.contains("8388")),
            "{port_conflicts:?}"
        );
        // UDS collision detected, no port 0 TCP conflict
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "config.unix_socket_conflict"),
            "{:?}",
            report.findings
        );
        assert!(!port_conflicts.iter().any(|m| m.contains(":0/")));

        // Web-server occupancy: ignore UDP 443, ignore xrust itself, match IP overlap
        let ss_out = "\
LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:((\"xrust\",pid=100,fd=6))
LISTEN 0 4096 127.0.0.1:80 0.0.0.0:* users:((\"nginx\",pid=200,fd=7))
";
        let listeners = parse_ss_listening_lines(ss_out);
        assert_eq!(listeners.len(), 2);
        assert!(listeners[0].is_xrust);
        assert!(!listeners[1].is_xrust);

        let inbounds = vec![
            InboundPortInfo {
                listen: "0.0.0.0".into(),
                port: 443,
                proto_family: "tcp",
                protocol: "vless".into(),
            },
            InboundPortInfo {
                listen: "0.0.0.0".into(),
                port: 443,
                proto_family: "udp",
                protocol: "hysteria2".into(),
            },
            InboundPortInfo {
                listen: "10.0.0.1".into(),
                port: 80,
                proto_family: "tcp",
                protocol: "vless".into(),
            },
            InboundPortInfo {
                listen: "127.0.0.1".into(),
                port: 80,
                proto_family: "tcp",
                protocol: "vless".into(),
            },
        ];
        let mut web_report = DoctorReport::new();
        evaluate_web_server_occupancy(&inbounds, &listeners, Lang::En, &mut web_report);
        assert_eq!(
            web_report.warnings, 1,
            "only 127.0.0.1:80 TCP should warn: {:?}",
            web_report.findings
        );
        assert!(web_report.findings[0].message.contains("127.0.0.1:80"));
    }

    #[test]
    fn doctor_vless_decryption_vision_and_security_none() {
        let valid_decryption = format!(
            "mlkem768x25519plus.native.600s.{}",
            URL_SAFE_NO_PAD.encode([9u8; 32])
        );
        // 1. Valid decryption + no Vision + security: "none" on 0.0.0.0 -> NO missing_vision, NO plaintext_public
        let cfg_dec_ok = json!({
            "inbounds": [{
                "tag": "vless-enc",
                "listen": "0.0.0.0",
                "port": 443,
                "protocol": "vless",
                "sniffing": { "enabled": true },
                "settings": {
                    "decryption": valid_decryption,
                    "clients": [{"id": "00000000-0000-0000-0000-000000000001"}]
                },
                "streamSettings": { "network": "raw", "security": "none" }
            }]
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg_dec_ok, Lang::En, &mut meta, &mut report);
        assert_eq!(report.errors, 0, "{:?}", report.findings);
        assert_eq!(report.warnings, 0, "{:?}", report.findings);

        // 2. Active decryption + Vision + fallbacks + client.encryption -> errors
        let cfg_dec_conflict = json!({
            "inbounds": [{
                "tag": "vless-conflict",
                "listen": "0.0.0.0",
                "port": 443,
                "protocol": "vless",
                "sniffing": { "enabled": true },
                "settings": {
                    "decryption": valid_decryption,
                    "clientsDefaults": { "flow": "xtls-rprx-vision" },
                    "users": [{"id": "00000000-0000-0000-0000-000000000001", "encryption": "mlkem768x25519plus.native.0rtt.bad"}],
                    "fallbacks": [{"dest": 8080}]
                },
                "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "acme": { "enabled": true } } }
            }]
        });
        let mut meta2 = ConfigMeta::default();
        let mut report2 = DoctorReport::new();
        analyze_config_value(&cfg_dec_conflict, Lang::En, &mut meta2, &mut report2);
        let codes2: HashSet<&str> = report2.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(
            codes2.contains("config.vless_decryption_vision_conflict"),
            "{codes2:?}"
        );
        assert!(
            codes2.contains("config.vless_decryption_fallbacks_conflict"),
            "{codes2:?}"
        );
        assert!(
            codes2.contains("config.vless_inbound_client_encryption"),
            "{codes2:?}"
        );
        assert!(
            !codes2.contains("config.vless_missing_vision"),
            "{codes2:?}"
        );

        // 3. Inherited clientsDefaults.flow avoids false missing_vision; udp443 flow & bad decryption & public plaintext flagged
        let cfg_flows = json!({
            "inbounds": [
                {
                    "tag": "vless-defaults",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "clientsDefaults": { "flow": "xtls-rprx-vision" },
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001"}]
                    },
                    "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "acme": { "enabled": true } } }
                },
                {
                    "tag": "vless-bad-flow",
                    "listen": "0.0.0.0",
                    "port": 8443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "decryption": "invalid-decryption",
                        "clients": [{"id": "00000000-0000-0000-0000-000000000002", "flow": "xtls-rprx-vision-udp443"}]
                    },
                    "streamSettings": { "network": "tcp", "security": "none" }
                },
                {
                    "tag": "vless-plain",
                    "listen": "0.0.0.0",
                    "port": 8444,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": { "decryption": "none", "clients": [] },
                    "streamSettings": { "method": "ws", "network": "tcp", "security": "none" }
                }
            ]
        });
        let mut meta3 = ConfigMeta::default();
        let mut report3 = DoctorReport::new();
        analyze_config_value(&cfg_flows, Lang::En, &mut meta3, &mut report3);
        let codes3: HashSet<&str> = report3.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(
            !codes3.contains("config.vless_missing_vision"),
            "{codes3:?}"
        );
        assert!(codes3.contains("config.vless_invalid_flow"), "{codes3:?}");
        assert!(
            codes3.contains("config.vless_invalid_decryption"),
            "{codes3:?}"
        );
        assert!(
            codes3.contains("config.vless_plaintext_public"),
            "{codes3:?}"
        );
    }

    #[test]
    fn doctor_tls_acme_versions_allow_insecure_and_inline_expiry() {
        use rcgen::{CertificateParams, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256};
        use time::{Duration as TimeDuration, OffsetDateTime};

        let kp = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["expired.test".to_owned()]).unwrap();
        let past = OffsetDateTime::now_utc() - TimeDuration::days(10);
        params.not_before = past - TimeDuration::days(5);
        params.not_after = past;
        let expired_pem = params.self_signed(&kp).unwrap().pem();
        let pem_lines: Vec<String> = expired_pem.lines().map(ToOwned::to_owned).collect();

        let cfg = json!({
            "inbounds": [
                {
                    "tag": "acme-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "acme": { "enabled": true },
                            "certificates": [{
                                "certificateFile": "/nonexistent/acme/fullchain.pem",
                                "keyFile": "/nonexistent/acme/privkey.pem"
                            }]
                        }
                    }
                },
                {
                    "tag": "bad-tls",
                    "listen": "0.0.0.0",
                    "port": 8443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "allowInsecure": true,
                            "minVersion": "1.3",
                            "maxVersion": "1.2",
                            "certificates": [{ "certificate": pem_lines }]
                        }
                    }
                },
                {
                    "tag": "empty-certs",
                    "listen": "0.0.0.0",
                    "port": 8444,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": { "certificates": [] }
                    }
                }
            ],
            "outbounds": [{
                "tag": "out-insec",
                "protocol": "vless",
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": { "allowInsecure": true, "minVersion": "1.0" }
                }
            }]
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);
        let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        // ACME downgraded missing cert/key to Info
        assert!(codes.contains("config.tls_acme_cert_pending"), "{codes:?}");
        assert!(codes.contains("config.tls_acme_key_pending"), "{codes:?}");
        assert!(!codes.contains("config.tls_cert_missing"), "{codes:?}");
        assert!(!codes.contains("config.tls_key_missing"), "{codes:?}");
        // Hard errors caught
        assert!(codes.contains("config.tls_allow_insecure"), "{codes:?}");
        assert!(
            codes.contains("config.tls_invalid_version_range"),
            "{codes:?}"
        );
        assert!(codes.contains("config.tls_weak_min_version"), "{codes:?}");
        assert!(codes.contains("config.tls_cert_expired"), "{codes:?}");
        assert!(
            codes.contains("config.tls_missing_certificates"),
            "{codes:?}"
        );
    }

    #[test]
    fn doctor_subsystems_proxy_protocol_groups_balancers_tun_and_routing() {
        let cfg = json!({
            "inbounds": [
                {
                    "tag": "pp-tls-tcp",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true, "destOverride": ["fakedns"] },
                    "settings": { "fallbacks": [{ "dest": 8080, "xver": 3 }] },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": { "acme": { "enabled": true } },
                        "sockopt": { "acceptProxyProtocol": true },
                        "finalmask": { "tcp": [{ "type": "proxy-protocol" }] }
                    }
                },
                {
                    "tag": "tun-in",
                    "protocol": "tun",
                    "settings": {
                        "autoRoute": true,
                        "autoSystemDnsToGateway": true,
                        "tunFd": 5
                    }
                },
                {
                    "tag": "socks-bad",
                    "listen": "0.0.0.0",
                    "port": 1080,
                    "protocol": "socks",
                    "settings": { "auth": "password", "accounts": [] }
                },
                {
                    "tag": "mixed-pub",
                    "listen": "0.0.0.0",
                    "port": 1081,
                    "protocol": "mixed"
                },
                {
                    "tag": "naive-bad",
                    "listen": "0.0.0.0",
                    "port": 1082,
                    "protocol": "naive",
                    "settings": { "allowAnonymous": true, "users": [] },
                    "streamSettings": { "security": "tls" }
                }
            ],
            "outbounds": [
                {
                    "tag": "direct",
                    "protocol": "freedom"
                },
                {
                    "tag": "ss-flat",
                    "protocol": "shadowsocks",
                    "settings": { "method": "rc4-md5" },
                    "streamSettings": { "sockopt": { "dialerProxy": "missing-hop" } }
                },
                {
                    "tag": "hop-a",
                    "protocol": "vless",
                    "streamSettings": { "sockopt": { "dialerProxy": "hop-b" } }
                },
                {
                    "tag": "hop-b",
                    "protocol": "vless",
                    "streamSettings": { "sockopt": { "dialerProxy": "hop-a" } }
                },
                {
                    "tag": "old-vmess",
                    "protocol": "vmess"
                }
            ],
            "proxyProviders": [
                { "name": "p-file", "type": "file", "path": "/nonexistent/sub.txt" },
                { "name": "p-http", "type": "http" }
            ],
            "proxyGroups": [
                { "name": "G-A", "type": "select", "proxies": ["G-B", "no-such-out"] },
                { "name": "G-B", "type": "bad-type", "proxies": ["G-A"], "use": ["no-such-prov"] },
                { "name": "G-EMPTY", "type": "select", "proxies": [] }
            ],
            "autoRedirect": {
                "enabled": true,
                "tproxyPort": 0,
                "fwmark": 255,
                "bypassMark": 255
            },
            "routing": {
                "balancers": [
                    {
                        "tag": "bal-1",
                        "selector": ["nonexistent-prefix-"],
                        "fallbackTag": "no-fb",
                        "strategy": { "type": "leastPing" }
                    },
                    {
                        "tag": "bal-2",
                        "selector": ["direct"],
                        "strategy": { "type": "bogus" }
                    }
                ],
                "ruleSet": [
                    { "tag": "rs-local", "type": "local", "path": "/nonexistent/rules.srs" }
                ],
                "rules": [
                    { "type": "field", "outboundTag": "G-A" },
                    { "type": "field", "outboundTag": "ghost-out" },
                    { "type": "field", "balancerTag": "ghost-bal" }
                ]
            }
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);
        let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();

        assert!(meta.uses_tun_or_tproxy);
        assert!(
            codes.contains("config.proxy_protocol_finalmask_conflict"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.proxy_protocol_missing_trusted_sources"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.proxy_protocol_unsupported_transport"),
            "{codes:?}"
        );
        assert!(codes.contains("config.fallback_invalid_xver"), "{codes:?}");
        assert!(
            codes.contains("config.tun_unsupported_auto_system_dns"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.tun_auto_redirect_conflict"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.auto_redirect_invalid_port"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.auto_redirect_mark_conflict"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.local_auth_empty_accounts"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.inbound_unsupported_stream_security"),
            "{codes:?}"
        );
        assert!(codes.contains("config.naive_anonymous_public"), "{codes:?}");
        assert!(codes.contains("config.ss_weak_cipher"), "{codes:?}");
        assert!(codes.contains("config.retired_protocol"), "{codes:?}");
        assert!(
            codes.contains("config.dialer_proxy_unknown_target"),
            "{codes:?}"
        );
        assert!(codes.contains("config.dialer_proxy_cycle"), "{codes:?}");
        assert!(
            codes.contains("config.proxy_provider_file_missing"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.proxy_provider_missing_url"),
            "{codes:?}"
        );
        assert!(codes.contains("config.proxy_group_cycle"), "{codes:?}");
        assert!(
            codes.contains("config.proxy_group_invalid_type"),
            "{codes:?}"
        );
        assert!(codes.contains("config.proxy_group_empty"), "{codes:?}");
        assert!(
            codes.contains("config.proxy_group_unknown_member"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.proxy_group_unknown_provider"),
            "{codes:?}"
        );
        assert!(codes.contains("config.balancer_zero_match"), "{codes:?}");
        assert!(
            codes.contains("config.balancer_unknown_fallback"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.balancer_missing_observatory"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.balancer_invalid_strategy"),
            "{codes:?}"
        );
        assert!(codes.contains("config.ruleset_file_missing"), "{codes:?}");
        assert!(
            codes.contains("config.routing_unknown_outbound"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.routing_unknown_balancer"),
            "{codes:?}"
        );
        assert!(codes.contains("config.fakedns_missing_config"), "{codes:?}");
        // Exposed unauthenticated ports include socks-bad, mixed-pub, naive-bad
        assert!(
            meta.exposed_unauth_ports
                .iter()
                .any(|(_, p, pr)| *p == 1080 && pr == "socks")
        );
        assert!(
            meta.exposed_unauth_ports
                .iter()
                .any(|(_, p, pr)| *p == 1081 && pr == "mixed")
        );
        assert!(
            meta.exposed_unauth_ports
                .iter()
                .any(|(_, p, pr)| *p == 1082 && pr == "naive")
        );
    }

    #[tokio::test]
    async fn doctor_med6_alpn_eq_and_nonzero_exit_on_errors() {
        let args = vec![
            "example.com:443".to_owned(),
            "--alpn=h2,http/1.1".to_owned(),
        ];
        let opts = parse_probe_args(&args).unwrap();
        assert_eq!(opts.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

        let args_short = vec!["example.com".to_owned(), "-alpn=http/1.1".to_owned()];
        let opts_short = parse_probe_args(&args_short).unwrap();
        assert_eq!(opts_short.alpn, vec![b"http/1.1".to_vec()]);

        // Default lang matches crate::i18n::current_language()
        let expected_lang = Lang::from_i18n();
        assert_eq!(DoctorOptions::default().lang, expected_lang);
        assert_eq!(opts.lang, expected_lang);

        // run_doctor returns Err when report.errors > 0
        let tmp =
            std::env::temp_dir().join(format!("xrust-doctor-err-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, r#"{"inbounds":[{"protocol":"vmess","port":443}]}"#).unwrap();
        let res = run_doctor(&[
            "--config".to_owned(),
            tmp.to_string_lossy().into_owned(),
            "--offline".to_owned(),
            "--json".to_owned(),
        ])
        .await;
        let _ = std::fs::remove_file(&tmp);
        assert!(res.is_err(), "expected run_doctor to fail when errors > 0");
    }

    #[tokio::test]
    async fn doctor_b06a_reality_probe_uses_server_names_first_over_domain_host() {
        // Unit check on SNI selection helper
        assert_eq!(
            select_reality_probe_sni("localhost", Some("decoy.example.com")),
            Some("decoy.example.com")
        );
        assert_eq!(
            select_reality_probe_sni("localhost", Some("  decoy.example.com  ")),
            Some("decoy.example.com")
        );
        assert_eq!(
            select_reality_probe_sni("example.com", Some("   ")),
            Some("example.com")
        );
        assert_eq!(
            select_reality_probe_sni("example.com", None),
            Some("example.com")
        );
        assert_eq!(select_reality_probe_sni("127.0.0.1", None), None);

        // Live probe against RealityTarget::Domain("localhost:<port>") must send serverNames[0]
        use rcgen::{CertificateParams, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256};
        use rustls::ServerConfig;
        use rustls::crypto::Identity;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let kp = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let params = CertificateParams::new(vec!["decoy.example.com".to_owned()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(kp.serialize_der()).unwrap();

        let provider = Arc::new(crate::config::tls_provider("1.3", "1.3").unwrap());
        let mut server_cfg = ServerConfig::builder(provider)
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(vec![cert_der]).unwrap()),
                key_der,
            )
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".as_slice().into()];
        server_cfg.send_tls13_tickets = rustls::server::Tls13Tickets { default: 0, max: 0 };
        let server_cfg = Arc::new(server_cfg);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let tls = TlsStream::accept(sock, server_cfg, Vec::new())
                .await
                .unwrap();
            assert_eq!(tls.server_name(), "decoy.example.com");
        });

        let target = RealityTarget::parse(&format!("localhost:{port}")).unwrap();
        assert!(matches!(target, RealityTarget::Domain(_)));
        let spec = RealityProbeTarget {
            tag: "b06a".to_owned(),
            target,
            display: format!("localhost:{port}"),
            sni_hint: Some("decoy.example.com".to_owned()),
            xver: 0,
        };
        let mut report = DoctorReport::new();
        probe_reality_target(&spec, Duration::from_secs(3), Lang::En, &mut report).await;
        server_task.await.unwrap();
        assert_eq!(report.errors, 0, "b06a probe failed: {:?}", report.findings);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "config.reality_dest_ok"),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn doctor_b06b_and_b12b_reality_localhost_self_loop_and_blank_server_names() {
        let valid_key = URL_SAFE_NO_PAD.encode([7u8; 32]);

        // B06b: localhost:<port> and localhost.:<port> self-loop against loopback/wildcard listeners
        for (listen, target) in [
            ("127.0.0.1", "localhost:1443"),
            ("::1", "localhost:1443"),
            ("0.0.0.0", "localhost:1443"),
            ("::", "localhost:1443"),
            ("", "localhost:1443"),
            ("localhost", "localhost.:1443"),
        ] {
            let cfg = json!({
                "inbounds": [{
                    "tag": "r-loop",
                    "listen": listen,
                    "port": 1443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": target,
                            "privateKey": valid_key,
                            "serverNames": ["decoy.example.com"],
                            "shortIds": ["0102"]
                        }
                    }
                }]
            });
            let mut meta = ConfigMeta::default();
            let mut report = DoctorReport::new();
            analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.reality_self_loop"),
                "expected self-loop for listen={listen:?} target={target:?}, got: {:?}",
                report.findings
            );
        }

        // Non-loopback specific IP must NOT false-positive against localhost:<port>
        let cfg_non_loop = json!({
            "inbounds": [{
                "tag": "r-public-ip",
                "listen": "192.0.2.10",
                "port": 1443,
                "protocol": "vless",
                "sniffing": { "enabled": true },
                "settings": {
                    "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                },
                "streamSettings": {
                    "network": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "target": "localhost:1443",
                        "privateKey": valid_key,
                        "serverNames": ["decoy.example.com"],
                        "shortIds": ["0102"]
                    }
                }
            }]
        });
        let mut meta_nl = ConfigMeta::default();
        let mut report_nl = DoctorReport::new();
        analyze_config_value(&cfg_non_loop, Lang::En, &mut meta_nl, &mut report_nl);
        assert!(
            !report_nl
                .findings
                .iter()
                .any(|f| f.code == "config.reality_self_loop"),
            "unexpected self-loop for non-loopback IP: {:?}",
            report_nl.findings
        );

        // B12b: whitespace-only serverNames elements emit Error; exact "" (Xray empty-SNI) emits Warning
        for (bad_names, expected_sev) in [
            (json!([""]), Severity::Warning),
            (json!(["example.com", ""]), Severity::Warning),
            (json!(["   "]), Severity::Error),
        ] {
            let cfg_b12 = json!({
                "inbounds": [{
                    "tag": "r-blank-sni",
                    "listen": "127.0.0.1",
                    "port": 1443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": "127.0.0.1:8443",
                            "privateKey": valid_key,
                            "serverNames": bad_names,
                            "shortIds": ["0102"]
                        }
                    }
                }]
            });
            let mut meta = ConfigMeta::default();
            let mut report = DoctorReport::new();
            analyze_config_value(&cfg_b12, Lang::En, &mut meta, &mut report);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.reality_empty_server_names"
                        && f.severity == expected_sev),
                "expected reality_empty_server_names ({expected_sev:?}) for {bad_names}, got: {:?}",
                report.findings
            );
        }
    }

    #[tokio::test]
    async fn doctor_b17_occupied_non_80_443_inbound_ports() {
        // 1. Deterministic ss/lsof parsing and evaluation for non-80/443 TCP & UDP ports
        let ss_tcp = "\
LISTEN 0 4096 127.0.0.1:50519 0.0.0.0:* users:((\"python3\",pid=301,fd=4))
LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:((\"xrust\",pid=302,fd=5))
";
        let ss_udp = "UNCONN 0 0 127.0.0.1:53421 0.0.0.0:* users:((\"caddy\",pid=303,fd=6))\n";
        let mut listeners = parse_ss_listening_lines_with_proto(ss_tcp, "tcp");
        listeners.extend(parse_ss_listening_lines_with_proto(ss_udp, "udp"));
        assert_eq!(listeners.len(), 3);

        let lsof_tcp = "\
COMMAND   PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
python3 12345 meroon    5u  IPv4 0x1234567890abcdef      0t0  TCP 127.0.0.1:50519 (LISTEN)
xrust   12346 meroon    6u  IPv4 0x1234567890abcde0      0t0  TCP *:8443 (LISTEN)
";
        let lsof_entries = parse_lsof_listening_lines(lsof_tcp, "tcp");
        assert_eq!(lsof_entries.len(), 2);
        assert!(!lsof_entries[0].is_xrust);
        assert_eq!(lsof_entries[0].port, 50519);
        assert!(lsof_entries[1].is_xrust);
        assert_eq!(lsof_entries[1].port, 8443);

        let inbounds = vec![
            InboundPortInfo {
                listen: "127.0.0.1".into(),
                port: 50519,
                proto_family: "tcp",
                protocol: "vless".into(),
            },
            InboundPortInfo {
                listen: "0.0.0.0".into(),
                port: 8443,
                proto_family: "tcp",
                protocol: "vless".into(),
            },
            InboundPortInfo {
                listen: "127.0.0.1".into(),
                port: 53421,
                proto_family: "udp",
                protocol: "hysteria2".into(),
            },
        ];
        let mut report = DoctorReport::new();
        evaluate_web_server_occupancy(&inbounds, &listeners, Lang::En, &mut report);
        let occupied: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.code == "webserver.port_occupied")
            .map(|f| f.message.as_str())
            .collect();
        assert_eq!(occupied.len(), 2, "{occupied:?}");
        assert!(occupied.iter().any(|m| m.contains("127.0.0.1:50519")));
        assert!(occupied.iter().any(|m| m.contains("127.0.0.1:53421")));
        assert!(!occupied.iter().any(|m| m.contains("8443")));

        // 2. Live ephemeral port bound on loopback is detected in live mode
        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = live_listener.local_addr().unwrap().port();
        let live_inbounds = vec![InboundPortInfo {
            listen: "127.0.0.1".into(),
            port,
            proto_family: "tcp",
            protocol: "vless".into(),
        }];
        let detected = detect_listening_ports(&live_inbounds, Duration::from_secs(2)).await;
        let mut live_report = DoctorReport::new();
        evaluate_web_server_occupancy(&live_inbounds, &detected, Lang::En, &mut live_report);
        drop(live_listener);
        assert!(
            live_report
                .findings
                .iter()
                .any(|f| f.code == "webserver.port_occupied"
                    && f.message.contains(&port.to_string())),
            "expected live occupied ephemeral port {port}, got: {:?}",
            live_report.findings
        );
    }

    #[test]
    fn doctor_b18_b19a_invalid_port_zero_and_reversed_port_range() {
        let cfg = json!({
            "inbounds": [
                {
                    "tag": "port-zero",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "port-reversed",
                    "listen": "127.0.0.1",
                    "port": "8443-443",
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "port-zero-range",
                    "listen": "127.0.0.1",
                    "port": "0-443",
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                }
            ]
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "config.invalid_port"
                    && f.severity == Severity::Error
                    && f.message.contains("port-zero")),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "config.invalid_port_range"
                    && f.severity == Severity::Error
                    && f.message.contains("port-reversed")),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "config.invalid_port_range"
                    && f.severity == Severity::Error
                    && f.message.contains("port-zero-range")),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn doctor_b25_b27_b28_b57c_vless_outbound_encryption_vision_and_uuid() {
        let valid_client_enc = format!(
            "mlkem768x25519plus.native.0rtt.{}",
            URL_SAFE_NO_PAD.encode([9u8; 32])
        );
        let cfg = json!({
            "inbounds": [
                {
                    "tag": "in-vision-ws",
                    "listen": "127.0.0.1",
                    "port": 10001,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": { "acme": { "enabled": true } }
                    }
                },
                {
                    "tag": "in-vision-grpc",
                    "listen": "127.0.0.1",
                    "port": 10002,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "grpc",
                        "security": "tls",
                        "tlsSettings": { "acme": { "enabled": true } }
                    }
                },
                {
                    "tag": "in-vision-xhttp",
                    "listen": "127.0.0.1",
                    "port": 10003,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": { "acme": { "enabled": true } }
                    }
                },
                {
                    "tag": "in-vision-none",
                    "listen": "127.0.0.1",
                    "port": 10004,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "none"
                    }
                },
                {
                    "tag": "in-bad-uuid",
                    "listen": "127.0.0.1",
                    "port": 10005,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "settings": {
                        "decryption": "none",
                        "clients": [{"id": "not-a-uuid"}]
                    },
                    "streamSettings": { "network": "raw", "security": "none" }
                }
            ],
            "outbounds": [
                {
                    "tag": "out-bad-enc",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": 443,
                            "users": [{"id": "not-a-uuid", "encryption": "bogus-enc"}]
                        }]
                    },
                    "streamSettings": { "network": "raw", "security": "tls" }
                },
                {
                    "tag": "out-enc-vision",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": 443,
                            "users": [{
                                "id": "00000000-0000-0000-0000-000000000001",
                                "encryption": valid_client_enc,
                                "flow": "xtls-rprx-vision-udp443"
                            }]
                        }]
                    },
                    "streamSettings": { "network": "ws", "security": "none" }
                }
            ]
        });

        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);

        for tag in [
            "in-vision-ws",
            "in-vision-grpc",
            "in-vision-xhttp",
            "out-enc-vision",
        ] {
            assert!(
                report.findings.iter().any(|f| {
                    f.code == "config.vless_vision_incompatible_transport"
                        && f.severity == Severity::Error
                        && f.message.starts_with(tag)
                }),
                "missing vless_vision_incompatible_transport for {tag}: {:?}",
                report.findings
            );
        }
        for tag in ["in-vision-none", "out-enc-vision"] {
            assert!(
                report.findings.iter().any(|f| {
                    f.code == "config.vless_vision_requires_tls_or_reality"
                        && f.severity == Severity::Error
                        && f.message.starts_with(tag)
                }),
                "missing vless_vision_requires_tls_or_reality for {tag}: {:?}",
                report.findings
            );
        }
        assert!(
            report.findings.iter().any(|f| {
                f.code == "config.vless_invalid_encryption"
                    && f.severity == Severity::Error
                    && f.message.starts_with("out-bad-enc")
            }),
            "{:?}",
            report.findings
        );
        assert!(
            report.findings.iter().any(|f| {
                f.code == "config.vless_encryption_vision_conflict"
                    && f.severity == Severity::Error
                    && f.message.starts_with("out-enc-vision")
            }),
            "{:?}",
            report.findings
        );
        for tag in ["in-bad-uuid", "out-bad-enc"] {
            assert!(
                report.findings.iter().any(|f| {
                    f.code == "config.vless_invalid_uuid"
                        && f.severity == Severity::Error
                        && f.message.starts_with(tag)
                }),
                "missing vless_invalid_uuid for {tag}: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn doctor_b39_b47b_b55c_b56a_regressions() {
        // B39 (snake_case proxy_groups) + B55c (abstract Unix socket @xtls-api): ZERO errors
        let cfg_clean = json!({
            "api": {
                "type": "xray",
                "listen": "@xtls-api"
            },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ],
            "proxy_groups": [
                { "name": "AUTO", "type": "select", "proxies": ["direct"] }
            ],
            "routing": {
                "rules": [
                    { "type": "field", "outboundTag": "AUTO" }
                ]
            }
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg_clean, Lang::En, &mut meta, &mut report);
        assert_eq!(report.errors, 0, "unexpected errors: {:?}", report.findings);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.code == "config.routing_unknown_outbound")
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.code == "config.grpc_api_remote_denied")
        );

        // B56a: XHTTP TLS alpn: ["h3", "h2"] binds TCP (conflicts with TCP inbound, not UDP)
        let cfg_xhttp_tcp = json!({
            "inbounds": [
                {
                    "tag": "xhttp-h3-h2",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "alpn": ["h3", "h2"],
                            "acme": { "enabled": true }
                        }
                    }
                },
                {
                    "tag": "tcp-443",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "udp-443",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "hysteria2"
                }
            ]
        });
        let mut meta_x = ConfigMeta::default();
        let mut report_x = DoctorReport::new();
        analyze_config_value(&cfg_xhttp_tcp, Lang::En, &mut meta_x, &mut report_x);
        let conflicts: Vec<&str> = report_x
            .findings
            .iter()
            .filter(|f| f.code == "config.port_conflict")
            .map(|f| f.message.as_str())
            .collect();
        assert!(
            conflicts.iter().any(|m| m.contains("443/tcp")),
            "expected TCP conflict for XHTTP alpn:[h3,h2], got: {conflicts:?}"
        );
        assert!(
            !conflicts.iter().any(|m| m.contains("443/udp")),
            "XHTTP alpn:[h3,h2] binds TCP-only at runtime; unexpected UDP conflict: {conflicts:?}"
        );

        // B47b: public acceptProxyProtocol without trustedProxyProtocolSources is an Error
        let valid_key = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let cfg_b47b = json!({
            "inbounds": [{
                "tag": "pub-reality-pp",
                "listen": "0.0.0.0",
                "port": 443,
                "protocol": "vless",
                "sniffing": { "enabled": true },
                "settings": {
                    "clients": [{"id": "00000000-0000-0000-0000-000000000001", "flow": "xtls-rprx-vision"}]
                },
                "streamSettings": {
                    "network": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "target": "example.com:443",
                        "privateKey": valid_key,
                        "serverNames": ["example.com"],
                        "shortIds": ["0102"]
                    },
                    "sockopt": { "acceptProxyProtocol": true }
                }
            }]
        });
        let mut meta_pp = ConfigMeta::default();
        let mut report_pp = DoctorReport::new();
        analyze_config_value(&cfg_b47b, Lang::En, &mut meta_pp, &mut report_pp);
        assert!(
            report_pp.findings.iter().any(|f| {
                f.code == "config.proxy_protocol_missing_trusted_sources"
                    && f.severity == Severity::Error
            }),
            "expected Error for public acceptProxyProtocol without trustedProxyProtocolSources: {:?}",
            report_pp.findings
        );
    }
}
