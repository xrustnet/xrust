//! Linux `TPROXY` / `REDIRECT` socket helpers and `nftables` `auto_redirect`
//! manager.
//!
//! All Linux-specific `setsockopt` / `getsockopt` / `recvmsg` / `nft` / `ip`
//! operations are gated behind `#[cfg(target_os = "linux")]` with safe
//! non-Linux stubs so macOS and Windows builds succeed without conditional
//! compilation at call sites.

#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Transparent proxy interception mode used by [`AutoRedirectConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectMode {
    /// Linux `TPROXY` (supports both TCP and UDP without NAT conntrack).
    #[default]
    Tproxy,
    /// Linux `REDIRECT` (TCP NAT redirect, uses `SO_ORIGINAL_DST`).
    Redirect,
}

/// Default private/special CIDRs bypassed by `auto_redirect` when the user
/// does not specify an explicit `bypassCidrs` list.
pub fn default_bypass_cidrs() -> Vec<IpNet> {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .into_iter()
    .map(|cidr| cidr.parse().expect("valid built-in bypass CIDR"))
    .collect()
}

fn default_tproxy_port() -> u16 {
    12345
}

fn default_fwmark() -> u32 {
    0x1
}

fn default_route_table() -> u32 {
    100
}

fn default_bypass_mark() -> u32 {
    255
}

fn default_table_name() -> String {
    "xrust_tproxy".to_owned()
}

fn default_true() -> bool {
    true
}

/// Configuration for automatic Linux `nftables` `TPROXY` / `REDIRECT` setup.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoRedirectConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: RedirectMode,
    #[serde(default = "default_tproxy_port")]
    pub tproxy_port: u16,
    #[serde(default = "default_fwmark")]
    pub fwmark: u32,
    #[serde(default = "default_route_table")]
    pub route_table: u32,
    /// Socket `SO_MARK` set on xrust's own outbound sockets to avoid loops.
    #[serde(default = "default_bypass_mark")]
    pub bypass_mark: u32,
    #[serde(default = "default_table_name")]
    pub table_name: String,
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,
    #[serde(default = "default_true")]
    pub enable_udp: bool,
    /// Optional local port to hijack DNS (UDP/TCP port 53) traffic to.
    #[serde(default)]
    pub dns_hijack_port: Option<u16>,
    /// CIDRs that bypass redirection. Defaults to [`default_bypass_cidrs`] if empty.
    #[serde(default)]
    pub bypass_cidrs: Vec<IpNet>,
    /// Optional ingress network interfaces to restrict `prerouting` rules to.
    #[serde(default)]
    pub interfaces: Vec<String>,
    /// Optional local UIDs to exclude in the `output` chain.
    #[serde(default)]
    pub exclude_uids: Vec<u32>,
}

impl Default for AutoRedirectConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: RedirectMode::Tproxy,
            tproxy_port: default_tproxy_port(),
            fwmark: default_fwmark(),
            route_table: default_route_table(),
            bypass_mark: default_bypass_mark(),
            table_name: default_table_name(),
            enable_ipv6: true,
            enable_udp: true,
            dns_hijack_port: None,
            bypass_cidrs: Vec::new(),
            interfaces: Vec::new(),
            exclude_uids: Vec::new(),
        }
    }
}

impl AutoRedirectConfig {
    /// Validates configuration invariants before generating or applying rules.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.table_name.is_empty()
                && self
                    .table_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid nftables table name: {:?}",
            self.table_name
        );
        ensure!(
            self.tproxy_port != 0,
            "auto_redirect tproxyPort must be non-zero"
        );
        if self.mode == RedirectMode::Tproxy {
            ensure!(
                self.fwmark != 0,
                "auto_redirect fwmark must be non-zero in tproxy mode"
            );
            ensure!(
                self.route_table != 0,
                "auto_redirect routeTable must be non-zero in tproxy mode"
            );
        }
        ensure!(
            self.fwmark != self.bypass_mark || self.mode == RedirectMode::Redirect,
            "auto_redirect fwmark ({}) must differ from bypassMark ({})",
            self.fwmark,
            self.bypass_mark
        );
        if let Some(port) = self.dns_hijack_port {
            ensure!(port != 0, "auto_redirect dnsHijackPort must be non-zero");
        }
        for iface in &self.interfaces {
            ensure!(
                !iface.is_empty()
                    && iface.len() <= 15
                    && iface
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid interface name: {iface:?}"
            );
        }
        Ok(())
    }

    fn effective_bypass_cidrs(&self) -> Vec<IpNet> {
        if self.bypass_cidrs.is_empty() {
            default_bypass_cidrs()
        } else {
            self.bypass_cidrs.clone()
        }
    }
}

/// Manages lifecycle of `nftables` rules and Linux policy routing for
/// `auto_redirect`.
pub struct NftablesRedirect {
    config: AutoRedirectConfig,
    applied: bool,
}

impl NftablesRedirect {
    /// Creates a new manager after validating `config`.
    pub fn new(config: AutoRedirectConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            applied: false,
        })
    }

    pub fn config(&self) -> &AutoRedirectConfig {
        &self.config
    }

    pub fn is_applied(&self) -> bool {
        self.applied
    }

    fn table_family(&self) -> &'static str {
        if self.config.enable_ipv6 {
            "inet"
        } else {
            "ip"
        }
    }

    /// Generates an idempotent `nft -f -` ruleset for the configured mode.
    pub fn render_ruleset(&self) -> String {
        let cfg = &self.config;
        let table = &cfg.table_name;
        let family = self.table_family();
        let cidrs = cfg.effective_bypass_cidrs();
        let v4_cidrs: Vec<String> = cidrs
            .iter()
            .filter(|c| matches!(c, IpNet::V4(_)))
            .map(ToString::to_string)
            .collect();
        let v6_cidrs: Vec<String> = cidrs
            .iter()
            .filter(|c| matches!(c, IpNet::V6(_)))
            .map(ToString::to_string)
            .collect();

        let mut out = String::new();
        out.push_str(&format!("table {family} {table}\n"));
        out.push_str(&format!("flush table {family} {table}\n"));
        out.push_str(&format!("table {family} {table} {{\n"));

        if !v4_cidrs.is_empty() {
            out.push_str("    set bypass_v4 {\n");
            out.push_str("        type ipv4_addr\n");
            out.push_str("        flags interval\n");
            out.push_str(&format!(
                "        elements = {{ {} }}\n",
                v4_cidrs.join(", ")
            ));
            out.push_str("    }\n\n");
        }
        if cfg.enable_ipv6 && !v6_cidrs.is_empty() {
            out.push_str("    set bypass_v6 {\n");
            out.push_str("        type ipv6_addr\n");
            out.push_str("        flags interval\n");
            out.push_str(&format!(
                "        elements = {{ {} }}\n",
                v6_cidrs.join(", ")
            ));
            out.push_str("    }\n\n");
        }

        let iif_prefix = if cfg.interfaces.is_empty() {
            String::new()
        } else {
            let quoted: Vec<String> = cfg.interfaces.iter().map(|i| format!("\"{i}\"")).collect();
            format!("iifname {{ {} }} ", quoted.join(", "))
        };
        let need_lo_mark_rule =
            !cfg.interfaces.is_empty() && !cfg.interfaces.iter().any(|i| i == "lo");

        let emit_tproxy_rules =
            |out: &mut String, prefix: &str, match_expr: &str, port: u16, set_mark: bool| {
                let verdict = if set_mark {
                    format!("meta mark set 0x{:x} accept", cfg.fwmark)
                } else {
                    "accept".to_owned()
                };
                if cfg.enable_ipv6 {
                    out.push_str(&format!(
                        "        {prefix}{match_expr} tproxy ip to :{port} {verdict}\n"
                    ));
                    out.push_str(&format!(
                        "        {prefix}{match_expr} tproxy ip6 to :{port} {verdict}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "        {prefix}{match_expr} tproxy to :{port} {verdict}\n"
                    ));
                }
            };

        match cfg.mode {
            RedirectMode::Tproxy => {
                let lo_mark_prefix = format!("iifname \"lo\" meta mark 0x{:x} ", cfg.fwmark);
                // Prerouting chain for TPROXY.
                out.push_str("    chain prerouting {\n");
                out.push_str(
                    "        type filter hook prerouting priority mangle; policy accept;\n",
                );
                if cfg.bypass_mark != 0 {
                    out.push_str(&format!(
                        "        meta mark 0x{:x} return\n",
                        cfg.bypass_mark
                    ));
                }
                if let Some(dns_port) = cfg.dns_hijack_port {
                    emit_tproxy_rules(
                        &mut out,
                        &iif_prefix,
                        "meta l4proto { tcp, udp } th dport 53",
                        dns_port,
                        true,
                    );
                    if need_lo_mark_rule {
                        emit_tproxy_rules(
                            &mut out,
                            &lo_mark_prefix,
                            "meta l4proto { tcp, udp } th dport 53",
                            dns_port,
                            false,
                        );
                    }
                }
                if !v4_cidrs.is_empty() {
                    out.push_str("        ip daddr @bypass_v4 return\n");
                }
                if cfg.enable_ipv6 && !v6_cidrs.is_empty() {
                    out.push_str("        ip6 daddr @bypass_v6 return\n");
                }
                let l4 = if cfg.enable_udp {
                    "{ tcp, udp }"
                } else {
                    "tcp"
                };
                let l4_match = format!("meta l4proto {l4}");
                emit_tproxy_rules(&mut out, &iif_prefix, &l4_match, cfg.tproxy_port, true);
                if need_lo_mark_rule {
                    emit_tproxy_rules(&mut out, &lo_mark_prefix, &l4_match, cfg.tproxy_port, false);
                }
                out.push_str("    }\n\n");

                // Output chain to re-route locally generated traffic into prerouting.
                out.push_str("    chain output {\n");
                out.push_str("        type route hook output priority mangle; policy accept;\n");
                if cfg.bypass_mark != 0 {
                    out.push_str(&format!(
                        "        meta mark 0x{:x} return\n",
                        cfg.bypass_mark
                    ));
                }
                for uid in &cfg.exclude_uids {
                    out.push_str(&format!("        meta skuid {uid} return\n"));
                }
                if let Some(dns_port) = cfg.dns_hijack_port {
                    let _ = dns_port;
                    out.push_str(&format!(
                        "        meta l4proto {{ tcp, udp }} th dport 53 meta mark set 0x{:x} accept\n",
                        cfg.fwmark
                    ));
                }
                if !v4_cidrs.is_empty() {
                    out.push_str("        ip daddr @bypass_v4 return\n");
                }
                if cfg.enable_ipv6 && !v6_cidrs.is_empty() {
                    out.push_str("        ip6 daddr @bypass_v6 return\n");
                }
                out.push_str(&format!(
                    "        meta l4proto {l4} meta mark set 0x{:x} accept\n",
                    cfg.fwmark
                ));
                out.push_str("    }\n");
            }
            RedirectMode::Redirect => {
                out.push_str("    chain prerouting {\n");
                out.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
                if cfg.bypass_mark != 0 {
                    out.push_str(&format!(
                        "        meta mark 0x{:x} return\n",
                        cfg.bypass_mark
                    ));
                }
                if let Some(dns_port) = cfg.dns_hijack_port {
                    out.push_str(&format!(
                        "        {iif_prefix}meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns_port}\n"
                    ));
                }
                if !v4_cidrs.is_empty() {
                    out.push_str("        ip daddr @bypass_v4 return\n");
                }
                if cfg.enable_ipv6 && !v6_cidrs.is_empty() {
                    out.push_str("        ip6 daddr @bypass_v6 return\n");
                }
                out.push_str(&format!(
                    "        {iif_prefix}meta l4proto tcp redirect to :{}\n",
                    cfg.tproxy_port
                ));
                out.push_str("    }\n\n");

                out.push_str("    chain output {\n");
                out.push_str("        type nat hook output priority -100; policy accept;\n");
                if cfg.bypass_mark != 0 {
                    out.push_str(&format!(
                        "        meta mark 0x{:x} return\n",
                        cfg.bypass_mark
                    ));
                }
                for uid in &cfg.exclude_uids {
                    out.push_str(&format!("        meta skuid {uid} return\n"));
                }
                if let Some(dns_port) = cfg.dns_hijack_port {
                    out.push_str(&format!(
                        "        meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns_port}\n"
                    ));
                }
                if !v4_cidrs.is_empty() {
                    out.push_str("        ip daddr @bypass_v4 return\n");
                }
                if cfg.enable_ipv6 && !v6_cidrs.is_empty() {
                    out.push_str("        ip6 daddr @bypass_v6 return\n");
                }
                out.push_str(&format!(
                    "        meta l4proto tcp redirect to :{}\n",
                    cfg.tproxy_port
                ));
                out.push_str("    }\n");
            }
        }

        out.push_str("}\n");
        out
    }

    /// Generates an `nft` script that deletes the managed table.
    pub fn render_cleanup_ruleset(&self) -> String {
        format!(
            "delete table {} {}\n",
            self.table_family(),
            self.config.table_name
        )
    }

    /// Returns the `ip` policy-routing commands required for TPROXY mode.
    /// Returns an empty list for [`RedirectMode::Redirect`].
    pub fn render_ip_rules(&self, remove: bool) -> Vec<Vec<String>> {
        self.plan_ip_steps()
            .into_iter()
            .map(|step| if remove { step.rollback } else { step.apply })
            .collect()
    }

    fn plan_ip_steps(&self) -> Vec<IpRuleStep> {
        if self.config.mode != RedirectMode::Tproxy {
            return Vec::new();
        }
        let fwmark = format!("0x{:x}", self.config.fwmark);
        let table = self.config.route_table.to_string();

        let v4_rule_del = vec![
            "ip".into(),
            "-4".into(),
            "rule".into(),
            "del".into(),
            "fwmark".into(),
            fwmark.clone(),
            "lookup".into(),
            table.clone(),
        ];
        let mut steps = vec![
            IpRuleStep {
                pre_clean: Some(v4_rule_del.clone()),
                apply: vec![
                    "ip".into(),
                    "-4".into(),
                    "rule".into(),
                    "add".into(),
                    "fwmark".into(),
                    fwmark.clone(),
                    "lookup".into(),
                    table.clone(),
                ],
                rollback: v4_rule_del,
            },
            IpRuleStep {
                pre_clean: None,
                apply: vec![
                    "ip".into(),
                    "-4".into(),
                    "route".into(),
                    "replace".into(),
                    "local".into(),
                    "0.0.0.0/0".into(),
                    "dev".into(),
                    "lo".into(),
                    "table".into(),
                    table.clone(),
                ],
                rollback: vec![
                    "ip".into(),
                    "-4".into(),
                    "route".into(),
                    "del".into(),
                    "local".into(),
                    "0.0.0.0/0".into(),
                    "dev".into(),
                    "lo".into(),
                    "table".into(),
                    table.clone(),
                ],
            },
        ];
        if self.config.enable_ipv6 {
            let v6_rule_del = vec![
                "ip".into(),
                "-6".into(),
                "rule".into(),
                "del".into(),
                "fwmark".into(),
                fwmark.clone(),
                "lookup".into(),
                table.clone(),
            ];
            steps.push(IpRuleStep {
                pre_clean: Some(v6_rule_del.clone()),
                apply: vec![
                    "ip".into(),
                    "-6".into(),
                    "rule".into(),
                    "add".into(),
                    "fwmark".into(),
                    fwmark,
                    "lookup".into(),
                    table.clone(),
                ],
                rollback: v6_rule_del,
            });
            steps.push(IpRuleStep {
                pre_clean: None,
                apply: vec![
                    "ip".into(),
                    "-6".into(),
                    "route".into(),
                    "replace".into(),
                    "local".into(),
                    "::/0".into(),
                    "dev".into(),
                    "lo".into(),
                    "table".into(),
                    table.clone(),
                ],
                rollback: vec![
                    "ip".into(),
                    "-6".into(),
                    "route".into(),
                    "del".into(),
                    "local".into(),
                    "::/0".into(),
                    "dev".into(),
                    "lo".into(),
                    "table".into(),
                    table,
                ],
            });
        }
        steps
    }

    /// Executes policy-routing and `nftables` installation with stale-rule
    /// deduplication and reverse-order rollback on any partial failure.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn apply_with<F, N>(&mut self, mut run_ip: F, mut run_nft: N) -> Result<()>
    where
        F: FnMut(&[String]) -> Result<()>,
        N: FnMut(&str) -> Result<()>,
    {
        if !self.config.enabled {
            return Ok(());
        }
        self.config.validate()?;
        let steps = self.plan_ip_steps();
        let mut applied_rollbacks: Vec<Vec<String>> = Vec::with_capacity(steps.len());
        for step in steps {
            if let Some(clean_cmd) = &step.pre_clean {
                // Purge any stale duplicate `ip rule` entries left behind by a prior crash.
                for _ in 0..MAX_STALE_RULE_DELETES {
                    if run_ip(clean_cmd).is_err() {
                        break;
                    }
                }
            }
            if let Err(err) = run_ip(&step.apply) {
                for rb in applied_rollbacks.into_iter().rev() {
                    let _ = run_ip(&rb);
                }
                return Err(err);
            }
            applied_rollbacks.push(step.rollback);
        }
        let ruleset = self.render_ruleset();
        if let Err(err) = run_nft(&ruleset) {
            for rb in applied_rollbacks.into_iter().rev() {
                let _ = run_ip(&rb);
            }
            return Err(err);
        }
        self.applied = true;
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn cleanup_with<F, N>(&mut self, mut run_ip: F, mut run_nft: N) -> Result<()>
    where
        F: FnMut(&[String]) -> Result<()>,
        N: FnMut(&str) -> Result<()>,
    {
        if !self.applied {
            return Ok(());
        }
        let cleanup_script = self.render_cleanup_ruleset();
        let nft_res = run_nft(&cleanup_script);
        for step in self.plan_ip_steps().into_iter().rev() {
            if step.pre_clean.is_some() {
                for _ in 0..MAX_STALE_RULE_DELETES {
                    if run_ip(&step.rollback).is_err() {
                        break;
                    }
                }
            } else {
                let _ = run_ip(&step.rollback);
            }
        }
        self.applied = false;
        nft_res
    }

    /// Applies the `nftables` ruleset and (in TPROXY mode) Linux policy routes.
    #[cfg(target_os = "linux")]
    pub fn apply(&mut self) -> Result<()> {
        self.apply_with(run_command_checked, run_nft_stdin)
    }

    /// Non-Linux stub for [`Self::apply`].
    #[cfg(not(target_os = "linux"))]
    pub fn apply(&mut self) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        bail!("nftables auto_redirect is only supported on Linux")
    }

    /// Removes the `nftables` table and policy routes if previously applied.
    #[cfg(target_os = "linux")]
    pub fn cleanup(&mut self) -> Result<()> {
        self.cleanup_with(run_command_checked, run_nft_stdin)
    }

    /// Non-Linux stub for [`Self::cleanup`].
    #[cfg(not(target_os = "linux"))]
    pub fn cleanup(&mut self) -> Result<()> {
        self.applied = false;
        Ok(())
    }
}

const MAX_STALE_RULE_DELETES: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
struct IpRuleStep {
    pre_clean: Option<Vec<String>>,
    apply: Vec<String>,
    rollback: Vec<String>,
}

impl Drop for NftablesRedirect {
    fn drop(&mut self) {
        if self.applied {
            let _ = self.cleanup();
        }
    }
}

#[cfg(target_os = "linux")]
fn run_nft_stdin(script: &str) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn `nft -f -`")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .context("failed to write nftables script to stdin")?;
    }
    let output = child.wait_with_output().context("failed to wait on nft")?;
    ensure!(
        output.status.success(),
        "nft exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_command_checked(args: &[String]) -> Result<()> {
    use std::process::Command;

    let (program, rest) = args
        .split_first()
        .context("empty command in NftablesRedirect")?;
    let output = Command::new(program)
        .args(rest)
        .output()
        .with_context(|| format!("failed to execute `{}`", args.join(" ")))?;
    ensure!(
        output.status.success(),
        "`{}` exited with {}: {}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Linux TPROXY / socket option helpers (with safe non-Linux stubs)
// ---------------------------------------------------------------------------

/// Enables `IP_TRANSPARENT` (or `IPV6_TRANSPARENT` when `ipv6` is true).
#[cfg(target_os = "linux")]
pub fn set_ip_transparent(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::fd::AsRawFd;

    let (level, optname) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    };
    let val: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            optname,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setsockopt(IP_TRANSPARENT/IPV6_TRANSPARENT) failed");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_ip_transparent(_sock: &Socket, _ipv6: bool) -> Result<()> {
    bail!("IP_TRANSPARENT is only supported on Linux")
}

/// Enables `IP_RECVORIGDSTADDR` (or `IPV6_RECVORIGDSTADDR` when `ipv6` is true)
/// so `recvmsg` delivers the original destination address for UDP TPROXY.
#[cfg(target_os = "linux")]
pub fn set_recv_orig_dst_addr(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::fd::AsRawFd;

    let (level, optname) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    };
    let val: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            optname,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setsockopt(IP_RECVORIGDSTADDR/IPV6_RECVORIGDSTADDR) failed");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_recv_orig_dst_addr(_sock: &Socket, _ipv6: bool) -> Result<()> {
    bail!("IP_RECVORIGDSTADDR is only supported on Linux")
}

/// Sets `SO_MARK` on a socket (used to mark outbound sockets for loop bypass).
#[cfg(target_os = "linux")]
pub fn set_so_mark(sock: &Socket, mark: u32) -> Result<()> {
    use std::os::fd::AsRawFd;

    let val: libc::c_int = mark as libc::c_int;
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("setsockopt(SO_MARK) failed");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_so_mark(_sock: &Socket, _mark: u32) -> Result<()> {
    bail!("SO_MARK is only supported on Linux")
}

/// Binds a TCP listener configured with `IP_TRANSPARENT` (and optional `SO_MARK`).
pub fn bind_tproxy_tcp_listener(
    addr: SocketAddr,
    v6only: bool,
    mark: Option<u32>,
) -> Result<TcpListener> {
    bind_tproxy_tcp_listener_with_options(addr, v6only, mark, None)
}

/// Binds a TCP listener configured with `IP_TRANSPARENT`, optional `SO_MARK`,
/// and optional inbound `SocketOptions` (`interface`, `tcpCongestion`, etc.).
pub fn bind_tproxy_tcp_listener_with_options(
    addr: SocketAddr,
    v6only: bool,
    mark: Option<u32>,
    options: Option<&crate::config::SocketOptions>,
) -> Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    let _ = sock.set_tcp_nodelay(true);
    if addr.is_ipv6() {
        sock.set_only_v6(v6only)?;
    }
    set_ip_transparent(&sock, addr.is_ipv6())?;
    #[cfg(target_os = "linux")]
    if addr.is_ipv6() && !v6only {
        set_ip_transparent(&sock, false)?;
    }
    if let Some(opts) = options {
        crate::address::apply_tcp_listener_options(&sock, opts)?;
    }
    if let Some(m) = mark
        && m != 0
    {
        set_so_mark(&sock, m)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())
        .with_context(|| format!("bind TPROXY TCP listener on {addr}"))?;
    sock.listen(crate::LISTEN_BACKLOG)?;
    Ok(TcpListener::from_std(sock.into())?)
}

/// Binds a UDP socket configured with `IP_TRANSPARENT` and `IP_RECVORIGDSTADDR`
/// (and optional `SO_MARK`).
pub fn bind_tproxy_udp_socket(
    addr: SocketAddr,
    v6only: bool,
    mark: Option<u32>,
) -> Result<UdpSocket> {
    bind_tproxy_udp_socket_with_options(addr, v6only, mark, None)
}

/// Binds a UDP socket configured with `IP_TRANSPARENT`, `IP_RECVORIGDSTADDR`,
/// optional `SO_MARK`, and optional inbound `SocketOptions`.
pub fn bind_tproxy_udp_socket_with_options(
    addr: SocketAddr,
    v6only: bool,
    mark: Option<u32>,
    options: Option<&crate::config::SocketOptions>,
) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        sock.set_only_v6(v6only)?;
    }
    set_ip_transparent(&sock, addr.is_ipv6())?;
    set_recv_orig_dst_addr(&sock, addr.is_ipv6())?;
    #[cfg(target_os = "linux")]
    if addr.is_ipv6() && !v6only {
        set_ip_transparent(&sock, false)?;
        set_recv_orig_dst_addr(&sock, false)?;
    }
    if let Some(opts) = options {
        crate::address::apply_udp_socket_options(&sock, opts)?;
    }
    if let Some(m) = mark
        && m != 0
    {
        set_so_mark(&sock, m)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())
        .with_context(|| format!("bind TPROXY UDP socket on {addr}"))?;
    Ok(UdpSocket::from_std(sock.into())?)
}

/// Binds a transparent UDP reply socket to `orig_dst` (setting `IP_TRANSPARENT`
/// / `IPV6_TRANSPARENT`, `SO_REUSEADDR`, and optional outbound bypass `SO_MARK`)
/// so TPROXY UDP replies originate from the client's original destination.
pub fn bind_tproxy_udp_reply_socket(orig_dst: SocketAddr, mark: Option<u32>) -> Result<UdpSocket> {
    let orig_dst = SocketAddr::new(orig_dst.ip().to_canonical(), orig_dst.port());
    let sock = Socket::new(
        Domain::for_address(orig_dst),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    sock.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    {
        let _ = sock.set_reuse_port(true);
    }
    if orig_dst.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    set_ip_transparent(&sock, orig_dst.is_ipv6())?;
    if let Some(m) = mark
        && m != 0
    {
        set_so_mark(&sock, m)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&orig_dst.into())
        .with_context(|| format!("bind TPROXY UDP reply socket on {orig_dst}"))?;
    Ok(UdpSocket::from_std(sock.into())?)
}

/// Recovers the original destination of a transparently redirected TCP stream
/// using the configured interception `mode`.
///
/// In [`RedirectMode::Tproxy`] mode, Linux exposes the original destination
/// directly via `stream.local_addr()`, so `getsockopt(SO_ORIGINAL_DST)` /
/// `IP6T_SO_ORIGINAL_DST` is skipped entirely.
///
/// In [`RedirectMode::Redirect`] mode, queries `SO_ORIGINAL_DST` /
/// `IP6T_SO_ORIGINAL_DST` and falls back to `stream.local_addr()`.
#[cfg(target_os = "linux")]
pub fn original_dst_tcp_for_mode(stream: &TcpStream, mode: RedirectMode) -> Option<SocketAddr> {
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;

    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    let local = stream.local_addr().ok()?;
    let canonical_ip = local.ip().to_canonical();
    if mode == RedirectMode::Tproxy {
        return Some(SocketAddr::new(canonical_ip, local.port()));
    }

    let fd = stream.as_raw_fd();
    if canonical_ip.is_ipv4() {
        let mut addr = MaybeUninit::<libc::sockaddr_in>::uninit();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                SO_ORIGINAL_DST,
                addr.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 && (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() {
            let addr = unsafe { addr.assume_init() };
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            if port != 0 {
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
    } else {
        let mut addr = MaybeUninit::<libc::sockaddr_in6>::uninit();
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                IP6T_SO_ORIGINAL_DST,
                addr.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 && (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() {
            let addr = unsafe { addr.assume_init() };
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            if port != 0 {
                return Some(SocketAddr::new(IpAddr::V6(ip), port));
            }
        }
    }
    Some(SocketAddr::new(canonical_ip, local.port()))
}

/// Non-Linux implementation of [`original_dst_tcp_for_mode`].
#[cfg(not(target_os = "linux"))]
pub fn original_dst_tcp_for_mode(stream: &TcpStream, _mode: RedirectMode) -> Option<SocketAddr> {
    let local = stream.local_addr().ok()?;
    Some(SocketAddr::new(local.ip().to_canonical(), local.port()))
}

/// Recovers the original destination of a transparently redirected TCP stream.
///
/// On Linux, queries `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` (for
/// `REDIRECT` mode) and falls back to `stream.local_addr()` (which holds the
/// original destination in `TPROXY` mode). Callers that know the active
/// [`RedirectMode`] should prefer [`original_dst_tcp_for_mode`] to avoid the
/// failing `getsockopt` syscall in [`RedirectMode::Tproxy`] mode.
pub fn original_dst_tcp(stream: &TcpStream) -> Option<SocketAddr> {
    original_dst_tcp_for_mode(stream, RedirectMode::Redirect)
}

/// Parses a raw `sockaddr_in` (16 bytes, `AF_INET`) payload from an
/// `IP_ORIGDSTADDR` control message.
///
/// Layout (Linux `struct sockaddr_in`):
/// - bytes 0..2: `sin_family` (host endianness, `AF_INET`)
/// - bytes 2..4: `sin_port` (network byte order / big-endian)
/// - bytes 4..8: `sin_addr` (4 bytes IPv4)
pub fn parse_orig_dst_v4(data: &[u8]) -> Option<SocketAddr> {
    if data.len() < 8 {
        return None;
    }
    let port = u16::from_be_bytes([data[2], data[3]]);
    if port == 0 {
        return None;
    }
    let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
    Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

/// Parses a raw `sockaddr_in6` (28 bytes, `AF_INET6`) payload from an
/// `IPV6_ORIGDSTADDR` control message.
///
/// Layout (Linux `struct sockaddr_in6`):
/// - bytes 0..2: `sin6_family`
/// - bytes 2..4: `sin6_port` (big-endian)
/// - bytes 4..8: `sin6_flowinfo`
/// - bytes 8..24: `sin6_addr` (16 bytes IPv6)
/// - bytes 24..28: `sin6_scope_id` (optional when buffer is 24 bytes)
pub fn parse_orig_dst_v6(data: &[u8]) -> Option<SocketAddr> {
    if data.len() < 24 {
        return None;
    }
    let port = u16::from_be_bytes([data[2], data[3]]);
    if port == 0 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&data[8..24]);
    let ip = Ipv6Addr::from(octets);
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(SocketAddr::V4(SocketAddrV4::new(v4, port)));
    }
    let flowinfo = u32::from_ne_bytes([data[4], data[5], data[6], data[7]]);
    let scope_id = if data.len() >= 28 {
        u32::from_ne_bytes([data[24], data[25], data[26], data[27]])
    } else {
        0
    };
    Some(SocketAddr::V6(SocketAddrV6::new(
        ip, port, flowinfo, scope_id,
    )))
}

/// Dispatches an ancillary control message `(cmsg_level, cmsg_type, data)` to
/// [`parse_orig_dst_v4`] or [`parse_orig_dst_v6`].
pub fn parse_orig_dst_cmsg(level: i32, ty: i32, data: &[u8]) -> Option<SocketAddr> {
    // Linux constants: SOL_IP = 0, IP_ORIGDSTADDR = 20, SOL_IPV6 = 41, IPV6_ORIGDSTADDR = 74.
    const LINUX_SOL_IP: i32 = 0;
    const LINUX_IP_ORIGDSTADDR: i32 = 20;
    const LINUX_SOL_IPV6: i32 = 41;
    const LINUX_IPV6_ORIGDSTADDR: i32 = 74;

    match (level, ty) {
        (LINUX_SOL_IP, LINUX_IP_ORIGDSTADDR) => parse_orig_dst_v4(data),
        (LINUX_SOL_IPV6, LINUX_IPV6_ORIGDSTADDR) => parse_orig_dst_v6(data),
        _ => None,
    }
}

/// Default batch size for [`UdpRecvBatch`] (`recvmmsg` on Linux).
pub const DEFAULT_RECV_BATCH_SIZE: usize = 32;

const DEFAULT_MAX_DATAGRAM: usize = 65_535;

/// Computes a 64-byte cache-line-aligned slot stride that avoids exact 4 KiB
/// multiples to prevent L1d/L2 cache-set aliasing across consecutive batch slots.
#[inline]
fn compute_slot_stride(buf_size: usize) -> usize {
    let buf_size = buf_size.max(1);
    let mut stride = buf_size
        .checked_add(63)
        .expect("UdpRecvBatch slot stride overflow")
        & !63;
    if stride % 4096 == 0 {
        stride = stride
            .checked_add(64)
            .expect("UdpRecvBatch slot stride overflow");
    }
    stride
}

#[cfg(not(target_os = "linux"))]
struct UninitSliceBuf<'a> {
    buf: &'a mut [std::mem::MaybeUninit<u8>],
    written: usize,
}

#[cfg(not(target_os = "linux"))]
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

/// Properly aligned ancillary-data scratch buffer for `recvmsg` / `recvmmsg`.
/// Held inside `MaybeUninit` so we never zero-fill it per datagram.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[repr(C)]
struct CmsgBuf {
    _align: [libc::cmsghdr; 0],
    bytes: [std::mem::MaybeUninit<u8>; 128],
}

/// A single datagram yielded by [`UdpRecvBatch::iter`] or [`UdpRecvBatch::get`].
#[derive(Clone, Copy, Debug)]
pub struct RecvPacket<'a> {
    pub data: &'a [u8],
    pub peer: SocketAddr,
    pub orig_dst: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug)]
struct ParsedMeta {
    slot: usize,
    len: usize,
    peer: SocketAddr,
    orig_dst: Option<SocketAddr>,
}

/// Heap-allocated buffer owned by raw pointer rather than `Box<[T]>` so moving
/// [`UdpRecvBatch`] by value or borrowing slices after `recvmmsg` never retags
/// or invalidates the raw pointers cached in `iovec` / `mmsghdr`.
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

/// Reusable batched UDP receiver backed by Linux `recvmmsg` with `MaybeUninit`
/// payload, peer-address, and ancillary-data buffers (falling back to
/// `poll_recv_from` + non-blocking `try_recv_buf_from` draining into
/// `MaybeUninit` buffers on non-Linux platforms).
///
/// Allocates all scratch buffers once and pre-initializes invariant `iovec` /
/// `mmsghdr` pointers in the constructor so the receive loop performs zero
/// per-call zero-initialization, zero per-packet heap allocations, and zero
/// work on `EAGAIN` retries.
pub struct UdpRecvBatch {
    batch_size: usize,
    buf_size: usize,
    slot_stride: usize,
    parsed: Vec<ParsedMeta>,
    #[cfg(target_os = "linux")]
    with_orig_dst: bool,
    #[cfg(target_os = "linux")]
    dirty_slots: usize,
    // Drop order: `headers` -> `iovecs` -> backing buffers (`payloads`, `addrs`, `cmsgs`).
    #[cfg(target_os = "linux")]
    headers: Box<[libc::mmsghdr]>,
    #[cfg(target_os = "linux")]
    iovecs: RawBuf<libc::iovec>,
    payloads: RawBuf<std::mem::MaybeUninit<u8>>,
    #[cfg(target_os = "linux")]
    addrs: RawBuf<std::mem::MaybeUninit<libc::sockaddr_storage>>,
    #[cfg(target_os = "linux")]
    cmsgs: RawBuf<std::mem::MaybeUninit<CmsgBuf>>,
}

// SAFETY: `UdpRecvBatch` uniquely owns all backing buffers referenced by its
// Linux `iovec`/`mmsghdr` scratch arrays; raw pointers into those heap buffers
// are initialized once in the constructor and only dereferenced synchronously
// inside `&mut self` calls to `recv_from`.
#[cfg(target_os = "linux")]
unsafe impl Send for UdpRecvBatch {}

impl UdpRecvBatch {
    /// Creates a reusable batch receiver for up to `batch_size` datagrams of up
    /// to `max_datagram` bytes each, capturing Linux `IP_ORIGDSTADDR` /
    /// `IPV6_ORIGDSTADDR` ancillary control data when available.
    pub fn new(batch_size: usize, max_datagram: usize) -> Self {
        Self::with_orig_dst(batch_size, max_datagram, true)
    }

    /// Creates a reusable batch receiver that skips ancillary
    /// original-destination buffers (`msg_control = NULL`, zero `cmsgs`
    /// allocation on Linux). Prefer this when callers do not use `orig_dst`.
    pub fn new_without_orig_dst(batch_size: usize, max_datagram: usize) -> Self {
        Self::with_orig_dst(batch_size, max_datagram, false)
    }

    fn with_orig_dst(batch_size: usize, max_datagram: usize, with_orig_dst: bool) -> Self {
        let buf_size = max_datagram.max(1);
        let slot_stride = compute_slot_stride(buf_size);
        let effective_batch = batch_size.max(1);
        #[cfg(not(target_os = "linux"))]
        let _ = with_orig_dst;
        let total_bytes = effective_batch
            .checked_mul(slot_stride)
            .expect("UdpRecvBatch buffer size overflow");
        let payloads = RawBuf::from_boxed_slice(Box::new_uninit_slice(total_bytes));

        #[cfg(target_os = "linux")]
        {
            let mut batch = Self {
                batch_size: effective_batch,
                buf_size,
                slot_stride,
                parsed: Vec::with_capacity(effective_batch),
                with_orig_dst,
                dirty_slots: 0,
                headers: vec![unsafe { std::mem::zeroed::<libc::mmsghdr>() }; effective_batch]
                    .into_boxed_slice(),
                iovecs: RawBuf::from_boxed_slice(
                    vec![
                        libc::iovec {
                            iov_base: std::ptr::null_mut(),
                            iov_len: 0,
                        };
                        effective_batch
                    ]
                    .into_boxed_slice(),
                ),
                payloads,
                addrs: RawBuf::from_boxed_slice(Box::new_uninit_slice(effective_batch)),
                cmsgs: RawBuf::from_boxed_slice(Box::new_uninit_slice(if with_orig_dst {
                    effective_batch
                } else {
                    0
                })),
            };
            batch.init_headers();
            batch
        }

        #[cfg(not(target_os = "linux"))]
        {
            Self {
                batch_size: effective_batch,
                buf_size,
                slot_stride,
                parsed: Vec::with_capacity(effective_batch),
                payloads,
            }
        }
    }

    /// Creates a batch receiver with [`DEFAULT_RECV_BATCH_SIZE`] slots and
    /// 65,535-byte payload buffers.
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_RECV_BATCH_SIZE, DEFAULT_MAX_DATAGRAM)
    }

    /// Maximum number of datagrams this receiver can read per syscall.
    pub fn batch_capacity(&self) -> usize {
        self.batch_size
    }

    /// Number of valid datagrams populated by the most recent [`Self::recv_from`].
    pub fn len(&self) -> usize {
        self.parsed.len()
    }

    /// Whether the most recent [`Self::recv_from`] yielded zero valid datagrams.
    pub fn is_empty(&self) -> bool {
        self.parsed.is_empty()
    }

    /// Returns the `index`-th datagram from the most recent batch.
    pub fn get(&self, index: usize) -> Option<RecvPacket<'_>> {
        let meta = *self.parsed.get(index)?;
        Some(self.packet_from_meta(meta))
    }

    /// Iterates over all valid datagrams received in the most recent batch.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = RecvPacket<'_>> {
        self.parsed.iter().map(|&meta| self.packet_from_meta(meta))
    }

    #[inline]
    fn packet_from_meta(&self, meta: ParsedMeta) -> RecvPacket<'_> {
        let offset = meta.slot * self.slot_stride;
        // SAFETY: `recv_from` verified that the kernel wrote `meta.len <= self.buf_size`
        // bytes into `self.payloads[offset..offset + meta.len]`.
        let data = unsafe {
            std::slice::from_raw_parts(self.payloads.as_ptr().add(offset).cast::<u8>(), meta.len)
        };
        RecvPacket {
            data,
            peer: meta.peer,
            orig_dst: meta.orig_dst,
        }
    }

    #[cfg(target_os = "linux")]
    fn init_headers(&mut self) {
        let count = self.batch_size;
        let buf_size = self.buf_size;
        let slot_stride = self.slot_stride;
        let with_orig_dst = self.with_orig_dst;
        let payloads_ptr = self.payloads.as_mut_ptr();
        let iovecs_ptr = self.iovecs.as_mut_ptr();
        let addrs_ptr = self.addrs.as_mut_ptr();
        let cmsgs_ptr = self.cmsgs.as_mut_ptr();
        let namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        for i in 0..count {
            // SAFETY: `i < count == self.batch_size`; `payloads` has `count * slot_stride`
            // elements, `iovecs` and `addrs` have `count` elements, and `cmsgs` has
            // `count` elements whenever `with_orig_dst` is true. All four buffers are
            // owned by `RawBuf`, so moving `self` never invalidates these heap pointers.
            unsafe {
                let iov = iovecs_ptr.add(i);
                iov.write(libc::iovec {
                    iov_base: payloads_ptr.add(i * slot_stride).cast(),
                    iov_len: buf_size,
                });
                let hdr = &mut self.headers[i];
                hdr.msg_hdr.msg_name = addrs_ptr.add(i).cast();
                hdr.msg_hdr.msg_namelen = namelen;
                hdr.msg_hdr.msg_iov = iov;
                hdr.msg_hdr.msg_iovlen = 1 as _;
                if with_orig_dst {
                    hdr.msg_hdr.msg_control = cmsgs_ptr.add(i).cast();
                    hdr.msg_hdr.msg_controllen = std::mem::size_of::<CmsgBuf>() as _;
                } else {
                    hdr.msg_hdr.msg_control = std::ptr::null_mut();
                    hdr.msg_hdr.msg_controllen = 0 as _;
                }
                hdr.msg_hdr.msg_flags = 0;
                hdr.msg_len = 0;
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn reset_dirty_headers(&mut self) {
        let dirty = self.dirty_slots;
        if dirty == 0 {
            return;
        }
        let namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if self.with_orig_dst {
            let controllen = std::mem::size_of::<CmsgBuf>() as _;
            for hdr in &mut self.headers[..dirty] {
                hdr.msg_hdr.msg_namelen = namelen;
                hdr.msg_hdr.msg_controllen = controllen;
                hdr.msg_hdr.msg_flags = 0;
                hdr.msg_len = 0;
            }
        } else {
            for hdr in &mut self.headers[..dirty] {
                hdr.msg_hdr.msg_namelen = namelen;
                hdr.msg_hdr.msg_flags = 0;
                hdr.msg_len = 0;
            }
        }
        self.dirty_slots = 0;
    }

    /// Receives a batch of datagrams (along with peer and optional original
    /// destination addresses on Linux) into the internal `MaybeUninit` buffers.
    ///
    /// Cancellation-safe: if cancelled while waiting for socket readability, no
    /// datagrams have been read from the kernel queue.
    #[cfg(target_os = "linux")]
    pub async fn recv_from(&mut self, socket: &UdpSocket) -> Result<usize> {
        use std::os::fd::AsRawFd;

        self.parsed.clear();
        let fd = socket.as_raw_fd();
        let with_orig_dst = self.with_orig_dst;
        let received = socket
            .async_io(tokio::io::Interest::READABLE, || {
                loop {
                    self.reset_dirty_headers();
                    let n = unsafe {
                        libc::recvmmsg(
                            fd,
                            self.headers.as_mut_ptr(),
                            self.batch_size as libc::c_uint,
                            libc::MSG_DONTWAIT as _,
                            std::ptr::null_mut(),
                        )
                    };
                    if n < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            self.dirty_slots = self.batch_size;
                            continue;
                        }
                        if err.kind() != std::io::ErrorKind::WouldBlock {
                            self.dirty_slots = self.batch_size;
                        }
                        return Err(err);
                    }
                    if n == 0 {
                        return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                    }
                    let received = (n as usize).min(self.batch_size);
                    self.dirty_slots = received;
                    return Ok(received);
                }
            })
            .await
            .context(if with_orig_dst {
                "recvmmsg(IP_ORIGDSTADDR) failed"
            } else {
                "recvmmsg failed"
            })?;

        for i in 0..received {
            let msg_hdr = &self.headers[i].msg_hdr;
            let len = (self.headers[i].msg_len as usize).min(self.buf_size);
            let peer = unsafe {
                sockaddr_from_raw(
                    self.addrs.as_ptr().add(i).cast::<libc::sockaddr_storage>(),
                    msg_hdr.msg_namelen as usize,
                )
            };
            let Some(peer) = peer else {
                continue;
            };
            let orig_dst = if with_orig_dst {
                unsafe { extract_orig_dst(msg_hdr) }
            } else {
                None
            };
            self.parsed.push(ParsedMeta {
                slot: i,
                len,
                peer,
                orig_dst,
            });
        }
        Ok(self.parsed.len())
    }

    /// Non-Linux fallback receiving a first datagram via `poll_recv_from` into
    /// slot 0 and draining up to `batch_size - 1` additional ready datagrams
    /// via non-blocking `try_recv_buf_from`. Cancellation-safe.
    #[cfg(not(target_os = "linux"))]
    pub async fn recv_from(&mut self, socket: &UdpSocket) -> Result<usize> {
        self.parsed.clear();
        let buf_size = self.buf_size;
        let slot_stride = self.slot_stride;
        let batch_size = self.batch_size;
        {
            let mut read_buf =
                tokio::io::ReadBuf::uninit(&mut self.payloads.as_mut_slice()[..buf_size]);
            let peer = std::future::poll_fn(|cx| socket.poll_recv_from(cx, &mut read_buf))
                .await
                .context("UDP recv_from failed")?;
            let len = read_buf.filled().len();
            self.parsed.push(ParsedMeta {
                slot: 0,
                len,
                peer,
                orig_dst: None,
            });
        }
        for slot in 1..batch_size {
            let offset = slot * slot_stride;
            loop {
                let mut uninit_buf = UninitSliceBuf {
                    buf: &mut self.payloads.as_mut_slice()[offset..offset + buf_size],
                    written: 0,
                };
                match socket.try_recv_buf_from(&mut uninit_buf) {
                    Ok((len, peer)) => {
                        self.parsed.push(ParsedMeta {
                            slot,
                            len: len.min(buf_size),
                            peer,
                            orig_dst: None,
                        });
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(self.parsed.len()),
                }
            }
        }
        Ok(self.parsed.len())
    }
}

/// Receives a UDP datagram along with its peer address and (on Linux with
/// `IP_RECVORIGDSTADDR`) its original destination address.
///
/// Uses `MaybeUninit` for `sockaddr_storage` and the ancillary control buffer
/// to avoid per-call zero-initialization. For high-throughput UDP receive
/// loops, prefer [`UdpRecvBatch`] to amortize syscalls with `recvmmsg`.
#[cfg(target_os = "linux")]
pub async fn recv_from_with_orig_dst(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> Result<(usize, SocketAddr, Option<SocketAddr>)> {
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;

    let fd = socket.as_raw_fd();
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            let mut src_storage = MaybeUninit::<libc::sockaddr_storage>::uninit();
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut cmsg_buf = MaybeUninit::<CmsgBuf>::uninit();
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            let n = loop {
                msg.msg_name = src_storage.as_mut_ptr().cast();
                msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1 as _;
                msg.msg_control = cmsg_buf.as_mut_ptr().cast();
                msg.msg_controllen = std::mem::size_of::<CmsgBuf>() as _;
                msg.msg_flags = 0;

                let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
                if n >= 0 {
                    break n as usize;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            };

            let peer = unsafe { sockaddr_from_raw(src_storage.as_ptr(), msg.msg_namelen as usize) }
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid peer sockaddr")
                })?;

            let orig_dst = unsafe { extract_orig_dst(&msg) };
            Ok((n, peer, orig_dst))
        })
        .await
        .context("recvmsg(IP_ORIGDSTADDR) failed")
}

#[cfg(target_os = "linux")]
unsafe fn sockaddr_from_raw(
    storage: *const libc::sockaddr_storage,
    namelen: usize,
) -> Option<SocketAddr> {
    if namelen < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    // SAFETY: The kernel wrote at least `sa_family_t` bytes into `storage`.
    let family = unsafe { std::ptr::addr_of!((*storage).ss_family).read() } as libc::c_int;
    match family {
        libc::AF_INET => {
            if namelen < std::mem::size_of::<libc::sockaddr_in>() {
                return None;
            }
            // SAFETY: `namelen >= size_of::<sockaddr_in>()` guarantees full initialization.
            let sin = unsafe { std::ptr::read(storage.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            if namelen < std::mem::size_of::<libc::sockaddr_in6>() {
                return None;
            }
            // SAFETY: `namelen >= size_of::<sockaddr_in6>()` guarantees full initialization.
            let sin6 = unsafe { std::ptr::read(storage.cast::<libc::sockaddr_in6>()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
unsafe fn extract_orig_dst(msg: &libc::msghdr) -> Option<SocketAddr> {
    let controllen = msg.msg_controllen as usize;
    if controllen == 0 || msg.msg_control.is_null() {
        return None;
    }
    let cmsg_end = (msg.msg_control as usize).saturating_add(controllen);
    let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        let level = unsafe { (*cmsg).cmsg_level };
        let ty = unsafe { (*cmsg).cmsg_type };
        let total_len = unsafe { (*cmsg).cmsg_len } as usize;
        if total_len >= hdr_len {
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
            let data_len = total_len - hdr_len;
            if (data_ptr as usize).saturating_add(data_len) <= cmsg_end {
                let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
                if let Some(addr) = parse_orig_dst_cmsg(level, ty, data) {
                    return Some(addr);
                }
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub async fn recv_from_with_orig_dst(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> Result<(usize, SocketAddr, Option<SocketAddr>)> {
    let (len, peer) = socket.recv_from(buf).await?;
    Ok((len, peer, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_invalid_values() {
        let valid = AutoRedirectConfig::default();
        assert!(valid.validate().is_ok());

        let bad_table = AutoRedirectConfig {
            table_name: "bad table; drop".into(),
            ..Default::default()
        };
        assert!(bad_table.validate().is_err());

        let zero_port = AutoRedirectConfig {
            tproxy_port: 0,
            ..Default::default()
        };
        assert!(zero_port.validate().is_err());

        let same_mark = AutoRedirectConfig {
            fwmark: 255,
            bypass_mark: 255,
            ..Default::default()
        };
        assert!(same_mark.validate().is_err());

        let zero_dns = AutoRedirectConfig {
            dns_hijack_port: Some(0),
            ..Default::default()
        };
        assert!(zero_dns.validate().is_err());

        let bad_iface = AutoRedirectConfig {
            interfaces: vec!["eth0;rm -rf /".into()],
            ..Default::default()
        };
        assert!(bad_iface.validate().is_err());
    }

    #[test]
    fn renders_tproxy_nftables_ruleset() {
        let cfg = AutoRedirectConfig {
            enabled: true,
            mode: RedirectMode::Tproxy,
            tproxy_port: 12345,
            fwmark: 0x1,
            route_table: 100,
            bypass_mark: 0xff,
            table_name: "xrust_tproxy".into(),
            enable_ipv6: true,
            enable_udp: true,
            dns_hijack_port: Some(1053),
            bypass_cidrs: vec!["10.0.0.0/8".parse().unwrap(), "fc00::/7".parse().unwrap()],
            interfaces: vec!["eth0".into()],
            exclude_uids: vec![0, 1000],
        };
        let mgr = NftablesRedirect::new(cfg).unwrap();
        let script = mgr.render_ruleset();

        assert!(script.contains("table inet xrust_tproxy"));
        assert!(script.contains("flush table inet xrust_tproxy"));
        assert!(script.contains("10.0.0.0/8"));
        assert!(script.contains("fc00::/7"));
        assert!(script.contains("meta mark 0xff return"));
        assert!(script.contains("meta skuid 0 return"));
        assert!(script.contains("meta skuid 1000 return"));
        assert!(!script.contains(" tproxy to :"));
        assert!(script.contains("iifname { \"eth0\" } meta l4proto { tcp, udp } th dport 53 tproxy ip to :1053 meta mark set 0x1 accept"));
        assert!(script.contains("iifname { \"eth0\" } meta l4proto { tcp, udp } th dport 53 tproxy ip6 to :1053 meta mark set 0x1 accept"));
        assert!(script.contains("iifname \"lo\" meta mark 0x1 meta l4proto { tcp, udp } th dport 53 tproxy ip to :1053 accept"));
        assert!(script.contains("iifname \"lo\" meta mark 0x1 meta l4proto { tcp, udp } th dport 53 tproxy ip6 to :1053 accept"));
        assert!(script.contains("iifname { \"eth0\" } meta l4proto { tcp, udp } tproxy ip to :12345 meta mark set 0x1 accept"));
        assert!(script.contains("iifname { \"eth0\" } meta l4proto { tcp, udp } tproxy ip6 to :12345 meta mark set 0x1 accept"));
        assert!(script.contains(
            "iifname \"lo\" meta mark 0x1 meta l4proto { tcp, udp } tproxy ip to :12345 accept"
        ));
        assert!(script.contains(
            "iifname \"lo\" meta mark 0x1 meta l4proto { tcp, udp } tproxy ip6 to :12345 accept"
        ));
        assert_eq!(
            mgr.render_cleanup_ruleset(),
            "delete table inet xrust_tproxy\n"
        );

        let ip_rules = mgr.render_ip_rules(false);
        assert_eq!(ip_rules.len(), 4);
        assert_eq!(
            ip_rules[0],
            vec!["ip", "-4", "rule", "add", "fwmark", "0x1", "lookup", "100"]
        );
        assert_eq!(
            ip_rules[2],
            vec!["ip", "-6", "rule", "add", "fwmark", "0x1", "lookup", "100"]
        );
    }

    #[test]
    fn renders_ipv4_only_tproxy_ruleset_with_table_ip() {
        let cfg = AutoRedirectConfig {
            enabled: true,
            mode: RedirectMode::Tproxy,
            tproxy_port: 12345,
            fwmark: 0x1,
            route_table: 100,
            bypass_mark: 0xff,
            table_name: "xrust_v4".into(),
            enable_ipv6: false,
            enable_udp: true,
            dns_hijack_port: Some(1053),
            interfaces: vec!["eth0".into()],
            ..Default::default()
        };
        let mgr = NftablesRedirect::new(cfg).unwrap();
        let script = mgr.render_ruleset();

        assert!(script.starts_with("table ip xrust_v4\nflush table ip xrust_v4\n"));
        assert!(!script.contains("table inet"));
        assert!(!script.contains("bypass_v6"));
        assert!(!script.contains("ip6"));
        assert!(script.contains("iifname { \"eth0\" } meta l4proto { tcp, udp } th dport 53 tproxy to :1053 meta mark set 0x1 accept"));
        assert!(script.contains("iifname \"lo\" meta mark 0x1 meta l4proto { tcp, udp } th dport 53 tproxy to :1053 accept"));
        assert!(script.contains("iifname { \"eth0\" } meta l4proto { tcp, udp } tproxy to :12345 meta mark set 0x1 accept"));
        assert!(script.contains(
            "iifname \"lo\" meta mark 0x1 meta l4proto { tcp, udp } tproxy to :12345 accept"
        ));
        assert_eq!(mgr.render_cleanup_ruleset(), "delete table ip xrust_v4\n");
        assert_eq!(mgr.render_ip_rules(false).len(), 2);
    }

    #[test]
    fn renders_tproxy_interfaces_including_lo_without_duplicate_lo_rule() {
        let cfg = AutoRedirectConfig {
            enabled: true,
            mode: RedirectMode::Tproxy,
            tproxy_port: 12345,
            enable_ipv6: true,
            dns_hijack_port: Some(5353),
            interfaces: vec!["eth0".into(), "lo".into()],
            ..Default::default()
        };
        let mgr = NftablesRedirect::new(cfg).unwrap();
        let script = mgr.render_ruleset();

        assert!(script.contains("iifname { \"eth0\", \"lo\" }"));
        assert!(!script.contains("iifname \"lo\" meta mark"));
    }

    #[test]
    fn renders_redirect_nftables_ruleset() {
        let cfg = AutoRedirectConfig {
            enabled: true,
            mode: RedirectMode::Redirect,
            tproxy_port: 12346,
            enable_ipv6: false,
            dns_hijack_port: Some(5353),
            ..Default::default()
        };
        let mgr = NftablesRedirect::new(cfg).unwrap();
        let script = mgr.render_ruleset();

        assert!(script.starts_with("table ip xrust_tproxy\nflush table ip xrust_tproxy\n"));
        assert!(!script.contains("table inet"));
        assert!(!script.contains("ip6"));
        assert_eq!(
            mgr.render_cleanup_ruleset(),
            "delete table ip xrust_tproxy\n"
        );
        assert!(script.contains("type nat hook prerouting priority dstnat;"));
        assert!(script.contains("meta l4proto tcp redirect to :12346"));
        assert!(script.contains("th dport 53 redirect to :5353"));
        assert!(!script.contains(" tproxy "));
        assert!(mgr.render_ip_rules(false).is_empty());
    }

    #[test]
    fn apply_with_dedups_stale_ip_rules_and_rolls_back_on_partial_failure() {
        let cfg = AutoRedirectConfig {
            enabled: true,
            mode: RedirectMode::Tproxy,
            enable_ipv6: true,
            ..Default::default()
        };

        // 1. Stale IPv4 rules are drained before add; IPv6 rule add fails ->
        //    only IPv4 route and IPv4 rule are rolled back in reverse order.
        let mut mgr = NftablesRedirect::new(cfg.clone()).unwrap();
        let mut log: Vec<Vec<String>> = Vec::new();
        let mut stale_v4_remaining = 2usize;
        let err = mgr
            .apply_with(
                |cmd| {
                    log.push(cmd.to_vec());
                    if cmd[1] == "-4" && cmd[2] == "rule" && cmd[3] == "del" {
                        if stale_v4_remaining > 0 {
                            stale_v4_remaining -= 1;
                            return Ok(());
                        }
                        if log.iter().any(|c| c[1] == "-4" && c[3] == "add") {
                            return Ok(());
                        }
                        bail!("no such rule");
                    }
                    if cmd[1] == "-6" && cmd[2] == "rule" && cmd[3] == "del" {
                        bail!("no such rule");
                    }
                    if cmd[1] == "-6" && cmd[2] == "rule" && cmd[3] == "add" {
                        bail!("ipv6 disabled");
                    }
                    Ok(())
                },
                |_| panic!("nft must not run after ip failure"),
            )
            .unwrap_err();
        assert!(err.to_string().contains("ipv6 disabled"));
        assert!(!mgr.is_applied());
        assert_eq!(stale_v4_remaining, 0);
        // The last two commands must be reverse-order rollback of step 2 then step 1.
        let n = log.len();
        assert_eq!(log[n - 2][..4], ["ip", "-4", "route", "del"]);
        assert_eq!(log[n - 1][..4], ["ip", "-4", "rule", "del"]);

        // 2. All ip steps succeed, nft fails -> all 4 ip steps rolled back in reverse order.
        let mut mgr = NftablesRedirect::new(cfg.clone()).unwrap();
        let mut log: Vec<Vec<String>> = Vec::new();
        let err = mgr
            .apply_with(
                |cmd| {
                    log.push(cmd.to_vec());
                    if cmd[2] == "rule" && cmd[3] == "del" {
                        // Fail pre-clean (no stale rules) before any add; succeed during rollback.
                        if !log.iter().any(|c| c[1] == cmd[1] && c[3] == "add") {
                            bail!("no such rule");
                        }
                    }
                    Ok(())
                },
                |_| bail!("nft syntax error"),
            )
            .unwrap_err();
        assert!(err.to_string().contains("nft syntax error"));
        assert!(!mgr.is_applied());
        let n = log.len();
        assert_eq!(log[n - 4][..4], ["ip", "-6", "route", "del"]);
        assert_eq!(log[n - 3][..4], ["ip", "-6", "rule", "del"]);
        assert_eq!(log[n - 2][..4], ["ip", "-4", "route", "del"]);
        assert_eq!(log[n - 1][..4], ["ip", "-4", "rule", "del"]);

        // 3. Full success + cleanup_with deletes nft table and removes rules in reverse.
        let mut mgr = NftablesRedirect::new(cfg).unwrap();
        let mut nft_scripts = Vec::new();
        mgr.apply_with(
            |cmd| {
                if cmd[2] == "rule" && cmd[3] == "del" {
                    bail!("no stale rule");
                }
                Ok(())
            },
            |script| {
                nft_scripts.push(script.to_owned());
                Ok(())
            },
        )
        .unwrap();
        assert!(mgr.is_applied());
        let mut cleanup_log: Vec<Vec<String>> = Vec::new();
        let mut v4_rules = 1usize;
        let mut v6_rules = 1usize;
        mgr.cleanup_with(
            |cmd| {
                cleanup_log.push(cmd.to_vec());
                if cmd[1] == "-4" && cmd[2] == "rule" && cmd[3] == "del" {
                    if v4_rules > 0 {
                        v4_rules -= 1;
                        return Ok(());
                    }
                    bail!("done");
                }
                if cmd[1] == "-6" && cmd[2] == "rule" && cmd[3] == "del" {
                    if v6_rules > 0 {
                        v6_rules -= 1;
                        return Ok(());
                    }
                    bail!("done");
                }
                Ok(())
            },
            |script| {
                nft_scripts.push(script.to_owned());
                Ok(())
            },
        )
        .unwrap();
        assert!(!mgr.is_applied());
        assert_eq!(
            nft_scripts.last().unwrap(),
            "delete table inet xrust_tproxy\n"
        );
        assert_eq!(cleanup_log[0][..4], ["ip", "-6", "route", "del"]);
        assert_eq!(cleanup_log[1][..4], ["ip", "-6", "rule", "del"]);
        assert!(
            cleanup_log
                .iter()
                .any(|c| c[..4] == ["ip", "-4", "route", "del"])
        );
        assert!(
            cleanup_log
                .iter()
                .any(|c| c[..4] == ["ip", "-4", "rule", "del"])
        );
    }

    #[test]
    fn parses_orig_dst_v6_canonicalizes_ipv4_mapped_and_preserves_flowinfo_scope() {
        // IPv4-mapped IPv6 (::ffff:192.0.2.10:5353) canonicalizes to SocketAddr::V4.
        let mut mapped = [0u8; 28];
        mapped[2..4].copy_from_slice(&5353u16.to_be_bytes());
        let mapped_ip: Ipv6Addr = "::ffff:192.0.2.10".parse().unwrap();
        mapped[8..24].copy_from_slice(&mapped_ip.octets());
        assert_eq!(
            parse_orig_dst_v6(&mapped),
            Some(SocketAddr::V4("192.0.2.10:5353".parse().unwrap()))
        );

        // Link-local IPv6 with non-zero flowinfo and scope_id (28-byte sockaddr_in6).
        let mut ll = [0u8; 28];
        ll[2..4].copy_from_slice(&443u16.to_be_bytes());
        ll[4..8].copy_from_slice(&0x12345u32.to_ne_bytes());
        let ll_ip: Ipv6Addr = "fe80::1".parse().unwrap();
        ll[8..24].copy_from_slice(&ll_ip.octets());
        ll[24..28].copy_from_slice(&7u32.to_ne_bytes());
        assert_eq!(
            parse_orig_dst_v6(&ll),
            Some(SocketAddr::V6(SocketAddrV6::new(ll_ip, 443, 0x12345, 7)))
        );

        // 24-byte buffer omits scope_id (defaults to 0) while preserving flowinfo.
        assert_eq!(
            parse_orig_dst_v6(&ll[..24]),
            Some(SocketAddr::V6(SocketAddrV6::new(ll_ip, 443, 0x12345, 0)))
        );

        // Port 0 is rejected.
        let mut zero_port = ll;
        zero_port[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(parse_orig_dst_v6(&zero_port), None);
    }

    #[test]
    fn parses_orig_dst_cmsg_v4_and_v6() {
        // IPv4: 1.1.1.1:443
        let mut v4_buf = [0u8; 16];
        v4_buf[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4_buf[4..8].copy_from_slice(&[1, 1, 1, 1]);
        assert_eq!(
            parse_orig_dst_cmsg(0, 20, &v4_buf),
            Some("1.1.1.1:443".parse().unwrap())
        );

        // IPv6: [2606:4700:4700::1111]:853
        let mut v6_buf = [0u8; 28];
        v6_buf[2..4].copy_from_slice(&853u16.to_be_bytes());
        let ip6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        v6_buf[8..24].copy_from_slice(&ip6.octets());
        assert_eq!(
            parse_orig_dst_cmsg(41, 74, &v6_buf),
            Some("[2606:4700:4700::1111]:853".parse().unwrap())
        );

        // Truncated or unknown cmsg returns None.
        assert_eq!(parse_orig_dst_cmsg(0, 20, &v4_buf[..4]), None);
        assert_eq!(parse_orig_dst_cmsg(41, 74, &v6_buf[..10]), None);
        assert_eq!(parse_orig_dst_cmsg(99, 99, &v4_buf), None);
    }

    #[tokio::test]
    async fn original_dst_tcp_for_mode_returns_local_addr_in_both_modes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        assert_eq!(
            original_dst_tcp_for_mode(&server, RedirectMode::Tproxy),
            Some(addr)
        );
        assert_eq!(
            original_dst_tcp_for_mode(&server, RedirectMode::Redirect),
            Some(addr)
        );
        assert_eq!(original_dst_tcp(&server), Some(addr));
    }

    #[tokio::test]
    async fn udp_recv_batch_receives_datagrams_and_is_send() {
        fn assert_send<T: Send>() {}
        fn assert_future_send<F: std::future::Future + Send>(_: &F) {}
        assert_send::<UdpRecvBatch>();

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let payloads: &[&[u8]] = &[b"alpha", b"beta-packet", b"gamma"];
        for p in payloads {
            client.send_to(p, server_addr).await.unwrap();
        }

        let mut batch = UdpRecvBatch::new(8, 2048);
        let mut received = Vec::new();
        while received.len() < payloads.len() {
            let fut = batch.recv_from(&server);
            assert_future_send(&fut);
            let n = fut.await.unwrap();
            assert_eq!(n, batch.len());
            assert!(!batch.is_empty());
            for pkt in batch.iter() {
                assert_eq!(pkt.peer, client_addr);
                received.push(pkt.data.to_vec());
            }
        }
        assert_eq!(
            received,
            payloads.iter().map(|p| p.to_vec()).collect::<Vec<_>>()
        );

        // Second round verifies `reset_dirty_headers` reuses dirty slots cleanly.
        let round2: &[&[u8]] = &[b"delta", b"epsilon-2"];
        for p in round2 {
            client.send_to(p, server_addr).await.unwrap();
        }
        let mut received2 = Vec::new();
        while received2.len() < round2.len() {
            let n = batch.recv_from(&server).await.unwrap();
            assert_eq!(n, batch.len());
            for pkt in batch.iter() {
                assert_eq!(pkt.peer, client_addr);
                received2.push(pkt.data.to_vec());
            }
        }
        assert_eq!(
            received2,
            round2.iter().map(|p| p.to_vec()).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn udp_recv_batch_without_orig_dst_receives_datagrams_and_is_send() {
        fn assert_send<T: Send>() {}
        fn assert_future_send<F: std::future::Future + Send>(_: &F) {}
        assert_send::<UdpRecvBatch>();

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let batch = UdpRecvBatch::new_without_orig_dst(8, 2048);
        #[cfg(target_os = "linux")]
        {
            assert!(!batch.with_orig_dst);
            assert_eq!(batch.cmsgs.len, 0);
            assert_eq!(batch.dirty_slots, 0);
            assert!(
                batch
                    .headers
                    .iter()
                    .all(|h| h.msg_hdr.msg_control.is_null() && h.msg_hdr.msg_controllen == 0)
            );
        }

        let round1: &[&[u8]] = &[b"one", b"two-packet", b"three"];
        let round2: &[&[u8]] = &[b"four", b"five-again"];
        for p in round1 {
            client.send_to(p, server_addr).await.unwrap();
        }

        // Move `batch` by value across a task boundary to verify `Send` and
        // pointer stability of pre-initialized `iovec` / `mmsghdr` slots.
        let recv_task = tokio::spawn(async move {
            let mut batch = batch;
            let mut got1 = Vec::new();
            while got1.len() < round1.len() {
                let fut = batch.recv_from(&server);
                assert_future_send(&fut);
                let n = fut.await.unwrap();
                assert_eq!(n, batch.len());
                assert!(!batch.is_empty());
                for pkt in batch.iter() {
                    assert_eq!(pkt.peer, client_addr);
                    assert_eq!(pkt.orig_dst, None);
                    got1.push(pkt.data.to_vec());
                }
            }
            (batch, server, got1)
        });

        let (mut batch, server, got1) = recv_task.await.unwrap();
        assert_eq!(got1, round1.iter().map(|p| p.to_vec()).collect::<Vec<_>>());

        // Second round exercises `reset_dirty_headers` with `with_orig_dst == false`.
        for p in round2 {
            client.send_to(p, server_addr).await.unwrap();
        }
        let mut got2 = Vec::new();
        while got2.len() < round2.len() {
            let n = batch.recv_from(&server).await.unwrap();
            assert_eq!(n, batch.len());
            for pkt in batch.iter() {
                assert_eq!(pkt.peer, client_addr);
                assert_eq!(pkt.orig_dst, None);
                got2.push(pkt.data.to_vec());
            }
        }
        assert_eq!(got2, round2.iter().map(|p| p.to_vec()).collect::<Vec<_>>());
    }

    #[test]
    fn udp_recv_batch_slot_stride_is_aligned_and_avoids_4k_aliasing() {
        assert_eq!(compute_slot_stride(1), 64);
        assert_eq!(compute_slot_stride(64), 64);
        assert_eq!(compute_slot_stride(65), 128);
        assert_eq!(compute_slot_stride(2048), 2048);
        assert_eq!(compute_slot_stride(4096), 4160);
        assert_eq!(compute_slot_stride(DEFAULT_MAX_DATAGRAM), 65_600);
        assert_eq!(compute_slot_stride(65_536), 65_600);

        let batch = UdpRecvBatch::with_default_capacity();
        assert_eq!(batch.batch_capacity(), DEFAULT_RECV_BATCH_SIZE);
        assert_eq!(batch.buf_size, DEFAULT_MAX_DATAGRAM);
        assert_eq!(batch.slot_stride, 65_600);
        assert_eq!(batch.slot_stride % 64, 0);
        assert_ne!(batch.slot_stride % 4096, 0);
    }

    #[tokio::test]
    async fn udp_recv_batch_drains_multiple_ready_packets_in_one_call() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let payloads: &[&[u8]] = &[b"p0", b"p1-longer", b"p2", b"p3-final"];
        for p in payloads {
            client.send_to(p, server_addr).await.unwrap();
        }
        // Yield briefly so all loopback datagrams sit in the socket receive queue.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let mut batch = UdpRecvBatch::new(8, 2048);
        assert_eq!(batch.batch_capacity(), 8);

        let mut received = Vec::new();
        let mut first_batch_len = 0usize;
        while received.len() < payloads.len() {
            let n = batch.recv_from(&server).await.unwrap();
            if first_batch_len == 0 {
                first_batch_len = n;
            }
            for pkt in batch.iter() {
                assert_eq!(pkt.peer, client_addr);
                received.push(pkt.data.to_vec());
            }
        }
        assert!(
            first_batch_len >= 2,
            "expected batched drain of queued datagrams, got first_batch_len={first_batch_len}"
        );
        assert_eq!(
            received,
            payloads.iter().map(|p| p.to_vec()).collect::<Vec<_>>()
        );
    }
}
