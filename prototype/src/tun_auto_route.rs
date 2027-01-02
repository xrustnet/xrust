//! Cross-platform desktop TUN `auto_route` manager.
//!
//! Generates and executes OS-specific interface configuration and routing
//! commands for Linux (`ip`), macOS (`ifconfig` / `route`), and Windows
//! (`netsh` / `route`). The plan generators ([`plan_linux`], [`plan_macos`],
//! [`plan_windows`]) are pure functions so they can be unit-tested on any host
//! OS without invoking privileged system commands.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

pub const DEFAULT_BYPASS_MARK: u32 = 255;

const DEFAULT_INTERFACE_NAME: &str = "xrust0";
const DEFAULT_MTU: u16 = 1500;
const MIN_MTU: u16 = 576;
const LINUX_ROUTE_TABLE: u32 = 2022;
const LINUX_BYPASS_MARK_PREF: u32 = 8990;
const LINUX_SUPPRESS_PREF: u32 = 8995;
const LINUX_EXCLUDE_RULE_PREF: u32 = 9000;
const LINUX_TUN_RULE_PREF: u32 = 9010;
const LINUX_STRICT_BLOCK_PREF: u32 = 9020;

fn default_interface_name() -> String {
    DEFAULT_INTERFACE_NAME.to_owned()
}

fn default_true() -> bool {
    true
}

fn default_bypass_mark() -> u32 {
    DEFAULT_BYPASS_MARK
}

/// Detected host default gateway and interface for IPv4/IPv6 bypass routes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefaultGateway {
    pub v4_gateway: Option<Ipv4Addr>,
    pub v4_interface: Option<String>,
    pub v6_gateway: Option<Ipv6Addr>,
    pub v6_interface: Option<String>,
}

/// Configuration for automatic desktop TUN interface and route management.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoRouteConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_interface_name")]
    pub interface_name: String,
    #[serde(default)]
    pub inet4_address: Option<Ipv4Net>,
    #[serde(default)]
    pub inet6_address: Option<Ipv6Net>,
    #[serde(default)]
    pub mtu: u16,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default = "default_true")]
    pub auto_detect_interface: bool,
    #[serde(default)]
    pub exclude_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub include_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
    #[serde(default = "default_bypass_mark")]
    pub bypass_mark: u32,
}

impl Default for AutoRouteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface_name: default_interface_name(),
            inet4_address: None,
            inet6_address: None,
            mtu: DEFAULT_MTU,
            strict_route: false,
            auto_detect_interface: true,
            exclude_cidrs: Vec::new(),
            include_cidrs: Vec::new(),
            dns_servers: Vec::new(),
            bypass_mark: DEFAULT_BYPASS_MARK,
        }
    }
}

impl AutoRouteConfig {
    /// Validates configuration invariants before generating or applying routes.
    pub fn validate(&self) -> Result<()> {
        let name = self.interface_name.trim();
        ensure!(
            !name.is_empty()
                && name.len() <= 15
                && !name.contains('\0')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'),
            "invalid tun interface name: {:?}",
            self.interface_name
        );
        ensure!(
            self.mtu >= MIN_MTU,
            "tun mtu must be at least {MIN_MTU}, got {}",
            self.mtu
        );
        ensure!(
            self.inet4_address.is_some() || self.inet6_address.is_some(),
            "auto_route requires at least one of inet4Address or inet6Address"
        );
        if let Some(v4) = self.inet4_address {
            ensure!(
                !v4.addr().is_unspecified(),
                "inet4Address must not be unspecified: {v4}"
            );
        }
        if let Some(v6) = self.inet6_address {
            ensure!(
                !v6.addr().is_unspecified(),
                "inet6Address must not be unspecified: {v6}"
            );
        }
        Ok(())
    }
}

/// A single OS command to execute as part of route setup or teardown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl RouteCommand {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }
}

/// Ordered pre-cleanup, setup, and teardown command lists for applying `auto_route`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoRoutePlan {
    pub pre_cleanup: Vec<RouteCommand>,
    pub setup: Vec<RouteCommand>,
    pub teardown: Vec<RouteCommand>,
    pub(crate) step_rollbacks: Vec<Vec<RouteCommand>>,
}

#[derive(Default)]
struct PlanBuilder {
    pre_cleanup: Vec<RouteCommand>,
    setup: Vec<RouteCommand>,
    step_rollbacks: Vec<Vec<RouteCommand>>,
}

impl PlanBuilder {
    fn push_step(&mut self, cmd: RouteCommand, rollback: Option<RouteCommand>) {
        self.setup.push(cmd);
        self.step_rollbacks.push(rollback.into_iter().collect());
    }

    fn push_rule(&mut self, add: RouteCommand, del: RouteCommand) {
        self.pre_cleanup.push(del.clone());
        self.setup.push(add);
        self.step_rollbacks.push(vec![del]);
    }

    fn finish(self) -> AutoRoutePlan {
        let mut teardown = Vec::new();
        for rollbacks in self.step_rollbacks.iter().rev() {
            for cmd in rollbacks.iter().rev() {
                teardown.push(cmd.clone());
            }
        }
        AutoRoutePlan {
            pre_cleanup: self.pre_cleanup,
            setup: self.setup,
            teardown,
            step_rollbacks: self.step_rollbacks,
        }
    }
}

fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Generates Linux `ip` address, link, route, and policy-routing commands.
pub fn plan_linux(cfg: &AutoRouteConfig) -> AutoRoutePlan {
    let mut plan = PlanBuilder::default();
    let iface = cfg.interface_name.as_str();
    let table = LINUX_ROUTE_TABLE.to_string();
    let bypass_pref = LINUX_BYPASS_MARK_PREF.to_string();
    let suppress_pref = LINUX_SUPPRESS_PREF.to_string();
    let exclude_pref = LINUX_EXCLUDE_RULE_PREF.to_string();
    let tun_pref = LINUX_TUN_RULE_PREF.to_string();
    let strict_pref = LINUX_STRICT_BLOCK_PREF.to_string();
    let bypass_mark = cfg.bypass_mark.to_string();

    if let Some(v4) = cfg.inet4_address {
        let v4_s = v4.to_string();
        plan.push_step(
            RouteCommand::new("ip", ["addr", "replace", &v4_s, "dev", iface]),
            Some(RouteCommand::new(
                "ip",
                ["addr", "del", &v4_s, "dev", iface],
            )),
        );
    }

    if let Some(v6) = cfg.inet6_address {
        let v6_s = v6.to_string();
        plan.push_step(
            RouteCommand::new("ip", ["-6", "addr", "replace", &v6_s, "dev", iface]),
            Some(RouteCommand::new(
                "ip",
                ["-6", "addr", "del", &v6_s, "dev", iface],
            )),
        );
    }

    plan.push_step(
        RouteCommand::new(
            "ip",
            [
                "link",
                "set",
                "dev",
                iface,
                "mtu",
                &cfg.mtu.to_string(),
                "up",
            ],
        ),
        Some(RouteCommand::new(
            "ip",
            ["link", "set", "dev", iface, "down"],
        )),
    );

    // Prevent routing loops for xrust's own fwmark-tagged outbound sockets and
    // preserve non-default local/connected routes in `main`.
    if cfg.inet4_address.is_some() {
        if cfg.bypass_mark != 0 {
            plan.push_rule(
                RouteCommand::new(
                    "ip",
                    [
                        "-4",
                        "rule",
                        "add",
                        "fwmark",
                        &bypass_mark,
                        "lookup",
                        "main",
                        "pref",
                        &bypass_pref,
                    ],
                ),
                RouteCommand::new(
                    "ip",
                    [
                        "-4",
                        "rule",
                        "del",
                        "fwmark",
                        &bypass_mark,
                        "lookup",
                        "main",
                        "pref",
                        &bypass_pref,
                    ],
                ),
            );
        }
        plan.push_rule(
            RouteCommand::new(
                "ip",
                [
                    "-4",
                    "rule",
                    "add",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    &suppress_pref,
                ],
            ),
            RouteCommand::new(
                "ip",
                [
                    "-4",
                    "rule",
                    "del",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    &suppress_pref,
                ],
            ),
        );
    }

    if cfg.inet6_address.is_some() {
        if cfg.bypass_mark != 0 {
            plan.push_rule(
                RouteCommand::new(
                    "ip",
                    [
                        "-6",
                        "rule",
                        "add",
                        "fwmark",
                        &bypass_mark,
                        "lookup",
                        "main",
                        "pref",
                        &bypass_pref,
                    ],
                ),
                RouteCommand::new(
                    "ip",
                    [
                        "-6",
                        "rule",
                        "del",
                        "fwmark",
                        &bypass_mark,
                        "lookup",
                        "main",
                        "pref",
                        &bypass_pref,
                    ],
                ),
            );
        }
        plan.push_rule(
            RouteCommand::new(
                "ip",
                [
                    "-6",
                    "rule",
                    "add",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    &suppress_pref,
                ],
            ),
            RouteCommand::new(
                "ip",
                [
                    "-6",
                    "rule",
                    "del",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    &suppress_pref,
                ],
            ),
        );
    }

    // Exclude CIDRs bypass the TUN policy table by looking up `main` first.
    for cidr in &cfg.exclude_cidrs {
        let family = match cidr {
            IpNet::V4(_) if cfg.inet4_address.is_some() => "-4",
            IpNet::V6(_) if cfg.inet6_address.is_some() => "-6",
            _ => continue,
        };
        let cidr_s = cidr.to_string();
        plan.push_rule(
            RouteCommand::new(
                "ip",
                [
                    family,
                    "rule",
                    "add",
                    "to",
                    &cidr_s,
                    "lookup",
                    "main",
                    "pref",
                    &exclude_pref,
                ],
            ),
            RouteCommand::new(
                "ip",
                [
                    family,
                    "rule",
                    "del",
                    "to",
                    &cidr_s,
                    "lookup",
                    "main",
                    "pref",
                    &exclude_pref,
                ],
            ),
        );
    }

    if cfg.inet4_address.is_some() {
        let v4_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V4(net) => Some(net.to_string()),
                IpNet::V6(_) => None,
            })
            .collect();

        if v4_includes.is_empty() {
            plan.push_step(
                RouteCommand::new(
                    "ip",
                    [
                        "-4", "route", "replace", "default", "dev", iface, "table", &table,
                    ],
                ),
                Some(RouteCommand::new(
                    "ip",
                    [
                        "-4", "route", "del", "default", "dev", iface, "table", &table,
                    ],
                )),
            );
        } else {
            for net in &v4_includes {
                plan.push_step(
                    RouteCommand::new(
                        "ip",
                        ["-4", "route", "replace", net, "dev", iface, "table", &table],
                    ),
                    Some(RouteCommand::new(
                        "ip",
                        ["-4", "route", "del", net, "dev", iface, "table", &table],
                    )),
                );
            }
            for dns in &cfg.dns_servers {
                if let IpAddr::V4(v4) = dns {
                    let host_cidr = format!("{v4}/32");
                    if !v4_includes.contains(&host_cidr) {
                        plan.push_step(
                            RouteCommand::new(
                                "ip",
                                [
                                    "-4", "route", "replace", &host_cidr, "dev", iface, "table",
                                    &table,
                                ],
                            ),
                            Some(RouteCommand::new(
                                "ip",
                                [
                                    "-4", "route", "del", &host_cidr, "dev", iface, "table", &table,
                                ],
                            )),
                        );
                    }
                }
            }
        }

        plan.push_rule(
            RouteCommand::new(
                "ip",
                [
                    "-4", "rule", "add", "from", "all", "lookup", &table, "pref", &tun_pref,
                ],
            ),
            RouteCommand::new(
                "ip",
                [
                    "-4", "rule", "del", "from", "all", "lookup", &table, "pref", &tun_pref,
                ],
            ),
        );

        if cfg.strict_route && v4_includes.is_empty() {
            plan.push_rule(
                RouteCommand::new(
                    "ip",
                    [
                        "-4",
                        "rule",
                        "add",
                        "from",
                        "all",
                        "unreachable",
                        "pref",
                        &strict_pref,
                    ],
                ),
                RouteCommand::new(
                    "ip",
                    [
                        "-4",
                        "rule",
                        "del",
                        "from",
                        "all",
                        "unreachable",
                        "pref",
                        &strict_pref,
                    ],
                ),
            );
        }
    }

    if cfg.inet6_address.is_some() {
        let v6_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V6(net) => Some(net.to_string()),
                IpNet::V4(_) => None,
            })
            .collect();

        if v6_includes.is_empty() {
            plan.push_step(
                RouteCommand::new(
                    "ip",
                    [
                        "-6", "route", "replace", "default", "dev", iface, "table", &table,
                    ],
                ),
                Some(RouteCommand::new(
                    "ip",
                    [
                        "-6", "route", "del", "default", "dev", iface, "table", &table,
                    ],
                )),
            );
        } else {
            for net in &v6_includes {
                plan.push_step(
                    RouteCommand::new(
                        "ip",
                        ["-6", "route", "replace", net, "dev", iface, "table", &table],
                    ),
                    Some(RouteCommand::new(
                        "ip",
                        ["-6", "route", "del", net, "dev", iface, "table", &table],
                    )),
                );
            }
            for dns in &cfg.dns_servers {
                if let IpAddr::V6(v6) = dns {
                    let host_cidr = format!("{v6}/128");
                    if !v6_includes.contains(&host_cidr) {
                        plan.push_step(
                            RouteCommand::new(
                                "ip",
                                [
                                    "-6", "route", "replace", &host_cidr, "dev", iface, "table",
                                    &table,
                                ],
                            ),
                            Some(RouteCommand::new(
                                "ip",
                                [
                                    "-6", "route", "del", &host_cidr, "dev", iface, "table", &table,
                                ],
                            )),
                        );
                    }
                }
            }
        }

        plan.push_rule(
            RouteCommand::new(
                "ip",
                [
                    "-6", "rule", "add", "from", "all", "lookup", &table, "pref", &tun_pref,
                ],
            ),
            RouteCommand::new(
                "ip",
                [
                    "-6", "rule", "del", "from", "all", "lookup", &table, "pref", &tun_pref,
                ],
            ),
        );

        if cfg.strict_route && v6_includes.is_empty() {
            plan.push_rule(
                RouteCommand::new(
                    "ip",
                    [
                        "-6",
                        "rule",
                        "add",
                        "from",
                        "all",
                        "unreachable",
                        "pref",
                        &strict_pref,
                    ],
                ),
                RouteCommand::new(
                    "ip",
                    [
                        "-6",
                        "rule",
                        "del",
                        "from",
                        "all",
                        "unreachable",
                        "pref",
                        &strict_pref,
                    ],
                ),
            );
        }
    } else if cfg.strict_route {
        // Block IPv6 leaks around an IPv4-only strict TUN while preserving xrust's
        // own fwmark-tagged IPv6 sockets and loopback/link-local routes in `main`.
        if cfg.bypass_mark != 0 {
            plan.push_rule(
                RouteCommand::new(
                    "ip",
                    [
                        "-6",
                        "rule",
                        "add",
                        "fwmark",
                        &bypass_mark,
                        "lookup",
                        "main",
                        "pref",
                        &bypass_pref,
                    ],
                ),
                RouteCommand::new(
                    "ip",
                    [
                        "-6",
                        "rule",
                        "del",
                        "fwmark",
                        &bypass_mark,
                        "lookup",
                        "main",
                        "pref",
                        &bypass_pref,
                    ],
                ),
            );
        }
        plan.push_rule(
            RouteCommand::new(
                "ip",
                [
                    "-6",
                    "rule",
                    "add",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    &suppress_pref,
                ],
            ),
            RouteCommand::new(
                "ip",
                [
                    "-6",
                    "rule",
                    "del",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    &suppress_pref,
                ],
            ),
        );
        plan.push_rule(
            RouteCommand::new(
                "ip",
                [
                    "-6",
                    "rule",
                    "add",
                    "from",
                    "all",
                    "unreachable",
                    "pref",
                    &strict_pref,
                ],
            ),
            RouteCommand::new(
                "ip",
                [
                    "-6",
                    "rule",
                    "del",
                    "from",
                    "all",
                    "unreachable",
                    "pref",
                    &strict_pref,
                ],
            ),
        );
    }

    plan.finish()
}

/// Parses `gateway:` and `interface:` from macOS `route -n get default`.
pub fn parse_macos_route_get_v4(output: &str) -> (Option<Ipv4Addr>, Option<String>) {
    let mut gateway = None;
    let mut interface = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                gateway = Some(ip);
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                interface = Some(iface.to_owned());
            }
        }
    }
    (gateway, interface)
}

/// Parses `gateway:` (stripping any `%iface` zone suffix) and `interface:` from
/// macOS `route -n get -inet6 default`.
pub fn parse_macos_route_get_v6(output: &str) -> (Option<Ipv6Addr>, Option<String>) {
    let mut gateway = None;
    let mut interface = None;
    let mut zone_iface = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let val = rest.trim();
            let (addr_part, zone) = match val.split_once('%') {
                Some((a, z)) => (a, Some(z)),
                None => (val, None),
            };
            if let Ok(ip) = addr_part.parse::<Ipv6Addr>() {
                gateway = Some(ip);
                if let Some(z) = zone.filter(|z| !z.is_empty()) {
                    zone_iface = Some(z.to_owned());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                interface = Some(iface.to_owned());
            }
        }
    }
    (gateway, interface.or(zone_iface))
}

/// Generates macOS `ifconfig` and `route` commands for a `utun` interface using
/// an optional detected host [`DefaultGateway`] for `exclude_cidrs` bypass routes.
pub fn plan_macos_with_gateway(
    cfg: &AutoRouteConfig,
    gw: Option<&DefaultGateway>,
) -> AutoRoutePlan {
    let mut plan = PlanBuilder::default();
    let iface = cfg.interface_name.as_str();
    let mtu_s = cfg.mtu.to_string();
    let mut ifconfig_down_scheduled = false;

    if let Some(v4) = cfg.inet4_address {
        let addr = v4.addr().to_string();
        let netmask = v4.netmask().to_string();
        let rollback = if !ifconfig_down_scheduled {
            ifconfig_down_scheduled = true;
            Some(RouteCommand::new("ifconfig", [iface, "down"]))
        } else {
            None
        };
        plan.push_step(
            RouteCommand::new(
                "ifconfig",
                [
                    iface, "inet", &addr, &addr, "netmask", &netmask, "mtu", &mtu_s, "up",
                ],
            ),
            rollback,
        );
    }

    if let Some(v6) = cfg.inet6_address {
        let cidr = v6.to_string();
        let rollback = if !ifconfig_down_scheduled {
            Some(RouteCommand::new("ifconfig", [iface, "down"]))
        } else {
            None
        };
        plan.push_step(
            RouteCommand::new("ifconfig", [iface, "inet6", &cidr, "mtu", &mtu_s, "up"]),
            rollback,
        );
    }

    // Bypass routes for exclude_cidrs (only when a valid gateway/interface is known).
    for cidr in &cfg.exclude_cidrs {
        match cidr {
            IpNet::V4(net) if cfg.inet4_address.is_some() => {
                let net_s = net.to_string();
                if let Some(gw_ip) = gw.and_then(|g| g.v4_gateway) {
                    let gw_s = gw_ip.to_string();
                    plan.push_step(
                        RouteCommand::new("route", ["-n", "add", "-net", &net_s, &gw_s]),
                        Some(RouteCommand::new(
                            "route",
                            ["-n", "delete", "-net", &net_s, &gw_s],
                        )),
                    );
                } else if let Some(gw_if) = gw.and_then(|g| g.v4_interface.as_deref()) {
                    plan.push_step(
                        RouteCommand::new(
                            "route",
                            ["-n", "add", "-net", &net_s, "-interface", gw_if],
                        ),
                        Some(RouteCommand::new(
                            "route",
                            ["-n", "delete", "-net", &net_s, "-interface", gw_if],
                        )),
                    );
                }
            }
            IpNet::V6(net) if cfg.inet6_address.is_some() => {
                let net_s = net.to_string();
                if let Some(gw_ip) = gw.and_then(|g| g.v6_gateway) {
                    let gw_s = if is_ipv6_link_local(gw_ip) {
                        if let Some(v6_if) = gw.and_then(|g| g.v6_interface.as_deref()) {
                            format!("{gw_ip}%{v6_if}")
                        } else {
                            gw_ip.to_string()
                        }
                    } else {
                        gw_ip.to_string()
                    };
                    plan.push_step(
                        RouteCommand::new("route", ["-n", "add", "-inet6", "-net", &net_s, &gw_s]),
                        Some(RouteCommand::new(
                            "route",
                            ["-n", "delete", "-inet6", "-net", &net_s, &gw_s],
                        )),
                    );
                } else if let Some(gw_if) = gw.and_then(|g| g.v6_interface.as_deref()) {
                    plan.push_step(
                        RouteCommand::new(
                            "route",
                            ["-n", "add", "-inet6", "-net", &net_s, "-interface", gw_if],
                        ),
                        Some(RouteCommand::new(
                            "route",
                            [
                                "-n",
                                "delete",
                                "-inet6",
                                "-net",
                                &net_s,
                                "-interface",
                                gw_if,
                            ],
                        )),
                    );
                }
            }
            _ => {}
        }
    }

    if cfg.inet4_address.is_some() {
        let v4_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V4(net) => Some(net.to_string()),
                IpNet::V6(_) => None,
            })
            .collect();

        let targets: Vec<String> = if v4_includes.is_empty() {
            vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()]
        } else {
            v4_includes
        };

        for net in &targets {
            plan.push_step(
                RouteCommand::new("route", ["-n", "add", "-net", net, "-interface", iface]),
                Some(RouteCommand::new(
                    "route",
                    ["-n", "delete", "-net", net, "-interface", iface],
                )),
            );
        }
    }

    if cfg.inet6_address.is_some() {
        let v6_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V6(net) => Some(net.to_string()),
                IpNet::V4(_) => None,
            })
            .collect();

        let targets: Vec<String> = if v6_includes.is_empty() {
            vec!["::/1".to_owned(), "8000::/1".to_owned()]
        } else {
            v6_includes
        };

        for net in &targets {
            plan.push_step(
                RouteCommand::new(
                    "route",
                    ["-n", "add", "-inet6", "-net", net, "-interface", iface],
                ),
                Some(RouteCommand::new(
                    "route",
                    ["-n", "delete", "-inet6", "-net", net, "-interface", iface],
                )),
            );
        }
    } else if cfg.strict_route {
        for net in ["::/1", "8000::/1"] {
            plan.push_step(
                RouteCommand::new("route", ["-n", "add", "-inet6", "-net", net, "-blackhole"]),
                Some(RouteCommand::new(
                    "route",
                    ["-n", "delete", "-inet6", "-net", net, "-blackhole"],
                )),
            );
        }
    }

    plan.finish()
}

/// Generates macOS `ifconfig` and `route` commands for a `utun` interface.
pub fn plan_macos(cfg: &AutoRouteConfig) -> AutoRoutePlan {
    plan_macos_with_gateway(cfg, None)
}

/// Parses the IPv4 default gateway from Windows `route print -4` output.
pub fn parse_windows_route_print_v4(output: &str) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            if let Ok(gw) = cols[2].parse::<Ipv4Addr>() {
                if gw.is_unspecified() {
                    continue;
                }
                let metric = cols
                    .get(4)
                    .and_then(|m| m.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                if best.is_none_or(|(best_m, _)| metric < best_m) {
                    best = Some((metric, gw));
                }
            }
        }
    }
    best.map(|(_, ip)| ip)
}

/// Generates Windows `netsh` and `route` commands for a Wintun interface using
/// an optional detected host [`DefaultGateway`] for `exclude_cidrs` bypass routes.
pub fn plan_windows_with_gateway(
    cfg: &AutoRouteConfig,
    gw: Option<&DefaultGateway>,
) -> AutoRoutePlan {
    let mut plan = PlanBuilder::default();
    let iface = cfg.interface_name.as_str();
    let mtu_arg = format!("mtu={}", cfg.mtu);
    let name_arg = format!("name={iface}");

    if let Some(v4) = cfg.inet4_address {
        let addr = v4.addr().to_string();
        let mask = v4.netmask().to_string();
        plan.push_step(
            RouteCommand::new(
                "netsh",
                [
                    "interface",
                    "ip",
                    "set",
                    "address",
                    &name_arg,
                    "static",
                    &addr,
                    &mask,
                ],
            ),
            Some(RouteCommand::new(
                "netsh",
                ["interface", "ip", "set", "address", &name_arg, "dhcp"],
            )),
        );
        plan.push_step(
            RouteCommand::new(
                "netsh",
                [
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    iface,
                    &mtu_arg,
                    "store=active",
                ],
            ),
            None,
        );
    }

    if let Some(v6) = cfg.inet6_address {
        let iface_arg = format!("interface={iface}");
        let addr_arg = format!("address={v6}");
        plan.push_step(
            RouteCommand::new(
                "netsh",
                ["interface", "ipv6", "set", "address", &iface_arg, &addr_arg],
            ),
            Some(RouteCommand::new(
                "netsh",
                [
                    "interface",
                    "ipv6",
                    "delete",
                    "address",
                    &iface_arg,
                    &addr_arg,
                ],
            )),
        );
        plan.push_step(
            RouteCommand::new(
                "netsh",
                [
                    "interface",
                    "ipv6",
                    "set",
                    "subinterface",
                    iface,
                    &mtu_arg,
                    "store=active",
                ],
            ),
            None,
        );
    }

    // Configure IPv4 DNS servers if provided.
    let v4_dns: Vec<String> = cfg
        .dns_servers
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4.to_string()),
            IpAddr::V6(_) => None,
        })
        .collect();
    if let Some((first, rest)) = v4_dns.split_first() {
        plan.push_step(
            RouteCommand::new(
                "netsh",
                ["interface", "ip", "set", "dns", &name_arg, "static", first],
            ),
            Some(RouteCommand::new(
                "netsh",
                ["interface", "ip", "set", "dns", &name_arg, "dhcp"],
            )),
        );
        for dns in rest {
            plan.push_step(
                RouteCommand::new("netsh", ["interface", "ip", "add", "dns", &name_arg, dns]),
                None,
            );
        }
    }

    // Configure IPv6 DNS servers if provided.
    let v6_dns: Vec<String> = cfg
        .dns_servers
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(v6) => Some(v6.to_string()),
            IpAddr::V4(_) => None,
        })
        .collect();
    if let Some((first, rest)) = v6_dns.split_first() {
        plan.push_step(
            RouteCommand::new(
                "netsh",
                [
                    "interface",
                    "ipv6",
                    "set",
                    "dnsservers",
                    &name_arg,
                    "static",
                    first,
                    "primary",
                ],
            ),
            Some(RouteCommand::new(
                "netsh",
                ["interface", "ipv6", "set", "dnsservers", &name_arg, "dhcp"],
            )),
        );
        for dns in rest {
            plan.push_step(
                RouteCommand::new(
                    "netsh",
                    ["interface", "ipv6", "add", "dnsservers", &name_arg, dns],
                ),
                None,
            );
        }
    }

    // Bypass routes for exclude_cidrs via detected default gateway/interface.
    for cidr in &cfg.exclude_cidrs {
        match cidr {
            IpNet::V4(net) if cfg.inet4_address.is_some() => {
                if let Some(gw_ip) = gw.and_then(|g| g.v4_gateway) {
                    let dest = net.network().to_string();
                    let mask = net.netmask().to_string();
                    let gw_s = gw_ip.to_string();
                    plan.push_step(
                        RouteCommand::new("route", ["add", &dest, "mask", &mask, &gw_s]),
                        Some(RouteCommand::new(
                            "route",
                            ["delete", &dest, "mask", &mask, &gw_s],
                        )),
                    );
                }
            }
            IpNet::V6(net) if cfg.inet6_address.is_some() => {
                if let Some(v6_if) = gw.and_then(|g| g.v6_interface.as_deref()) {
                    let cidr_s = net.to_string();
                    if let Some(v6_gw) = gw.and_then(|g| g.v6_gateway) {
                        let v6_gw_s = v6_gw.to_string();
                        plan.push_step(
                            RouteCommand::new(
                                "netsh",
                                [
                                    "interface",
                                    "ipv6",
                                    "add",
                                    "route",
                                    &cidr_s,
                                    v6_if,
                                    &v6_gw_s,
                                ],
                            ),
                            Some(RouteCommand::new(
                                "netsh",
                                [
                                    "interface",
                                    "ipv6",
                                    "delete",
                                    "route",
                                    &cidr_s,
                                    v6_if,
                                    &v6_gw_s,
                                ],
                            )),
                        );
                    } else {
                        plan.push_step(
                            RouteCommand::new(
                                "netsh",
                                ["interface", "ipv6", "add", "route", &cidr_s, v6_if],
                            ),
                            Some(RouteCommand::new(
                                "netsh",
                                ["interface", "ipv6", "delete", "route", &cidr_s, v6_if],
                            )),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(v4) = cfg.inet4_address {
        let gw_addr = v4.addr().to_string();
        let v4_includes: Vec<Ipv4Net> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V4(net) => Some(*net),
                IpNet::V6(_) => None,
            })
            .collect();

        if v4_includes.is_empty() {
            for (dest, mask) in [("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")] {
                plan.push_step(
                    RouteCommand::new("route", ["add", dest, "mask", mask, &gw_addr]),
                    Some(RouteCommand::new(
                        "route",
                        ["delete", dest, "mask", mask, &gw_addr],
                    )),
                );
            }
        } else {
            for net in v4_includes {
                let dest = net.network().to_string();
                let mask = net.netmask().to_string();
                plan.push_step(
                    RouteCommand::new("route", ["add", &dest, "mask", &mask, &gw_addr]),
                    Some(RouteCommand::new(
                        "route",
                        ["delete", &dest, "mask", &mask, &gw_addr],
                    )),
                );
            }
        }
    }

    if cfg.inet6_address.is_some() {
        let v6_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V6(net) => Some(net.to_string()),
                IpNet::V4(_) => None,
            })
            .collect();

        let targets: Vec<String> = if v6_includes.is_empty() {
            vec!["::/1".to_owned(), "8000::/1".to_owned()]
        } else {
            v6_includes
        };

        for net in &targets {
            plan.push_step(
                RouteCommand::new("netsh", ["interface", "ipv6", "add", "route", net, iface]),
                Some(RouteCommand::new(
                    "netsh",
                    ["interface", "ipv6", "delete", "route", net, iface],
                )),
            );
        }
    }

    plan.finish()
}

/// Generates Windows `netsh` and `route` commands for a Wintun interface.
pub fn plan_windows(cfg: &AutoRouteConfig) -> AutoRoutePlan {
    plan_windows_with_gateway(cfg, None)
}

fn detect_default_gateway() -> DefaultGateway {
    #[cfg(target_os = "macos")]
    {
        let (v4_gateway, v4_interface) = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_macos_route_get_v4(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or((None, None));
        let (v6_gateway, v6_interface) = Command::new("route")
            .args(["-n", "get", "-inet6", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_macos_route_get_v6(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or((None, None));
        DefaultGateway {
            v4_gateway,
            v4_interface,
            v6_gateway,
            v6_interface,
        }
    }
    #[cfg(target_os = "windows")]
    {
        let v4_gateway = Command::new("route")
            .args(["print", "-4"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_windows_route_print_v4(&String::from_utf8_lossy(&o.stdout)));
        DefaultGateway {
            v4_gateway,
            v4_interface: None,
            v6_gateway: None,
            v6_interface: None,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        DefaultGateway::default()
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn validate_exclude_gateway(
    cfg: &AutoRouteConfig,
    gw: Option<&DefaultGateway>,
    is_windows: bool,
) -> Result<()> {
    let has_v4_exclude =
        cfg.inet4_address.is_some() && cfg.exclude_cidrs.iter().any(|c| matches!(c, IpNet::V4(_)));
    let has_v6_exclude =
        cfg.inet6_address.is_some() && cfg.exclude_cidrs.iter().any(|c| matches!(c, IpNet::V6(_)));

    if has_v4_exclude {
        let ok = gw.is_some_and(|g| {
            if is_windows {
                g.v4_gateway.is_some()
            } else {
                g.v4_gateway.is_some() || g.v4_interface.is_some()
            }
        });
        ensure!(
            ok,
            "autoRoute excludeCidrs contains IPv4 networks, but no IPv4 default gateway could be detected (enable autoDetectInterface or ensure an active default route exists)"
        );
    }

    if has_v6_exclude {
        let ok = gw.is_some_and(|g| {
            if is_windows {
                g.v6_interface.is_some()
            } else {
                g.v6_gateway.is_some() || g.v6_interface.is_some()
            }
        });
        ensure!(
            ok,
            "autoRoute excludeCidrs contains IPv6 networks, but no IPv6 default gateway/interface could be detected (enable autoDetectInterface or ensure an active IPv6 default route exists)"
        );
    }

    Ok(())
}

/// Manages applying and cleaning up OS-level TUN routes with RAII teardown on drop.
pub struct AutoRouteManager {
    config: AutoRouteConfig,
    applied: bool,
    applied_plan: Option<AutoRoutePlan>,
}

impl AutoRouteManager {
    pub fn new(config: AutoRouteConfig) -> Self {
        Self {
            config,
            applied: false,
            applied_plan: None,
        }
    }

    pub fn config(&self) -> &AutoRouteConfig {
        &self.config
    }

    pub fn is_applied(&self) -> bool {
        self.applied
    }

    /// Generates the [`AutoRoutePlan`] for the current target operating system.
    pub fn plan(&self) -> AutoRoutePlan {
        self.plan_with_gateway(None)
    }

    /// Generates the [`AutoRoutePlan`] for the current target operating system
    /// with an optional detected host [`DefaultGateway`].
    pub fn plan_with_gateway(&self, gw: Option<&DefaultGateway>) -> AutoRoutePlan {
        #[cfg(target_os = "linux")]
        {
            let _ = gw;
            plan_linux(&self.config)
        }
        #[cfg(target_os = "macos")]
        {
            plan_macos_with_gateway(&self.config, gw)
        }
        #[cfg(target_os = "windows")]
        {
            plan_windows_with_gateway(&self.config, gw)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = gw;
            AutoRoutePlan::default()
        }
    }

    /// Executes `pre_cleanup` (best-effort) and `setup` steps using `run`.
    ///
    /// If `setup[i]` fails, only the rollback commands for already-completed steps
    /// `(0..i).rev()` are executed in reverse order.
    pub(crate) fn apply_with_runner<F>(&mut self, plan: AutoRoutePlan, mut run: F) -> Result<()>
    where
        F: FnMut(&RouteCommand) -> Result<()>,
    {
        for cleanup_cmd in &plan.pre_cleanup {
            for _ in 0..8 {
                if run(cleanup_cmd).is_err() {
                    break;
                }
            }
        }

        for (idx, cmd) in plan.setup.iter().enumerate() {
            if let Err(err) = run(cmd) {
                for step_idx in (0..idx).rev() {
                    if let Some(rollbacks) = plan.step_rollbacks.get(step_idx) {
                        for rollback_cmd in rollbacks.iter().rev() {
                            let _ = run(rollback_cmd);
                        }
                    }
                }
                return Err(err);
            }
        }

        self.applied = true;
        self.applied_plan = Some(plan);
        Ok(())
    }

    /// Validates the configuration and applies the platform's setup commands.
    ///
    /// If any setup command fails, only previously completed steps are rolled
    /// back in reverse order before returning the error.
    pub fn apply(&mut self) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        self.config.validate()?;

        let gw = if self.config.auto_detect_interface {
            Some(detect_default_gateway())
        } else {
            None
        };

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if !self.config.exclude_cidrs.is_empty() {
            validate_exclude_gateway(&self.config, gw.as_ref(), cfg!(target_os = "windows"))?;
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if !self.config.dns_servers.is_empty() {
            crate::log::warn(
                "proxy/tun",
                "autoRoute dnsServers are not applied to the OS resolver automatically on Linux/macOS; configure system DNS externally",
            );
        }

        let plan = self.plan_with_gateway(gw.as_ref());
        self.apply_with_runner(plan, run_route_command)
    }

    /// Executes the teardown commands if routes were previously applied.
    pub fn cleanup(&mut self) -> Result<()> {
        if !self.applied {
            return Ok(());
        }
        let plan = self.applied_plan.take().unwrap_or_else(|| self.plan());
        let mut first_err: Option<anyhow::Error> = None;
        for cmd in &plan.teardown {
            if let Err(err) = run_route_command(cmd) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        self.applied = false;
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for AutoRouteManager {
    fn drop(&mut self) {
        if self.applied {
            let _ = self.cleanup();
        }
    }
}

fn run_route_command(cmd: &RouteCommand) -> Result<()> {
    let output = Command::new(&cmd.program)
        .args(&cmd.args)
        .output()
        .with_context(|| format!("failed to execute {} {:?}", cmd.program, cmd.args))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "{} {:?} exited with {}: {}",
            cmd.program,
            cmd.args,
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> AutoRouteConfig {
        AutoRouteConfig {
            enabled: true,
            interface_name: "utun9".to_owned(),
            inet4_address: Some("198.18.0.1/30".parse().unwrap()),
            inet6_address: Some("fdfe:dcba:9876::1/126".parse().unwrap()),
            mtu: 1500,
            strict_route: true,
            auto_detect_interface: true,
            exclude_cidrs: vec!["192.168.0.0/16".parse().unwrap()],
            include_cidrs: Vec::new(),
            dns_servers: vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
            bypass_mark: DEFAULT_BYPASS_MARK,
        }
    }

    #[test]
    fn validate_accepts_valid_config() {
        assert!(sample_config().validate().is_ok());
    }

    #[test]
    fn validate_rejects_bad_interface_name_and_mtu_and_missing_addr() {
        let mut cfg = sample_config();
        cfg.interface_name = "".to_owned();
        assert!(cfg.validate().is_err());

        cfg.interface_name = "interface_name_too_long_16".to_owned();
        assert!(cfg.validate().is_err());

        cfg.interface_name = "bad iface".to_owned();
        assert!(cfg.validate().is_err());

        let mut cfg = sample_config();
        cfg.mtu = 500;
        assert!(cfg.validate().is_err());

        let mut cfg = sample_config();
        cfg.inet4_address = None;
        cfg.inet6_address = None;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn plan_linux_generates_addr_link_route_and_policy_rules() {
        let mut cfg = sample_config();
        cfg.interface_name = "xrust0".to_owned();
        let plan = plan_linux(&cfg);

        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            ["addr", "replace", "198.18.0.1/30", "dev", "xrust0"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-6",
                "addr",
                "replace",
                "fdfe:dcba:9876::1/126",
                "dev",
                "xrust0"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            ["link", "set", "dev", "xrust0", "mtu", "1500", "up"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4", "rule", "add", "fwmark", "255", "lookup", "main", "pref", "8990"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "rule",
                "add",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
                "pref",
                "8995"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4", "route", "replace", "default", "dev", "xrust0", "table", "2022"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-6", "route", "replace", "default", "dev", "xrust0", "table", "2022"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "rule",
                "add",
                "to",
                "192.168.0.0/16",
                "lookup",
                "main",
                "pref",
                "9000"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "rule",
                "add",
                "from",
                "all",
                "unreachable",
                "pref",
                "9020"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-6",
                "rule",
                "add",
                "from",
                "all",
                "unreachable",
                "pref",
                "9020"
            ],
        )));
        assert!(plan.pre_cleanup.contains(&RouteCommand::new(
            "ip",
            [
                "-4", "rule", "del", "fwmark", "255", "lookup", "main", "pref", "8990"
            ],
        )));
        assert!(plan.pre_cleanup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "rule",
                "del",
                "from",
                "all",
                "unreachable",
                "pref",
                "9020"
            ],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "ip",
            ["link", "set", "dev", "xrust0", "down"],
        )));
        assert_eq!(plan.setup.len(), plan.teardown.len());
    }

    #[test]
    fn plan_linux_strict_ipv4_only_blocks_ipv6_with_bypass_and_suppress() {
        let mut cfg = sample_config();
        cfg.interface_name = "xrust0".to_owned();
        cfg.inet6_address = None;
        cfg.strict_route = true;
        let plan = plan_linux(&cfg);

        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-6", "rule", "add", "fwmark", "255", "lookup", "main", "pref", "8990"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-6",
                "rule",
                "add",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
                "pref",
                "8995"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-6",
                "rule",
                "add",
                "from",
                "all",
                "unreachable",
                "pref",
                "9020"
            ],
        )));
        assert!(
            !plan
                .setup
                .iter()
                .any(|c| c.args.contains(&"2022".to_owned())
                    && c.args.first().map(String::as_str) == Some("-6"))
        );
    }

    #[test]
    fn plan_linux_include_cidrs_routes_dns_servers() {
        let mut cfg = sample_config();
        cfg.interface_name = "xrust0".to_owned();
        cfg.include_cidrs = vec![
            "10.0.0.0/8".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        cfg.dns_servers = vec![
            "1.1.1.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ];
        let plan = plan_linux(&cfg);

        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "route",
                "replace",
                "10.0.0.0/8",
                "dev",
                "xrust0",
                "table",
                "2022"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "route",
                "replace",
                "1.1.1.1/32",
                "dev",
                "xrust0",
                "table",
                "2022"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-6",
                "route",
                "replace",
                "2606:4700:4700::1111/128",
                "dev",
                "xrust0",
                "table",
                "2022"
            ],
        )));
        // Strict unreachable rules are only emitted when include_cidrs is empty for a family.
        assert!(
            !plan
                .setup
                .iter()
                .any(|c| c.args.contains(&"unreachable".to_owned()))
        );
    }

    #[test]
    fn plan_macos_generates_ifconfig_and_route_commands() {
        let cfg = sample_config();
        let plan_no_gw = plan_macos(&cfg);

        assert!(plan_no_gw.setup.contains(&RouteCommand::new(
            "ifconfig",
            [
                "utun9",
                "inet",
                "198.18.0.1",
                "198.18.0.1",
                "netmask",
                "255.255.255.252",
                "mtu",
                "1500",
                "up",
            ],
        )));
        assert!(plan_no_gw.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-net", "0.0.0.0/1", "-interface", "utun9"],
        )));
        assert!(plan_no_gw.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-net", "128.0.0.0/1", "-interface", "utun9"],
        )));
        // Must NEVER emit invalid `route -n add -net <cidr> default`.
        assert!(
            !plan_no_gw
                .setup
                .iter()
                .any(|c| c.args.contains(&"default".to_owned()))
        );
        assert!(plan_no_gw.teardown.contains(&RouteCommand::new(
            "route",
            ["-n", "delete", "-net", "0.0.0.0/1", "-interface", "utun9"],
        )));
        assert_eq!(
            plan_no_gw.teardown.last(),
            Some(&RouteCommand::new("ifconfig", ["utun9", "down"]))
        );
    }

    #[test]
    fn plan_macos_with_gateway_handles_v4_v6_excludes_and_strict_blackhole() {
        let mut cfg = sample_config();
        cfg.exclude_cidrs = vec![
            "192.168.0.0/16".parse().unwrap(),
            "fc00::/7".parse().unwrap(),
        ];
        let gw = DefaultGateway {
            v4_gateway: Some("192.168.1.1".parse().unwrap()),
            v4_interface: Some("en0".to_owned()),
            v6_gateway: Some("fe80::1".parse().unwrap()),
            v6_interface: Some("en0".to_owned()),
        };
        let plan = plan_macos_with_gateway(&cfg, Some(&gw));

        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-net", "192.168.0.0/16", "192.168.1.1"],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "route",
            ["-n", "delete", "-net", "192.168.0.0/16", "192.168.1.1"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-inet6", "-net", "fc00::/7", "fe80::1%en0"],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "route",
            ["-n", "delete", "-inet6", "-net", "fc00::/7", "fe80::1%en0"],
        )));

        // Interface-only fallback when no IP gateway exists.
        let gw_iface_only = DefaultGateway {
            v4_gateway: None,
            v4_interface: Some("en1".to_owned()),
            v6_gateway: None,
            v6_interface: Some("en1".to_owned()),
        };
        let plan_if = plan_macos_with_gateway(&cfg, Some(&gw_iface_only));
        assert!(plan_if.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-net", "192.168.0.0/16", "-interface", "en1"],
        )));
        assert!(plan_if.setup.contains(&RouteCommand::new(
            "route",
            [
                "-n",
                "add",
                "-inet6",
                "-net",
                "fc00::/7",
                "-interface",
                "en1"
            ],
        )));

        // IPv4-only strict_route blackholes IPv6 on macOS.
        let mut strict_v4 = sample_config();
        strict_v4.inet6_address = None;
        strict_v4.strict_route = true;
        let strict_plan = plan_macos_with_gateway(&strict_v4, Some(&gw));
        assert!(strict_plan.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-inet6", "-net", "::/1", "-blackhole"],
        )));
        assert!(strict_plan.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-inet6", "-net", "8000::/1", "-blackhole"],
        )));
        assert!(strict_plan.teardown.contains(&RouteCommand::new(
            "route",
            ["-n", "delete", "-inet6", "-net", "::/1", "-blackhole"],
        )));
    }

    #[test]
    fn parse_macos_route_get_parsers() {
        let v4_out = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_macos_route_get_v4(v4_out),
            (Some("192.168.1.1".parse().unwrap()), Some("en0".to_owned()))
        );

        let v4_link = "\
   route to: default
    gateway: link#6
  interface: ppp0
";
        assert_eq!(
            parse_macos_route_get_v4(v4_link),
            (None, Some("ppp0".to_owned()))
        );

        let v6_out = "\
   route to: default
destination: default
       mask: default
    gateway: fe80::1%en0
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_macos_route_get_v6(v6_out),
            (Some("fe80::1".parse().unwrap()), Some("en0".to_owned()))
        );
    }

    #[test]
    fn plan_windows_generates_netsh_and_route_commands() {
        let mut cfg = sample_config();
        cfg.interface_name = "xrust0".to_owned();
        let plan = plan_windows(&cfg);

        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ip",
                "set",
                "address",
                "name=xrust0",
                "static",
                "198.18.0.1",
                "255.255.255.252",
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv4",
                "set",
                "subinterface",
                "xrust0",
                "mtu=1500",
                "store=active",
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["add", "0.0.0.0", "mask", "128.0.0.0", "198.18.0.1"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ip",
                "set",
                "dns",
                "name=xrust0",
                "static",
                "1.1.1.1"
            ],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "route",
            ["delete", "0.0.0.0", "mask", "128.0.0.0", "198.18.0.1"],
        )));
    }

    #[test]
    fn plan_windows_with_gateway_wires_excludes_and_v6_dns() {
        let mut cfg = sample_config();
        cfg.interface_name = "xrust0".to_owned();
        cfg.exclude_cidrs = vec![
            "192.168.0.0/16".parse().unwrap(),
            "fc00::/7".parse().unwrap(),
        ];
        cfg.dns_servers = vec![
            "1.1.1.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
            "2606:4700:4700::1001".parse().unwrap(),
        ];
        let gw = DefaultGateway {
            v4_gateway: Some("10.0.0.1".parse().unwrap()),
            v4_interface: None,
            v6_gateway: Some("fe80::1".parse().unwrap()),
            v6_interface: Some("Ethernet".to_owned()),
        };
        let plan = plan_windows_with_gateway(&cfg, Some(&gw));

        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["add", "192.168.0.0", "mask", "255.255.0.0", "10.0.0.1"],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "route",
            ["delete", "192.168.0.0", "mask", "255.255.0.0", "10.0.0.1"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "add",
                "route",
                "fc00::/7",
                "Ethernet",
                "fe80::1"
            ],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "delete",
                "route",
                "fc00::/7",
                "Ethernet",
                "fe80::1"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                "name=xrust0",
                "static",
                "2606:4700:4700::1111",
                "primary",
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "add",
                "dnsservers",
                "name=xrust0",
                "2606:4700:4700::1001",
            ],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                "name=xrust0",
                "dhcp",
            ],
        )));
    }

    #[test]
    fn parse_windows_route_print_v4_extracts_lowest_metric_gateway() {
        let out = "\
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0         On-link         10.0.0.2     50
          0.0.0.0          0.0.0.0      192.168.1.254  192.168.1.10     35
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.10     25
        127.0.0.0        255.0.0.0         On-link        127.0.0.1    331
";
        assert_eq!(
            parse_windows_route_print_v4(out),
            Some("192.168.1.1".parse().unwrap())
        );
        assert_eq!(parse_windows_route_print_v4("no default route here"), None);
    }

    #[test]
    fn validate_exclude_gateway_rejects_missing_gateway() {
        let cfg = sample_config();
        assert!(validate_exclude_gateway(&cfg, None, false).is_err());
        assert!(validate_exclude_gateway(&cfg, None, true).is_err());

        let gw_iface_only = DefaultGateway {
            v4_gateway: None,
            v4_interface: Some("en0".to_owned()),
            v6_gateway: None,
            v6_interface: None,
        };
        // macOS accepts interface-only; Windows requires IPv4 gateway IP.
        assert!(validate_exclude_gateway(&cfg, Some(&gw_iface_only), false).is_ok());
        assert!(validate_exclude_gateway(&cfg, Some(&gw_iface_only), true).is_err());

        let gw_v4 = DefaultGateway {
            v4_gateway: Some("192.168.1.1".parse().unwrap()),
            v4_interface: None,
            v6_gateway: None,
            v6_interface: None,
        };
        assert!(validate_exclude_gateway(&cfg, Some(&gw_v4), true).is_ok());
    }

    #[test]
    fn apply_with_runner_partial_failure_rollback_and_pre_cleanup() {
        let s0 = RouteCommand::new("cmd", ["step0"]);
        let r0 = RouteCommand::new("cmd", ["undo0"]);
        let s1 = RouteCommand::new("cmd", ["step1"]);
        let r1 = RouteCommand::new("cmd", ["undo1"]);
        let s2 = RouteCommand::new("cmd", ["step2"]);
        let r2 = RouteCommand::new("cmd", ["undo2"]);
        let pre = RouteCommand::new("cmd", ["pre-clean"]);

        let make_plan = || {
            let mut b = PlanBuilder::default();
            b.pre_cleanup.push(pre.clone());
            b.push_step(s0.clone(), Some(r0.clone()));
            b.push_step(s1.clone(), Some(r1.clone()));
            b.push_step(s2.clone(), Some(r2.clone()));
            b.finish()
        };

        // Failure at step 0 -> pre_cleanup runs (stops on first error), 0 rollbacks run.
        let mut mgr = AutoRouteManager::new(sample_config());
        let mut log = Vec::new();
        let mut pre_hits = 0usize;
        let err = mgr.apply_with_runner(make_plan(), |cmd| {
            log.push(cmd.clone());
            if *cmd == pre {
                pre_hits += 1;
                if pre_hits <= 2 {
                    return Ok(());
                }
                bail!("ENOENT");
            }
            if *cmd == s0 {
                bail!("step0 failed");
            }
            Ok(())
        });
        assert!(err.is_err());
        assert!(!mgr.is_applied());
        assert_eq!(log, vec![pre.clone(), pre.clone(), pre.clone(), s0.clone()]);

        // Failure at step 2 -> rolls back step 1 then step 0 in reverse order, never step 2.
        let mut mgr = AutoRouteManager::new(sample_config());
        let mut log = Vec::new();
        let err = mgr.apply_with_runner(make_plan(), |cmd| {
            log.push(cmd.clone());
            if *cmd == pre {
                bail!("ENOENT");
            }
            if *cmd == s2 {
                bail!("step2 failed");
            }
            Ok(())
        });
        assert!(err.is_err());
        assert!(!mgr.is_applied());
        assert_eq!(
            log,
            vec![
                pre.clone(),
                s0.clone(),
                s1.clone(),
                s2.clone(),
                r1.clone(),
                r0.clone(),
            ]
        );
    }

    #[test]
    fn auto_route_config_serde_round_trip() {
        let cfg = sample_config();
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"interfaceName\""));
        assert!(json.contains("\"inet4Address\""));
        assert!(json.contains("\"strictRoute\""));
        assert!(json.contains("\"autoDetectInterface\""));
        assert!(json.contains("\"excludeCidrs\""));
        assert!(json.contains("\"dnsServers\""));
        assert!(json.contains("\"bypassMark\""));

        let decoded: AutoRouteConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, decoded);
    }
}
