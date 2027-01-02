//! Reserve sockets before publishing a profile. Rollback uses the same bind and
//! start paths with the original live handlers, including their API users.

use super::*;
use tokio::net::UdpSocket;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum Address {
    Tcp(SocketAddr),
    Udp(SocketAddr),
    Unix(PathBuf),
    TunName(String),
    TunFd(i32),
}

#[derive(Default)]
pub(super) struct Sockets {
    tcp: Vec<TcpListener>,
    udp: Vec<UdpSocket>,
    endpoints: Vec<quinn::Endpoint>,
    #[cfg(unix)]
    unix: Option<UnixListener>,
    tun: Option<crate::tun::Device>,
}

fn parse_tcp_inbound_addr(listen: Option<&str>, port: u16) -> Result<SocketAddr> {
    let ip = crate::config::listen_ip(
        listen,
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    )?;
    Ok(SocketAddr::new(ip, port))
}

fn parse_target_authority(authority: &str) -> Result<crate::routing::Target> {
    let authority = authority.trim();
    let (host_str, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (ip_part, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 authority: {authority:?}"))?;
        let port_part = after
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("missing port in authority: {authority:?}"))?;
        (ip_part, port_part)
    } else {
        authority
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("missing port in authority: {authority:?}"))?
    };
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in authority {authority:?}"))?;
    let host = match host_str.parse::<std::net::IpAddr>() {
        Ok(ip) => crate::routing::Host::Ip(ip),
        Err(_) => crate::routing::Host::Name(host_str.to_owned()),
    };
    Ok(crate::routing::Target { host, port })
}

#[allow(clippy::too_many_arguments)]
async fn forward_tcp_stream<S>(
    backend: Arc<Backend>,
    traffic: Arc<crate::state::Traffic>,
    inbound_tag: &str,
    email: &str,
    peer: SocketAddr,
    listener: SocketAddr,
    target: crate::routing::Target,
    stream: S,
) -> Result<()>
where
    S: crate::backend::Tunnel,
{
    let flow = crate::backend::Flow {
        inbound: inbound_tag,
        email,
        id: uuid::Uuid::nil(),
        route: 0,
        peer,
        listener,
    };
    let (origin, outbound_tag, clash_handle) = backend
        .open_tcp_metered(
            flow,
            &target,
            &crate::sniff::Sniffing::default(),
            &crate::sniff::Detected::default(),
        )
        .await?;
    let mut meter = crate::state::Meter::new_with_id_level(
        traffic.clone(),
        inbound_tag,
        outbound_tag.as_deref(),
        email,
        uuid::Uuid::nil(),
        peer.ip(),
        0,
    );
    if let Some(handle) = clash_handle {
        meter = meter.with_clash_tracker(handle);
    }
    let origin = crate::state::Metered::new(origin, meter);
    let (mut client_r, mut client_w) = tokio::io::split(stream);
    let (mut origin_r, mut origin_w) = tokio::io::split(origin);
    let progress = crate::half_close::Progress::default();
    let up_progress = progress.clone();
    let down_progress = progress.clone();
    let uplink = async {
        crate::half_close::copy_progress(&mut client_r, &mut origin_w, up_progress)
            .await
            .map(|_| ())
    };
    let downlink = async {
        crate::half_close::copy_progress(&mut origin_r, &mut client_w, down_progress)
            .await
            .map(|_| ())
    };
    let idle = traffic.policy.conn_idle_timeout();
    let uplink_only = traffic.policy.uplink_only_timeout();
    let downlink_only = traffic.policy.downlink_only_timeout();
    let relay = crate::half_close::join_with_timeouts(
        uplink,
        downlink,
        progress.clone(),
        downlink_only,
        uplink_only,
    );
    crate::half_close::until_idle(relay, progress, idle).await?;
    Ok(())
}

fn effective_flow_tag<'a>(tag: &'a str, fallback: &'a str) -> &'a str {
    let display = crate::state::display_tag(tag);
    if display.is_empty() {
        fallback
    } else {
        display
    }
}

impl RunningKind {
    pub(super) fn new(parsed: ParsedInbound) -> Result<Self> {
        Ok(match parsed {
            ParsedInbound::Vless(inbound) => {
                let config_users = inbound.users.read().unwrap().keys().copied().collect();
                Self::Vless {
                    key: VlessBindKey::from_inbound(&inbound),
                    users: inbound.users.clone(),
                    config_users,
                    live: Arc::new(RwLock::new(Arc::new(inbound))),
                }
            }
            ParsedInbound::Local(inbound) => Self::Local {
                key: LocalBindKey::from_inbound(&inbound),
                live: Arc::new(RwLock::new(Arc::new(inbound))),
            },
            ParsedInbound::Shadowsocks(inbound) => {
                let config_users = inbound.users.read().unwrap().keys().copied().collect();
                Self::Shadowsocks {
                    config_users,
                    inbound: Arc::new(inbound),
                }
            }
            ParsedInbound::Hysteria(inbound) => {
                let config_users = inbound.users.read().unwrap().keys().cloned().collect();
                Self::Hysteria {
                    config_users,
                    inbound: Arc::new(inbound),
                }
            }
            ParsedInbound::Dokodemo(inbound) => Self::Dokodemo(Arc::new(inbound)),
            ParsedInbound::Wireguard(inbound) => Self::WireGuard(Arc::new(inbound)),
            ParsedInbound::Tun(inbound) => Self::Tun(Arc::new(inbound)),
            ParsedInbound::Tuic(inbound) => Self::Tuic(Arc::new(inbound)),
            ParsedInbound::ShadowQuic(inbound) => Self::ShadowQuic(Arc::new(inbound)),
            ParsedInbound::AnyTls(tag, cfg) => {
                let addr = parse_tcp_inbound_addr(cfg.listen.as_deref(), cfg.port)?;
                let inbound = Arc::new(crate::anytls::AnyTlsInbound::new(cfg)?);
                Self::AnyTls { tag, addr, inbound }
            }
            ParsedInbound::ShadowTls(tag, cfg) => {
                let addr = parse_tcp_inbound_addr(cfg.listen.as_deref(), cfg.port)?;
                let inbound = Arc::new(crate::shadowtls::ShadowTlsInbound::new(cfg));
                Self::ShadowTls { tag, addr, inbound }
            }
            ParsedInbound::Naive(cfg) => {
                let addr = parse_tcp_inbound_addr(cfg.listen.as_deref(), cfg.port)?;
                let tag = cfg.tag.clone();
                let inbound = Arc::new(crate::naive::NaiveInbound::new(cfg));
                Self::Naive { tag, addr, inbound }
            }
            ParsedInbound::Mieru(tag, cfg) => {
                let addr = parse_tcp_inbound_addr(cfg.listen.as_deref(), cfg.port)?;
                let inbound = Arc::new(crate::mieru::MieruInbound::new(cfg));
                Self::Mieru { tag, addr, inbound }
            }
            ParsedInbound::Masque(inbound) => {
                let addr = inbound.listen_addr()?;
                let config = inbound.config.clone();
                Self::Masque {
                    addr,
                    config,
                    inbound: Mutex::new(Some(inbound)),
                }
            }
        })
    }

    pub(super) fn v6only(&self) -> bool {
        match self {
            Self::Vless { key, .. } => key.v6only,
            Self::Local { key, .. } => key.v6only,
            Self::Hysteria { inbound, .. } => inbound.socket_options.v6only,
            Self::Tuic(inbound) => inbound.socket_options.v6only,
            Self::ShadowQuic(inbound) => inbound.socket_options.v6only,
            _ => false,
        }
    }

    pub(super) fn addresses(&self) -> Vec<Address> {
        let (addresses, tcp, udp) = match self {
            Self::Vless { key, .. } => {
                if let Some((path, _)) = &key.unix {
                    return vec![Address::Unix(path.clone())];
                }
                (&key.addresses, !key.is_h3, key.is_h3)
            }
            Self::Local { key, .. } => (&key.addresses, true, false),
            Self::Shadowsocks { inbound, .. } => {
                let key = inbound.bind_key();
                (&inbound.addresses, key.tcp, key.udp)
            }
            Self::Dokodemo(inbound) => {
                let (tcp, udp) = inbound.networks();
                (&inbound.addresses, tcp, udp)
            }
            Self::WireGuard(inbound) => (&inbound.addresses, false, true),
            Self::Hysteria { inbound, .. } => (&inbound.addresses, false, true),
            Self::Tuic(inbound) => (&inbound.addresses, false, true),
            Self::ShadowQuic(inbound) => (&inbound.addresses, false, true),
            Self::AnyTls { addr, .. }
            | Self::ShadowTls { addr, .. }
            | Self::Naive { addr, .. }
            | Self::Mieru { addr, .. } => return vec![Address::Tcp(*addr)],
            Self::Masque { addr, .. } => return vec![Address::Udp(*addr)],
            Self::Tun(inbound) => {
                return if let Some(fd) = inbound.tun_fd {
                    vec![Address::TunFd(fd)]
                } else {
                    vec![Address::TunName(inbound.name.clone())]
                };
            }
            Self::ReverseBridge => return Vec::new(),
        };
        let mut keys = Vec::new();
        for &address in addresses {
            if tcp {
                keys.push(Address::Tcp(address));
            }
            if udp {
                keys.push(Address::Udp(address));
            }
        }
        keys
    }

    pub(super) fn bind(&self, sockets: &mut Sockets, address: Address) -> Result<()> {
        match (self, address) {
            (Self::Vless { live, .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(crate::bind(&live.read().unwrap(), addr)?);
            }
            (Self::Vless { live, .. }, Address::Udp(addr)) => {
                let inbound = live.read().unwrap();
                let Transport::Http3 { server, mask, .. } = &inbound.transport else {
                    anyhow::bail!("expected HTTP/3 inbound");
                };
                let options = &inbound.socket_options;
                sockets.endpoints.push(quic::listen_with(
                    addr,
                    server.clone(),
                    mask,
                    options.mark as u32,
                    &options.interface,
                    options.v6only,
                )?);
            }
            #[cfg(unix)]
            (Self::Vless { live, .. }, Address::Unix(_)) => {
                let inbound = live.read().unwrap();
                sockets.unix = Some(crate::bind_unix(
                    inbound.unix.as_ref().context("missing Unix address")?,
                )?);
            }
            #[cfg(not(unix))]
            (Self::Vless { .. }, Address::Unix(path)) => {
                anyhow::bail!(
                    "Unix socket inbound '{}' is not supported on this OS",
                    path.display()
                );
            }
            (Self::Local { live, .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(
                    crate::bind_tcp_listener(addr, &live.read().unwrap().socket_options)
                        .with_context(|| format!("bind local inbound {addr}"))?,
                );
            }
            (Self::Dokodemo(inbound), Address::Tcp(addr)) => {
                sockets.tcp.push(inbound.bind_tcp(addr)?)
            }
            (Self::Dokodemo(inbound), Address::Udp(addr)) => {
                sockets.udp.push(inbound.bind_udp(addr)?)
            }
            (Self::Shadowsocks { inbound, .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(inbound.bind_tcp(addr)?)
            }
            (Self::Shadowsocks { inbound, .. }, Address::Udp(addr)) => {
                sockets.udp.push(inbound.bind_udp(addr)?)
            }
            (Self::Hysteria { inbound, .. }, Address::Udp(addr)) => {
                sockets.endpoints.push(inbound.bind_endpoint(addr)?)
            }
            (Self::WireGuard(inbound), Address::Udp(addr)) => {
                sockets.udp.push(inbound.bind_udp(addr)?)
            }
            (Self::Tuic(inbound), Address::Udp(addr)) => {
                sockets.endpoints.push(inbound.bind_endpoint(addr)?)
            }
            (Self::ShadowQuic(inbound), Address::Udp(addr)) => {
                sockets.endpoints.push(inbound.bind_endpoint(addr)?)
            }
            (Self::AnyTls { .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(
                    crate::bind_tcp_listener(addr, &crate::config::SocketOptions::default())
                        .with_context(|| format!("bind anytls inbound on {addr}"))?,
                );
            }
            (Self::ShadowTls { .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(
                    crate::bind_tcp_listener(addr, &crate::config::SocketOptions::default())
                        .with_context(|| format!("bind shadowtls inbound on {addr}"))?,
                );
            }
            (Self::Naive { .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(
                    crate::bind_tcp_listener(addr, &crate::config::SocketOptions::default())
                        .with_context(|| format!("bind naive inbound on {addr}"))?,
                );
            }
            (Self::Mieru { .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(
                    crate::bind_tcp_listener(addr, &crate::config::SocketOptions::default())
                        .with_context(|| format!("bind mieru inbound on {addr}"))?,
                );
            }
            (
                Self::Masque {
                    config, inbound, ..
                },
                Address::Udp(_),
            ) => {
                let mut guard = inbound.lock().unwrap();
                if guard.is_none() {
                    *guard = Some(crate::masque::MasqueInbound::new(config.clone())?);
                }
                let endpoint = guard
                    .as_ref()
                    .expect("masque inbound initialized")
                    .bind_endpoint()?;
                sockets.endpoints.push(endpoint);
            }
            (Self::Tun(inbound), Address::TunName(_) | Address::TunFd(_)) => {
                sockets.tun = Some(inbound.prepare()?);
            }
            _ => anyhow::bail!("inbound and socket type do not match"),
        }
        Ok(())
    }

    pub(super) fn prepare(&self) -> Result<Sockets> {
        let mut sockets = Sockets::default();
        for address in self.addresses() {
            self.bind(&mut sockets, address)?;
        }
        Ok(sockets)
    }

    // UDP sessions, QUIC drivers, and TUN devices can briefly outlive their accept loop.
    pub(super) async fn rebind(&self, sockets: &mut Sockets, address: Address) -> Result<()> {
        for delay in [1, 4, 16, 64] {
            match self.bind(sockets, address.clone()) {
                Err(error)
                    if matches!(address, Address::Udp(_))
                        && error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
                {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                Err(error)
                    if matches!(address, Address::TunName(_) | Address::TunFd(_))
                        && (error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                            matches!(
                                e.kind(),
                                std::io::ErrorKind::AddrInUse
                                    | std::io::ErrorKind::ResourceBusy
                                    | std::io::ErrorKind::WouldBlock
                            )
                        }) || format!("{error:#}").contains("already in use")) =>
                {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                result => return result,
            }
        }
        self.bind(sockets, address)
    }
}

impl ConfigReloader {
    pub(super) async fn restore_listeners(
        &self,
        mgr: &mut InboundManager,
        stopped: HashMap<String, RunningKind>,
    ) -> Result<()> {
        let mut errors = Vec::new();
        for (tag, kind) in stopped {
            let mut sockets = Sockets::default();
            let mut result = Ok(());
            for address in kind.addresses() {
                result = kind.rebind(&mut sockets, address).await;
                if result.is_err() {
                    break;
                }
            }
            match result {
                Ok(()) => self.start_bound(mgr, tag, kind, sockets),
                Err(error) => {
                    self.remove_state_tag(&tag);
                    mgr.fingerprints.remove(&tag);
                    self.state.configured_inbounds.write().unwrap().remove(&tag);
                    errors.push(format!("{}: {error:#}", crate::state::display_tag(&tag)));
                }
            }
        }
        anyhow::ensure!(
            errors.is_empty(),
            "failed to restore listeners: {}",
            errors.join("; ")
        );
        Ok(())
    }

    pub(super) fn start_bound(
        &self,
        mgr: &mut InboundManager,
        tag: String,
        kind: RunningKind,
        sockets: Sockets,
    ) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let backend = self.backend.clone();
        let stats = self.state.stats.clone();
        let tasks = match &kind {
            RunningKind::Vless { live, users, .. } => {
                let inbound = live.read().unwrap().clone();
                register_vless_tls(&self.cert_reloader, &inbound);
                activate_vless_acme(&inbound);
                if !sockets.tcp.is_empty() {
                    crate::start_probes(&inbound);
                }
                self.state
                    .inbounds
                    .write()
                    .unwrap()
                    .insert(tag.clone(), users.clone());
                let mut tasks = Vec::new();
                for listener in sockets.tcp {
                    tasks.push(tokio::spawn(crate::serve(
                        listener,
                        live.clone(),
                        backend.clone(),
                        stats.clone(),
                        shutdown_rx.clone(),
                    )));
                }
                for endpoint in &sockets.endpoints {
                    tasks.push(tokio::spawn(crate::serve_http3(
                        endpoint.clone(),
                        live.clone(),
                        backend.clone(),
                        stats.clone(),
                        shutdown_rx.clone(),
                    )));
                }
                #[cfg(unix)]
                if let Some(listener) = sockets.unix {
                    tasks.push(tokio::spawn(crate::serve_unix(
                        listener,
                        live.clone(),
                        backend,
                        stats,
                        shutdown_rx,
                    )));
                }
                tasks
            }
            RunningKind::Local { live, .. } => sockets
                .tcp
                .into_iter()
                .map(|listener| {
                    tokio::spawn(crate::client::serve_live(
                        listener,
                        live.clone(),
                        backend.clone(),
                        stats.clone(),
                        shutdown_rx.clone(),
                    ))
                })
                .collect(),
            RunningKind::Dokodemo(inbound) => {
                inbound.start_bound(sockets.tcp, sockets.udp, backend, stats, shutdown_rx)
            }
            RunningKind::Shadowsocks { inbound, .. } => {
                self.state
                    .shadowsocks
                    .write()
                    .unwrap()
                    .insert(tag.clone(), inbound.users.clone());
                if let Some(modern) = &inbound.modern {
                    self.state
                        .ss2022
                        .write()
                        .unwrap()
                        .insert(tag.clone(), modern.info());
                } else {
                    self.state.ss2022.write().unwrap().remove(&tag);
                }
                inbound.start_bound(sockets.tcp, sockets.udp, backend, stats, shutdown_rx)
            }
            RunningKind::Hysteria { inbound, .. } => {
                self.state
                    .hysteria
                    .write()
                    .unwrap()
                    .insert(tag.clone(), inbound.users.clone());
                inbound.start_bound(&sockets.endpoints, backend, stats, shutdown_rx)
            }
            RunningKind::WireGuard(inbound) => {
                inbound.start_bound(sockets.udp, backend, stats, shutdown_rx)
            }
            RunningKind::Tun(inbound) => vec![inbound.start_bound(
                sockets.tun.expect("prepared TUN"),
                backend,
                stats,
                shutdown_rx,
            )],
            RunningKind::Tuic(inbound) => {
                inbound.start_bound(&sockets.endpoints, backend, stats, shutdown_rx)
            }
            RunningKind::ShadowQuic(inbound) => {
                inbound.start_bound(&sockets.endpoints, backend, stats, shutdown_rx)
            }
            RunningKind::Masque { inbound, .. } => {
                let masque = inbound.lock().unwrap().take().expect("prepared MASQUE");
                let endpoint = sockets.endpoints[0].clone();
                vec![tokio::spawn(masque.serve_bound(
                    endpoint,
                    stats,
                    shutdown_rx,
                ))]
            }
            RunningKind::AnyTls {
                tag: cfg_tag,
                addr,
                inbound,
            } => {
                let flow_tag: Arc<str> = Arc::from(effective_flow_tag(cfg_tag, "anytls"));
                let fallback_addr = *addr;
                sockets
                    .tcp
                    .into_iter()
                    .map(|listener| {
                        let local_addr = listener.local_addr().unwrap_or(fallback_addr);
                        let inbound = inbound.clone();
                        let backend = backend.clone();
                        let traffic = stats.clone();
                        let flow_tag = Arc::clone(&flow_tag);
                        let mut acceptor = crate::inbound_pipeline::TcpAcceptor::new(
                            listener,
                            flow_tag.to_string(),
                            "anytls",
                            traffic.clone(),
                            shutdown_rx.clone(),
                        );
                        tokio::spawn(async move {
                            while let Some(accepted) = acceptor.next().await? {
                                let inbound = inbound.clone();
                                let backend = backend.clone();
                                let traffic = traffic.clone();
                                let flow_tag = Arc::clone(&flow_tag);
                                tokio::spawn(async move {
                                    let _slot = accepted._slot;
                                    let _active = accepted._active;
                                    match inbound.accept(accepted.socket).await {
                                        Ok((user_name, session)) => {
                                            let user_name: Arc<str> = Arc::from(user_name);
                                            if let Some(mut accept_rx) = session.take_accept_rx() {
                                                while let Some((target, stream)) =
                                                    accept_rx.recv().await
                                                {
                                                    let backend = backend.clone();
                                                    let traffic = traffic.clone();
                                                    let user_name = Arc::clone(&user_name);
                                                    let flow_tag = Arc::clone(&flow_tag);
                                                    tokio::spawn(async move {
                                                        if let Err(err) = forward_tcp_stream(
                                                            backend,
                                                            traffic,
                                                            &flow_tag,
                                                            &user_name,
                                                            accepted.peer,
                                                            local_addr,
                                                            target,
                                                            stream,
                                                        )
                                                        .await
                                                        {
                                                            crate::log::warn(
                                                                "proxy/anytls",
                                                                &format!("forward failed: {err}"),
                                                            );
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            crate::log::warn(
                                                "proxy/anytls",
                                                &format!("handshake failed: {err}"),
                                            );
                                        }
                                    }
                                });
                            }
                            Ok(())
                        })
                    })
                    .collect()
            }
            RunningKind::ShadowTls {
                tag: cfg_tag,
                addr,
                inbound,
            } => {
                let flow_tag: Arc<str> = Arc::from(effective_flow_tag(cfg_tag, "shadowtls"));
                let fallback_addr = *addr;
                sockets
                    .tcp
                    .into_iter()
                    .map(|listener| {
                        let local_addr = listener.local_addr().unwrap_or(fallback_addr);
                        let inbound = inbound.clone();
                        let backend = backend.clone();
                        let traffic = stats.clone();
                        let flow_tag = Arc::clone(&flow_tag);
                        let mut acceptor = crate::inbound_pipeline::TcpAcceptor::new(
                            listener,
                            flow_tag.to_string(),
                            "shadowtls",
                            traffic.clone(),
                            shutdown_rx.clone(),
                        );
                        tokio::spawn(async move {
                            while let Some(accepted) = acceptor.next().await? {
                                let inbound = inbound.clone();
                                let backend = backend.clone();
                                let traffic = traffic.clone();
                                let flow_tag = Arc::clone(&flow_tag);
                                tokio::spawn(async move {
                                    let _slot = accepted._slot;
                                    let _active = accepted._active;
                                    match inbound.accept(accepted.socket).await {
                                        Ok(
                                            crate::shadowtls::ShadowTlsAcceptResult::Authenticated {
                                                user,
                                                stream,
                                            },
                                        ) => {
                                            let hs = &inbound.config().handshake;
                                            let host = match hs.server.parse::<std::net::IpAddr>() {
                                                Ok(ip) => crate::routing::Host::Ip(ip),
                                                Err(_) => {
                                                    crate::routing::Host::Name(hs.server.clone())
                                                }
                                            };
                                            let target = crate::routing::Target {
                                                host,
                                                port: hs.port,
                                            };
                                            if let Err(err) = forward_tcp_stream(
                                                backend,
                                                traffic,
                                                &flow_tag,
                                                &user.name,
                                                accepted.peer,
                                                local_addr,
                                                target,
                                                stream,
                                            )
                                            .await
                                            {
                                                crate::log::warn(
                                                    "proxy/shadowtls",
                                                    &format!("forward failed: {err}"),
                                                );
                                            }
                                        }
                                        Ok(
                                            crate::shadowtls::ShadowTlsAcceptResult::FallbackCompleted,
                                        ) => {}
                                        Err(err) => {
                                            crate::log::warn(
                                                "proxy/shadowtls",
                                                &format!("handshake failed: {err}"),
                                            );
                                        }
                                    }
                                });
                            }
                            Ok(())
                        })
                    })
                    .collect()
            }
            RunningKind::Naive {
                tag: cfg_tag,
                addr,
                inbound,
            } => {
                let flow_tag: Arc<str> = Arc::from(effective_flow_tag(cfg_tag, "naive"));
                let fallback_addr = *addr;
                sockets
                    .tcp
                    .into_iter()
                    .map(|listener| {
                        let local_addr = listener.local_addr().unwrap_or(fallback_addr);
                        let inbound = inbound.clone();
                        let backend = backend.clone();
                        let traffic = stats.clone();
                        let flow_tag = Arc::clone(&flow_tag);
                        let mut acceptor = crate::inbound_pipeline::TcpAcceptor::new(
                            listener,
                            flow_tag.to_string(),
                            "naive",
                            traffic.clone(),
                            shutdown_rx.clone(),
                        );
                        tokio::spawn(async move {
                            while let Some(accepted) = acceptor.next().await? {
                                let inbound = inbound.clone();
                                let backend = backend.clone();
                                let traffic = traffic.clone();
                                let flow_tag = Arc::clone(&flow_tag);
                                tokio::spawn(async move {
                                    let _slot = accepted._slot;
                                    let _active = accepted._active;
                                    let peer = accepted.peer;
                                    let res = inbound
                                        .accept_h2(
                                            accepted.socket,
                                            move |target_str, user, stream| {
                                                let backend = backend.clone();
                                                let traffic = traffic.clone();
                                                let flow_tag = Arc::clone(&flow_tag);
                                                async move {
                                                    let target =
                                                        parse_target_authority(&target_str)?;
                                                    let email = user
                                                        .as_ref()
                                                        .map(|u| u.username.as_str())
                                                        .unwrap_or("");
                                                    forward_tcp_stream(
                                                        backend, traffic, &flow_tag, email, peer,
                                                        local_addr, target, stream,
                                                    )
                                                    .await
                                                }
                                            },
                                        )
                                        .await;
                                    if let Err(err) = res {
                                        crate::log::warn(
                                            "proxy/naive",
                                            &format!("connection failed: {err}"),
                                        );
                                    }
                                });
                            }
                            Ok(())
                        })
                    })
                    .collect()
            }
            RunningKind::Mieru {
                tag: cfg_tag,
                addr,
                inbound,
            } => {
                let flow_tag: Arc<str> = Arc::from(effective_flow_tag(cfg_tag, "mieru"));
                let fallback_addr = *addr;
                sockets
                    .tcp
                    .into_iter()
                    .map(|listener| {
                        let local_addr = listener.local_addr().unwrap_or(fallback_addr);
                        let inbound = inbound.clone();
                        let backend = backend.clone();
                        let traffic = stats.clone();
                        let flow_tag = Arc::clone(&flow_tag);
                        let mut acceptor = crate::inbound_pipeline::TcpAcceptor::new(
                            listener,
                            flow_tag.to_string(),
                            "mieru",
                            traffic.clone(),
                            shutdown_rx.clone(),
                        );
                        tokio::spawn(async move {
                            while let Some(accepted) = acceptor.next().await? {
                                let inbound = inbound.clone();
                                let backend = backend.clone();
                                let traffic = traffic.clone();
                                let flow_tag = Arc::clone(&flow_tag);
                                tokio::spawn(async move {
                                    let _slot = accepted._slot;
                                    let _active = accepted._active;
                                    match inbound.accept(accepted.socket).await {
                                        Ok((user, session)) => {
                                            let user_name: Arc<str> = Arc::from(user.name);
                                            while let Some((target, stream)) =
                                                session.accept_stream().await
                                            {
                                                let backend = backend.clone();
                                                let traffic = traffic.clone();
                                                let user_name = Arc::clone(&user_name);
                                                let flow_tag = Arc::clone(&flow_tag);
                                                tokio::spawn(async move {
                                                    if let Err(err) = forward_tcp_stream(
                                                        backend,
                                                        traffic,
                                                        &flow_tag,
                                                        &user_name,
                                                        accepted.peer,
                                                        local_addr,
                                                        target,
                                                        stream,
                                                    )
                                                    .await
                                                    {
                                                        crate::log::warn(
                                                            "proxy/mieru",
                                                            &format!("forward failed: {err}"),
                                                        );
                                                    }
                                                });
                                            }
                                        }
                                        Err(err) => {
                                            crate::log::warn(
                                                "proxy/mieru",
                                                &format!("handshake failed: {err}"),
                                            );
                                        }
                                    }
                                });
                            }
                            Ok(())
                        })
                    })
                    .collect()
            }
            RunningKind::ReverseBridge => unreachable!("bridges have no listener"),
        };
        self.state.removed_inbounds.write().unwrap().remove(&tag);
        mgr.running.insert(
            tag,
            RunningInbound {
                kind,
                endpoints: sockets.endpoints,
                shutdown_tx,
                tasks,
            },
        );
    }
}
