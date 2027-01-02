use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context as _, Result};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use uuid::Uuid;

use crate::api_clash::{ClashApiState, ClashConnectionHandle};
use crate::egress::Egress;
use crate::go_router::GoRouter;
use crate::routing::{Host, Router, Target};
use crate::sniff::{Detected, Sniffing};
use crate::vision;

static CLASH_API: RwLock<Option<Arc<ClashApiState>>> = RwLock::new(None);

/// Lock-free fast-path lookup of the global [`ClashApiState`].
/// When Clash API is disabled, returns `None` via a single relaxed atomic load
/// without acquiring the `CLASH_API` `RwLock`.
#[inline]
pub(crate) fn clash_api_global() -> Option<Arc<ClashApiState>> {
    if !crate::api_clash::is_clash_active() {
        return None;
    }
    CLASH_API.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
pub(crate) fn test_clash_api_write_guard()
-> std::sync::RwLockWriteGuard<'static, Option<Arc<ClashApiState>>> {
    CLASH_API.write().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) fn test_set_clash_api_global(clash_api: Option<Arc<ClashApiState>>) {
    let active = clash_api.is_some();
    if !active {
        crate::api_clash::set_clash_active(false);
    }
    *CLASH_API.write().unwrap_or_else(|e| e.into_inner()) = clash_api;
    if active {
        crate::api_clash::set_clash_active(true);
    }
}

pub trait Tunnel: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any> Tunnel for T {}

pub enum Backend {
    Native(Router),
    Go(GoRouter),
}

#[derive(Clone, Copy)]
pub struct Flow<'a> {
    pub inbound: &'a str,
    pub email: &'a str,
    pub id: Uuid,
    /// The 7th and 8th bytes of a VLESS client's UUID, 0 otherwise.
    pub route: u16,
    pub peer: SocketAddr,
    pub listener: SocketAddr,
}

impl Backend {
    /// Attaches a live [`ClashApiState`] for connection tracking and dynamic proxy selection.
    pub fn with_clash_api(self, clash_api: Arc<ClashApiState>) -> Self {
        self.set_clash_api(Some(clash_api));
        self
    }

    /// Sets or clears the live [`ClashApiState`] without changing the `Backend` enum layout.
    pub fn set_clash_api(&self, clash_api: Option<Arc<ClashApiState>>) {
        let active = clash_api.is_some();
        if !active {
            crate::api_clash::set_clash_active(false);
        }
        *CLASH_API.write().unwrap_or_else(|e| e.into_inner()) = clash_api;
        if active {
            crate::api_clash::set_clash_active(true);
        }
    }

    /// Returns the currently attached [`ClashApiState`], if any.
    /// Takes a lock-free `AtomicBool` fast path when Clash API is disabled.
    #[inline]
    pub fn clash_api(&self) -> Option<Arc<ClashApiState>> {
        clash_api_global()
    }

    pub async fn open_tcp(
        &self,
        flow: Flow<'_>,
        target: &Target,
        sniffing: &Sniffing,
        detected: &Detected,
    ) -> Result<(Box<dyn Tunnel>, Option<String>)> {
        let (stream, tag, clash_handle) = self
            .open_tcp_metered(flow, target, sniffing, detected)
            .await?;
        let stream = match clash_handle {
            Some(handle) => Box::new(ClashTrackedTunnel {
                inner: stream,
                handle,
            }) as Box<dyn Tunnel>,
            None => stream,
        };
        Ok((stream, tag.map(|t| t.to_string())))
    }

    /// Opens an outbound TCP tunnel and returns any [`ClashConnectionHandle`] separately
    /// so callers using [`crate::state::Metered`] can attach Clash tracking/cancellation
    /// directly to `Meter` without wrapping `Box<dyn Tunnel>` (preserving `splice(2)` and
    /// lock-free `TcpStream::into_split()`).
    pub async fn open_tcp_metered(
        &self,
        flow: Flow<'_>,
        target: &Target,
        sniffing: &Sniffing,
        detected: &Detected,
    ) -> Result<(
        Box<dyn Tunnel>,
        Option<Arc<str>>,
        Option<ClashConnectionHandle>,
    )> {
        // Xray's dialer gives TCP alone 16 s; this covers the whole way out, so a
        // lost SYN or DNS packet is retried instead of failing the session.
        const CONNECT: Duration = Duration::from_secs(16);
        // When a balancer has healthy alternatives, bound each individual attempt so
        // a blackholed server fails over quickly instead of stalling the whole 16 s budget.
        const BALANCER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
        const MAX_BALANCER_RETRIES: usize = 2;
        let clash_api = self.clash_api();
        timeout(CONNECT, async {
            match self {
                Self::Native(router) => {
                    let mut route = router
                        .route(target, "tcp", flow, sniffing, detected)
                        .await?;
                    if let Some(clash) = &clash_api {
                        let override_tag = route
                            .balancer
                            .as_deref()
                            .and_then(|b| clash.selected_proxy(b))
                            .or_else(|| clash.selected_proxy(&route.tag));
                        if let Some(selected) = override_tag
                            && selected.as_str() != route.tag.as_ref()
                            && let Some(egress) = router.egress(&selected)
                        {
                            let addresses = match egress.as_ref() {
                                Egress::Direct(direct) if direct.dialer_proxy().is_none() => {
                                    direct.addresses(router, &route.target, true).await?
                                }
                                _ => Vec::new(),
                            };
                            route.tag = Arc::from(selected);
                            route.egress = egress;
                            route.addresses = addresses;
                            route.balancer = None;
                        }
                    }
                    let has_alt = route.balancer.as_deref().is_some_and(|b| {
                        router.has_balancer_alternative(b, &[route.tag.to_string()])
                    });
                    let started = tokio::time::Instant::now();
                    let first_res = if has_alt {
                        match timeout(
                            BALANCER_ATTEMPT_TIMEOUT,
                            dial_with_source(
                                router,
                                &route.egress,
                                &route.target,
                                &route.addresses,
                                Some(flow.peer),
                            ),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(_) => Err(anyhow::anyhow!(
                                "balanced outbound {:?} dial timed out",
                                route.tag
                            )),
                        }
                    } else {
                        dial_with_source(
                            router,
                            &route.egress,
                            &route.target,
                            &route.addresses,
                            Some(flow.peer),
                        )
                        .await
                    };
                    match first_res {
                        Ok(stream) => {
                            router.report_dial_success(
                                &route.tag,
                                &route.egress,
                                started.elapsed(),
                            );
                            let handle = create_clash_handle(
                                clash_api.as_ref(),
                                flow,
                                &route.target,
                                Some(&route.tag),
                            );
                            Ok((stream, Some(route.tag), handle))
                        }
                        Err(first_err) => {
                            router.report_dial_failure(&route.tag, &route.egress);
                            if let Some(balancer_tag) = route.balancer.as_deref() {
                                let mut tried = Vec::with_capacity(1 + MAX_BALANCER_RETRIES);
                                tried.push(route.tag.to_string());
                                for _ in 0..MAX_BALANCER_RETRIES {
                                    let Some((alt_tag, alt_egress, alt_addrs)) = router
                                        .pick_balancer_retry(
                                            balancer_tag,
                                            &route.target,
                                            flow.inbound,
                                            &tried,
                                        )
                                        .await
                                    else {
                                        break;
                                    };
                                    tried.push(alt_tag.to_string());
                                    let more_alts =
                                        router.has_balancer_alternative(balancer_tag, &tried);
                                    let attempt_started = tokio::time::Instant::now();
                                    let attempt_res = if more_alts {
                                        match timeout(
                                            BALANCER_ATTEMPT_TIMEOUT,
                                            dial_with_source(
                                                router,
                                                &alt_egress,
                                                &route.target,
                                                &alt_addrs,
                                                Some(flow.peer),
                                            ),
                                        )
                                        .await
                                        {
                                            Ok(res) => res,
                                            Err(_) => Err(anyhow::anyhow!(
                                                "balanced outbound {:?} dial timed out",
                                                alt_tag
                                            )),
                                        }
                                    } else {
                                        dial_with_source(
                                            router,
                                            &alt_egress,
                                            &route.target,
                                            &alt_addrs,
                                            Some(flow.peer),
                                        )
                                        .await
                                    };
                                    match attempt_res {
                                        Ok(stream) => {
                                            router.report_dial_success(
                                                &alt_tag,
                                                &alt_egress,
                                                attempt_started.elapsed(),
                                            );
                                            let handle = create_clash_handle(
                                                clash_api.as_ref(),
                                                flow,
                                                &route.target,
                                                Some(&alt_tag),
                                            );
                                            return Ok((stream, Some(alt_tag), handle));
                                        }
                                        Err(_) => {
                                            router.report_dial_failure(&alt_tag, &alt_egress);
                                        }
                                    }
                                }
                            }
                            Err(first_err)
                        }
                    }
                }
                Self::Go(router) => {
                    let stream = router
                        .open(flow.inbound, flow.id, flow.peer, flow.listener, target, 1)
                        .await?;
                    // Xray sends its response after it receives origin data. Expose the
                    // writer immediately and strip the header in the independent reader.
                    let stream: Box<dyn Tunnel> = Box::new(RelayTcp::new(stream));
                    let handle = create_clash_handle(clash_api.as_ref(), flow, target, None);
                    Ok((stream, None, handle))
                }
            }
        })
        .await?
    }

    pub fn go(&self) -> Option<&GoRouter> {
        match self {
            Self::Go(router) => Some(router),
            Self::Native(_) => None,
        }
    }
}

fn create_clash_handle(
    clash_api: Option<&Arc<ClashApiState>>,
    flow: Flow<'_>,
    target: &Target,
    outbound_tag: Option<&Arc<str>>,
) -> Option<ClashConnectionHandle> {
    let clash = clash_api?;
    let (host, dest_ip): (Arc<str>, Option<std::net::IpAddr>) = match &target.host {
        Host::Ip(ip) => (Arc::from(""), Some(*ip)),
        Host::Name(name) => (Arc::from(name.as_str()), None),
    };
    let chains = outbound_tag
        .map(|t| vec![Arc::clone(t)])
        .unwrap_or_default();
    Some(clash.track_connection_handle(
        "tcp",
        flow.inbound,
        flow.peer,
        dest_ip,
        target.port,
        host,
        chains,
        "MATCH",
        "",
    ))
}

/// RAII tunnel wrapper for callers of `Backend::open_tcp` that do not attach a [`crate::state::Meter`].
struct ClashTrackedTunnel {
    inner: Box<dyn Tunnel>,
    handle: ClashConnectionHandle,
}

impl AsyncRead for ClashTrackedTunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.handle.is_cancelled() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection closed by Clash API",
            )));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let read = buf.filled().len().saturating_sub(before) as u64;
            if read > 0 {
                self.handle.record_traffic(0, read);
            }
        }
        res
    }
}

impl AsyncWrite for ClashTrackedTunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.handle.is_cancelled() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection closed by Clash API",
            )));
        }
        let res = Pin::new(&mut *self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(written)) = &res
            && *written > 0
        {
            self.handle.record_traffic(*written as u64, 0);
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if self.handle.is_cancelled() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection closed by Clash API",
            )));
        }
        let res = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(written)) = &res
            && *written > 0
        {
            self.handle.record_traffic(*written as u64, 0);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Dials `target` through a named outbound tag (used for `sockopt.dialerProxy`).
pub fn dial_tag<'a>(
    router: &'a Router,
    tag: &'a str,
    target: &'a Target,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Box<dyn Tunnel>>> + Send + 'a>> {
    Box::pin(async move {
        let egress = router
            .egress(tag)
            .with_context(|| format!("unknown dialerProxy outbound {tag:?}"))?;
        let addresses = match egress.as_ref() {
            Egress::Direct(direct) if direct.dialer_proxy().is_none() => {
                direct.addresses(router, target, true).await?
            }
            _ => Vec::new(),
        };
        dial(router, &egress, target, &addresses).await
    })
}

/// A TCP stream to `target` through one outbound; `addresses` are for freedom.
pub async fn dial(
    router: &Router,
    egress: &Egress,
    target: &Target,
    addresses: &[SocketAddr],
) -> Result<Box<dyn Tunnel>> {
    dial_with_source(router, egress, target, addresses, None).await
}

/// Like [`dial`], with the original inbound source for an outbound
/// `proxy-protocol` header.
pub async fn dial_with_source(
    router: &Router,
    egress: &Egress,
    target: &Target,
    addresses: &[SocketAddr],
    source: Option<SocketAddr>,
) -> Result<Box<dyn Tunnel>> {
    Ok(match egress {
        Egress::Direct(direct) => {
            if let Some(proxy_tag) = direct.dialer_proxy() {
                dial_tag(router, proxy_tag, target).await?
            } else {
                let stream = direct.connect(addresses).await?;
                if let Some(fragment) = direct.fragment() {
                    Box::new(crate::egress::FragmentedStream::new(
                        stream,
                        fragment.clone(),
                    ))
                } else {
                    Box::new(stream)
                }
            }
        }
        Egress::Http(proxy) => proxy.connect(target).await?,
        Egress::Socks(proxy) => proxy.socks_connect(target).await?,
        Egress::Vless(proxy) => {
            if let Some(client) = &proxy.smux {
                return client
                    .open(target, false, || proxy.open_smux_transport(router, source))
                    .await;
            }
            if let Some(mux) = proxy.mux() {
                if mux.tcp_enabled() && !proxy.vision {
                    return mux
                        .open_tcp(target, || {
                            proxy.open_mux_transport_with_source(router, source)
                        })
                        .await;
                }
            }
            proxy.open_tunnel(router, target, 1, source).await?
        }
        Egress::Shadowsocks(remote) => Box::new(remote.connect(router, target).await?),
        Egress::Hysteria(server) => Box::new(server.tcp(router, target).await?),
        Egress::WireGuard(wg) => Box::new(wg.open_tcp(router, target).await?),
        Egress::AnyTls(proxy) => proxy.connect(target).await?,
        Egress::Tuic(proxy) => Box::new(proxy.tcp(router, target).await?),
        Egress::Masque(_proxy) => {
            anyhow::bail!("masque outbound relays UDP (CONNECT-UDP) and IP (CONNECT-IP) packets")
        }
        Egress::ShadowQuic(proxy) => Box::new(proxy.tcp(router, target).await?),
        Egress::ShadowTls(proxy) => Box::new(proxy.connect().await?),
        Egress::Mieru(proxy) => {
            let sess = proxy.connect_tcp().await?;
            Box::new(sess.open_stream(target).await?)
        }
        Egress::Naive(_proxy) => {
            anyhow::bail!("naive outbound requires TLS transport wrapper")
        }
        Egress::ReversePortal(portal) => {
            if portal.is_bridge_target(target) {
                portal.accept_bridge().await?
            } else {
                portal.open_tcp(target).await?
            }
        }
        Egress::Dns(dns_out) => {
            let dns_out = dns_out.clone();
            let (client, mut bridge) = tokio::io::duplex(16 * 1024);
            let resolver = router.dns_resolver();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                while bridge.read_exact(&mut len_buf).await.is_ok() {
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    if len == 0 || len > 4096 {
                        break;
                    }
                    let mut req = vec![0u8; len];
                    if bridge.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    // `None` is a deliberate drop (nonIPQuery); a failure closes the
                    // tunnel instead of leaving the client waiting.
                    let resp = match crate::dns::handle_dns_packet(
                        &req,
                        &dns_out,
                        resolver.as_ref(),
                    )
                    .await
                    {
                        Ok(Some(resp)) => resp,
                        Ok(None) => continue,
                        Err(_) => break,
                    };
                    let Ok(rlen) = u16::try_from(resp.len()) else {
                        break;
                    };
                    if bridge.write_all(&rlen.to_be_bytes()).await.is_err()
                        || bridge.write_all(&resp).await.is_err()
                        || bridge.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
            Box::new(client)
        }
        Egress::BlockHttp => Box::new(Http403Stream::new()),
        Egress::Block | Egress::Loopback(_) => anyhow::bail!("blocked outbound"),
    })
}

/// Xray `blackhole` with `response.type == "http"`: sends a 403 Forbidden and closes.
struct Http403Stream {
    pos: usize,
}

impl Http403Stream {
    const BODY: &'static [u8] =
        b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    fn new() -> Self {
        Self { pos: 0 }
    }
}

impl AsyncRead for Http403Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let rest = &Self::BODY[self.pos..];
        if rest.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let n = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Http403Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Xray waits this long for the first bytes to send along with the request header.
const FIRST_PAYLOAD: Duration = Duration::from_millis(500);

/// The client side of Vision: pads the upload, unpads the download directly
/// inline over `TlsStream` with no intermediate `duplex` pipe or extra task.
/// `header` is the VLESS request, not yet sent.
pub fn vision_cascade<Io>(
    stream: crate::tls_stream::TlsStream<rustls::ClientSide, Io>,
    id: Uuid,
    header: Vec<u8>,
    hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
) -> VisionCascadeStream<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let direct_read = stream.direct_read_control();
    let direct_write = stream.direct_write_switch();
    let encoder = vision::Encoder::new(id, direct_write.is_some());
    VisionCascadeStream {
        stream,
        id,
        encoder,
        direct_read,
        direct_write,
        header: Some(header),
        first_timer: Some(Box::pin(tokio::time::sleep(FIRST_PAYLOAD))),
        pending_out: Vec::new(),
        pending_pos: 0,
        pending_switch_direct: false,
        pending_raw_tail: Vec::new(),
        pending_raw_pos: 0,
        direct_tx: false,
        read_header: RelayHeaderState::Prefix {
            buf: [0; 2],
            offset: 0,
        },
        hint_sink,
        vision_read: CascadeReadState::Uuid {
            buf: [0; 16],
            pos: 0,
        },
    }
}

enum CascadeReadState {
    Uuid {
        buf: [u8; 16],
        pos: usize,
    },
    Header {
        buf: [u8; 5],
        pos: usize,
    },
    Content {
        cmd: u8,
        left: usize,
        padding: usize,
    },
    Padding {
        cmd: u8,
        left: usize,
    },
    Passthrough,
}

pub struct VisionCascadeStream<Io> {
    stream: crate::tls_stream::TlsStream<rustls::ClientSide, Io>,
    id: Uuid,
    encoder: vision::Encoder,
    direct_read: Arc<AtomicBool>,
    direct_write: Option<crate::tls_stream::DirectWrite>,
    header: Option<Vec<u8>>,
    first_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    pending_out: Vec<u8>,
    pending_pos: usize,
    pending_switch_direct: bool,
    pending_raw_tail: Vec<u8>,
    pending_raw_pos: usize,
    direct_tx: bool,
    read_header: RelayHeaderState,
    hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
    vision_read: CascadeReadState,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> VisionCascadeStream<Io> {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.pending_pos < self.pending_out.len() {
            let n = ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.pending_out[self.pending_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.pending_pos += n;
        }
        if !self.pending_out.is_empty() {
            self.pending_out.clear();
            self.pending_pos = 0;
        }
        if self.pending_switch_direct {
            ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
            if let Some(direct) = self.direct_write.take() {
                direct.switch.store(true, Ordering::Relaxed);
            }
            self.pending_switch_direct = false;
            self.direct_tx = true;
            // Release write scratch capacity once direct mode begins.
            self.pending_out = Vec::new();
        } else if self.header.is_none()
            && self.encoder.finished()
            && self.pending_out.capacity() > 0
        {
            // Non-TLS / TLS 1.2 streams finish padding without switching to direct;
            // release dead pending_out capacity once drained.
            self.pending_out = Vec::new();
        }
        while self.pending_raw_pos < self.pending_raw_tail.len() {
            let n = ready!(
                Pin::new(&mut self.stream)
                    .poll_write(cx, &self.pending_raw_tail[self.pending_raw_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.pending_raw_pos += n;
        }
        if !self.pending_raw_tail.is_empty() {
            self.pending_raw_tail = Vec::new();
            self.pending_raw_pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn finish_read_frame(&mut self, cmd: u8) {
        if cmd == 2 {
            self.direct_read.store(true, Ordering::Relaxed);
            self.vision_read = CascadeReadState::Passthrough;
        } else if cmd != 0 {
            self.vision_read = CascadeReadState::Passthrough;
        } else {
            self.vision_read = CascadeReadState::Header {
                buf: [0; 5],
                pos: 0,
            };
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for VisionCascadeStream<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        use std::future::Future;
        let this = &mut *self;

        // If the client has not written within FIRST_PAYLOAD (e.g. server-speaks-first),
        // flush the VLESS header + an empty Vision frame so the server dials the origin.
        if this.header.is_some()
            && let Some(timer) = this.first_timer.as_mut()
            && timer.as_mut().poll(cx).is_ready()
        {
            this.first_timer = None;
            if let Some(mut header) = this.header.take() {
                header.extend(this.encoder.empty_frame());
                this.pending_out = header;
                this.pending_pos = 0;
            }
        }
        if this.pending_pos < this.pending_out.len()
            || this.pending_switch_direct
            || this.pending_raw_pos < this.pending_raw_tail.len()
        {
            if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
                return Poll::Ready(Err(err));
            }
        }

        // Strip VLESS response header + record optional response hint.
        loop {
            match &mut this.read_header {
                RelayHeaderState::Prefix { buf, offset } => {
                    while *offset < buf.len() {
                        let mut hdr = ReadBuf::new(&mut buf[*offset..]);
                        ready!(Pin::new(&mut this.stream).poll_read(cx, &mut hdr))?;
                        if hdr.filled().is_empty() {
                            return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                        }
                        *offset += hdr.filled().len();
                    }
                    if buf[0] != 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "unsupported VLESS response version",
                        )));
                    }
                    let addons_len = usize::from(buf[1]);
                    if addons_len == 0 {
                        this.read_header = RelayHeaderState::Done;
                        break;
                    }
                    this.read_header = RelayHeaderState::Addons {
                        buf: vec![0; addons_len],
                        offset: 0,
                    };
                }
                RelayHeaderState::Addons { buf, offset } => {
                    while *offset < buf.len() {
                        let mut addons = ReadBuf::new(&mut buf[*offset..]);
                        ready!(Pin::new(&mut this.stream).poll_read(cx, &mut addons))?;
                        if addons.filled().is_empty() {
                            return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                        }
                        *offset += addons.filled().len();
                    }
                    if let Some((cache, tag)) = &this.hint_sink
                        && let Ok(Some(hint)) = crate::hints::decode_response_addons(buf)
                    {
                        cache.record(tag, hint);
                    }
                    this.read_header = RelayHeaderState::Done;
                    break;
                }
                RelayHeaderState::Done => break,
            }
        }

        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let start_len = dst.filled().len();
        loop {
            match &mut this.vision_read {
                CascadeReadState::Uuid { buf, pos } => {
                    let start = *pos;
                    let mut rb = ReadBuf::new(&mut buf[start..]);
                    ready!(Pin::new(&mut this.stream).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                    }
                    *pos += n;
                    if *pos == 16 {
                        if !bool::from(buf.ct_eq(this.id.as_bytes())) {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid Vision prefix",
                            )));
                        }
                        this.vision_read = CascadeReadState::Header {
                            buf: [0; 5],
                            pos: 0,
                        };
                    }
                }
                CascadeReadState::Header { buf, pos } => {
                    let start = *pos;
                    let mut rb = ReadBuf::new(&mut buf[start..]);
                    match Pin::new(&mut this.stream).poll_read(cx, &mut rb) {
                        Poll::Pending => {
                            return if dst.filled().len() > start_len {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {}
                    }
                    let n = rb.filled().len();
                    if n == 0 {
                        return if start == 0 {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()))
                        };
                    }
                    *pos += n;
                    if *pos == 5 {
                        let cmd = buf[0];
                        if cmd > 2 {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid Vision command",
                            )));
                        }
                        let content = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
                        let padding = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                        if content > 0 {
                            this.vision_read = CascadeReadState::Content {
                                cmd,
                                left: content,
                                padding,
                            };
                        } else if padding > 0 {
                            this.vision_read = CascadeReadState::Padding { cmd, left: padding };
                        } else {
                            this.finish_read_frame(cmd);
                        }
                    }
                }
                CascadeReadState::Content { cmd, left, padding } => {
                    let limit = (*left).min(dst.remaining());
                    let before = dst.filled().len();
                    let read_res = {
                        let mut limited = dst.take(limit);
                        match Pin::new(&mut this.stream).poll_read(cx, &mut limited) {
                            Poll::Ready(Ok(())) => {
                                let n = limited.filled().len();
                                let init = limited.initialized().len();
                                Poll::Ready(Ok((n, init)))
                            }
                            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                            Poll::Pending => Poll::Pending,
                        }
                    };
                    let (n, init) = match read_res {
                        Poll::Pending => {
                            return if dst.filled().len() > start_len {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(pair)) => pair,
                    };
                    // SAFETY: `limited` initialized `init` bytes in `dst`'s unfilled region.
                    unsafe { dst.assume_init(init) };
                    dst.advance(n);
                    if n == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "incomplete Vision payload",
                        )));
                    }
                    this.encoder.observe(&dst.filled()[before..before + n]);
                    *left -= n;
                    if *left == 0 {
                        let c = *cmd;
                        let p = *padding;
                        if p > 0 {
                            this.vision_read = CascadeReadState::Padding { cmd: c, left: p };
                        } else {
                            this.finish_read_frame(c);
                        }
                    }
                    if dst.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                CascadeReadState::Padding { cmd, left } => {
                    let mut scratch = [std::mem::MaybeUninit::<u8>::uninit(); 1024];
                    let limit = (*left).min(scratch.len());
                    let mut rb = ReadBuf::uninit(&mut scratch[..limit]);
                    match Pin::new(&mut this.stream).poll_read(cx, &mut rb) {
                        Poll::Pending => {
                            return if dst.filled().len() > start_len {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Pending
                            };
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {}
                    }
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "incomplete Vision padding",
                        )));
                    }
                    *left -= n;
                    if *left == 0 {
                        let c = *cmd;
                        this.finish_read_frame(c);
                    }
                }
                CascadeReadState::Passthrough => {
                    let before = dst.filled().len();
                    match Pin::new(&mut this.stream).poll_read(cx, dst) {
                        Poll::Pending if dst.filled().len() > start_len => {
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            if !this.encoder.finished() {
                                let after = dst.filled().len();
                                if after > before {
                                    this.encoder.observe(&dst.filled()[before..after]);
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VisionCascadeStream<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain_write(cx))?;
        if this.direct_tx || (this.header.is_none() && this.encoder.finished()) {
            return Pin::new(&mut this.stream).poll_write(cx, data);
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = data.len().min(64 * 1024);
        let chunk = &data[..take];
        this.first_timer = None;
        if let Some(header) = this.header.take() {
            this.pending_out = header;
            this.pending_pos = 0;
        } else {
            this.pending_out.clear();
            this.pending_pos = 0;
        }
        let res = this.encoder.encode_into(chunk, &mut this.pending_out);
        if res.switch_to_direct && this.direct_write.is_some() {
            this.pending_switch_direct = true;
            if res.raw_tail_start < take {
                this.pending_raw_tail.clear();
                this.pending_raw_tail
                    .extend_from_slice(&chunk[res.raw_tail_start..take]);
                this.pending_raw_pos = 0;
            }
        }
        // Best-effort immediate flush into TlsStream so small writes coalesce without delay.
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(take))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain_write(cx))?;
        if this.direct_tx || (this.header.is_none() && this.encoder.finished()) {
            return Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        }
        let mut non_empty = bufs.iter().filter(|b| !b.is_empty());
        let Some(first) = non_empty.next() else {
            return Poll::Ready(Ok(0));
        };
        if non_empty.next().is_none() {
            return self.poll_write(cx, first);
        }
        let mut staged = crate::half_close::take_scratch_buf();
        let mut take = 0usize;
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            let n = slice.len().min((64 * 1024) - take);
            if n == 0 {
                break;
            }
            staged.extend_from_slice(&slice[..n]);
            take += n;
        }
        let res = self.poll_write(cx, &staged);
        crate::half_close::give_scratch_buf(staged);
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if let Some(mut header) = this.header.take() {
            this.first_timer = None;
            header.extend(this.encoder.empty_frame());
            this.pending_out = header;
            this.pending_pos = 0;
        }
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if let Some(header) = this.header.take() {
            this.first_timer = None;
            this.pending_out = header;
            this.pending_pos = 0;
        }
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

enum RelayHeaderState {
    /// Reading the 2-byte VLESS response prefix `[version, addons_len]`.
    Prefix { buf: [u8; 2], offset: usize },
    /// Reading `addons_len` bytes of VLESS response protobuf addons.
    Addons { buf: Vec<u8>, offset: usize },
    /// Response header consumed; streaming payload directly.
    Done,
}

pub(crate) struct RelayTcp<S> {
    stream: S,
    state: RelayHeaderState,
    hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
    /// Deferred VLESS request header coalesced with the first payload write.
    header: Vec<u8>,
    header_pos: usize,
    /// Lazy timer armed in `poll_read` when the client has not written yet
    /// (preserves server-speaks-first protocols such as SSH/SMTP/MySQL).
    first_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    header_flushing: bool,
}

impl<S> RelayTcp<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self::with_hints_and_header(stream, None, Vec::new())
    }

    #[allow(dead_code)]
    pub(crate) fn with_hints(
        stream: S,
        hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
    ) -> Self {
        Self::with_hints_and_header(stream, hint_sink, Vec::new())
    }

    pub(crate) fn with_hints_and_header(
        stream: S,
        hint_sink: Option<(Arc<crate::hints::HintCache>, String)>,
        header: Vec<u8>,
    ) -> Self {
        Self {
            stream,
            state: RelayHeaderState::Prefix {
                buf: [0; 2],
                offset: 0,
            },
            hint_sink,
            header,
            header_pos: 0,
            first_timer: None,
            header_flushing: false,
        }
    }

    #[inline]
    fn header_done(&self) -> bool {
        self.header_pos >= self.header.len()
    }
}

impl<S: AsyncWrite + Unpin> RelayTcp<S> {
    fn poll_drain_header(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.header_pos < self.header.len() {
            let n =
                ready!(Pin::new(&mut self.stream).poll_write(cx, &self.header[self.header_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.header_pos += n;
        }
        if !self.header.is_empty() {
            self.header = Vec::new();
            self.header_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::ReadBuf;

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RelayTcp<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        use std::future::Future;
        let relay = &mut *self;
        if !relay.header_done() && !relay.header_flushing {
            let timer = relay
                .first_timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(FIRST_PAYLOAD)));
            if timer.as_mut().poll(cx).is_ready() {
                relay.first_timer = None;
                relay.header_flushing = true;
            }
        }
        if relay.header_flushing {
            match relay.poll_drain_header(cx) {
                Poll::Ready(Ok(())) => match Pin::new(&mut relay.stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => relay.header_flushing = false,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {}
                },
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {}
            }
        }
        loop {
            match &mut relay.state {
                RelayHeaderState::Prefix { buf, offset } => {
                    while *offset < buf.len() {
                        let mut header = ReadBuf::new(&mut buf[*offset..]);
                        ready!(Pin::new(&mut relay.stream).poll_read(cx, &mut header))?;
                        if header.filled().is_empty() {
                            return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                        }
                        *offset += header.filled().len();
                    }
                    if buf[0] != 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid VLESS response version",
                        )));
                    }
                    let addons_len = usize::from(buf[1]);
                    if addons_len == 0 {
                        relay.state = RelayHeaderState::Done;
                    } else {
                        relay.state = RelayHeaderState::Addons {
                            buf: vec![0; addons_len],
                            offset: 0,
                        };
                    }
                }
                RelayHeaderState::Addons { buf, offset } => {
                    while *offset < buf.len() {
                        let mut chunk = ReadBuf::new(&mut buf[*offset..]);
                        ready!(Pin::new(&mut relay.stream).poll_read(cx, &mut chunk))?;
                        if chunk.filled().is_empty() {
                            return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                        }
                        *offset += chunk.filled().len();
                    }
                    match crate::hints::decode_response_addons(buf) {
                        Ok(Some(hint)) => {
                            if let Some((cache, tag)) = &relay.hint_sink {
                                cache.record(tag, hint);
                            }
                        }
                        // The hint is advisory: a malformed or unsupported addons
                        // block must not tear the connection down.
                        Ok(None) | Err(_) => {}
                    }
                    relay.state = RelayHeaderState::Done;
                }
                RelayHeaderState::Done => {
                    return Pin::new(&mut relay.stream).poll_read(cx, dst);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RelayTcp<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.header_done() {
            return Pin::new(&mut self.stream).poll_write(cx, data);
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        this.first_timer = None;
        loop {
            let rem_header = &this.header[this.header_pos..];
            if rem_header.is_empty() {
                this.header = Vec::new();
                this.header_pos = 0;
                this.header_flushing = false;
                return Pin::new(&mut this.stream).poll_write(cx, data);
            }
            let header_len = rem_header.len();
            let poll = if this.stream.is_write_vectored() {
                let slices = [
                    std::io::IoSlice::new(rem_header),
                    std::io::IoSlice::new(data),
                ];
                Pin::new(&mut this.stream).poll_write_vectored(cx, &slices)
            } else {
                let mut combined = [0u8; 4096];
                let take = data.len().min(combined.len().saturating_sub(header_len));
                if take > 0 {
                    combined[..header_len].copy_from_slice(rem_header);
                    combined[header_len..header_len + take].copy_from_slice(&data[..take]);
                    Pin::new(&mut this.stream).poll_write(cx, &combined[..header_len + take])
                } else {
                    Pin::new(&mut this.stream).poll_write(cx, rem_header)
                }
            };
            match poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                Poll::Ready(Ok(n)) => {
                    if n <= header_len {
                        this.header_pos += n;
                        continue;
                    }
                    this.header = Vec::new();
                    this.header_pos = 0;
                    this.header_flushing = false;
                    return Poll::Ready(Ok(n - header_len));
                }
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if self.header_done() {
            return Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        }
        let Some(first) = bufs.iter().find(|b| !b.is_empty()).map(|b| &**b) else {
            return Poll::Ready(Ok(0));
        };
        if !self.stream.is_write_vectored() {
            return self.poll_write(cx, first);
        }
        let this = &mut *self;
        this.first_timer = None;
        loop {
            let rem_header = &this.header[this.header_pos..];
            if rem_header.is_empty() {
                this.header = Vec::new();
                this.header_pos = 0;
                this.header_flushing = false;
                return Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
            }
            let header_len = rem_header.len();
            let mut slices = [std::io::IoSlice::new(&[]); 17];
            slices[0] = std::io::IoSlice::new(rem_header);
            let count = bufs.len().min(16);
            slices[1..1 + count].copy_from_slice(&bufs[..count]);
            match Pin::new(&mut this.stream).poll_write_vectored(cx, &slices[..1 + count]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                Poll::Ready(Ok(n)) => {
                    if n <= header_len {
                        this.header_pos += n;
                        continue;
                    }
                    this.header = Vec::new();
                    this.header_pos = 0;
                    this.header_flushing = false;
                    return Poll::Ready(Ok(n - header_len));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        this.first_timer = None;
        ready!(this.poll_drain_header(cx))?;
        this.header_flushing = false;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        this.first_timer = None;
        ready!(this.poll_drain_header(cx))?;
        this.header_flushing = false;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod relay_hint_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn malformed_response_addons_do_not_break_the_relay() {
        let (mut server, client) = tokio::io::duplex(64);
        // version 0, 2 addon bytes (an unterminated varint), then payload.
        server.write_all(&[0, 2, 0xff, 0xff]).await.unwrap();
        server.write_all(b"payload").await.unwrap();
        drop(server);
        let mut relay = RelayTcp::new(client);
        let mut out = Vec::new();
        relay
            .read_to_end(&mut out)
            .await
            .expect("advisory hint is ignored");
        assert_eq!(out, b"payload");
    }

    #[tokio::test]
    async fn relay_tcp_coalesces_header_with_first_write_and_flushes_on_silent_read() {
        struct RecordingWriter {
            writes: Vec<Vec<u8>>,
            flushes: usize,
            read_data: Vec<u8>,
            read_pos: usize,
        }
        impl AsyncRead for RecordingWriter {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.read_pos < self.read_data.len() {
                    let rem = &self.read_data[self.read_pos..];
                    let take = rem.len().min(buf.remaining());
                    buf.put_slice(&rem[..take]);
                    self.read_pos += take;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending
            }
        }
        impl AsyncWrite for RecordingWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.writes.push(data.to_vec());
                Poll::Ready(Ok(data.len()))
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[std::io::IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                let mut combined = Vec::new();
                for b in bufs {
                    combined.extend_from_slice(b);
                }
                let n = combined.len();
                self.writes.push(combined);
                Poll::Ready(Ok(n))
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        // 1. Client-speaks-first: VLESS header coalesces with first payload in one vectored write.
        let inner = RecordingWriter {
            writes: Vec::new(),
            flushes: 0,
            read_data: Vec::new(),
            read_pos: 0,
        };
        let mut relay = RelayTcp::with_hints_and_header(inner, None, b"HDR".to_vec());
        relay.write_all(b"HELLO").await.unwrap();
        assert_eq!(relay.stream.writes, vec![b"HDRHELLO".to_vec()]);
        // Subsequent vectored write forwards directly.
        let bufs = [std::io::IoSlice::new(b"AB"), std::io::IoSlice::new(b"CD")];
        let n = relay.write_vectored(&bufs).await.unwrap();
        assert_eq!(n, 4);
        assert_eq!(relay.stream.writes.last().unwrap(), b"ABCD");

        // 2. Server-speaks-first: lazy FIRST_PAYLOAD timer flushes deferred header on poll_read.
        let (mut server, client) = tokio::io::duplex(64);
        let mut relay = RelayTcp::with_hints_and_header(client, None, b"VLESSHDR".to_vec());
        let server_task = tokio::spawn(async move {
            let mut hdr = [0u8; 8];
            server.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr, b"VLESSHDR");
            server.write_all(&[0, 0]).await.unwrap();
            server.write_all(b"SSH-2.0").await.unwrap();
        });
        let mut banner = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(2), relay.read_exact(&mut banner))
            .await
            .expect("server-speaks-first must not deadlock")
            .unwrap();
        assert_eq!(&banner, b"SSH-2.0");
        server_task.await.unwrap();
    }
}
