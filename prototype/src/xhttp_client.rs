//! XHTTP outbound: stream-one, stream-up and packet-up, as Xray's `splithttp`
//! dialer sends them.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::stream::{FuturesUnordered, StreamExt};
use h2::SendStream;
use http::header::{CONTENT_TYPE, COOKIE, HeaderName, HeaderValue, REFERER, USER_AGENT};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, Request};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, ReusableBoxFuture};

use crate::transport::Lease;
use crate::xhttp_config::{Config, Place};
use crate::xhttp_link::{
    self, Answer, H1_IN_FLIGHT, H2Download, H3Download, H3SendStream, Link, Slot, Upload,
};

const BRIDGE: usize = 64 * 1024;
const CHUNK: usize = 64 * 1024;
/// Ping-pong slab reservation for outgoing upload buffers (`>= 2 * CHUNK`),
/// letting `BytesMut::reserve` reclaim the slab in-place once the previous
/// chunk has been flushed by `h2`/`h3`.
const OUTGOING_SLAB: usize = 2 * CHUNK;
static GRPC_CONTENT_TYPE: [(HeaderName, HeaderValue); 1] =
    [(CONTENT_TYPE, HeaderValue::from_static("application/grpc"))];

#[inline]
fn ensure_outgoing_slab(outgoing: &mut BytesMut, needed: usize) {
    if outgoing.capacity() < needed {
        outgoing.reserve(OUTGOING_SLAB.max(needed));
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

/// "auto" is stream-one under REALITY and packet-up otherwise, as in Xray.
pub fn mode(configured: &str, reality: bool) -> Mode {
    match configured {
        "stream-one" => Mode::StreamOne,
        "stream-up" => Mode::StreamUp,
        "packet-up" => Mode::PacketUp,
        _ if reality => Mode::StreamOne,
        _ => Mode::PacketUp,
    }
}

/// Where requests go.
pub struct Target<'a> {
    pub config: &'a Config,
    pub scheme: &'a str,
    pub authority: &'a str,
    pub agent: &'a str,
}

fn append_path_bytes(path: &mut BytesMut, value: &str) {
    if path.last() != Some(&b'/') {
        path.put_u8(b'/');
    }
    path.extend_from_slice(value.as_bytes());
}

fn append_query_bytes(pq: &mut BytesMut, has_query: &mut bool, key: &str, value: &str) {
    pq.put_u8(if *has_query { b'&' } else { b'?' });
    *has_query = true;
    pq.extend_from_slice(key.as_bytes());
    pq.put_u8(b'=');
    pq.extend_from_slice(value.as_bytes());
}

/// Stack-formatted decimal u64 to avoid per-POST `String` allocations.
struct SeqBuf {
    buf: [u8; 20],
    start: usize,
}

impl SeqBuf {
    fn new(mut n: u64) -> Self {
        let mut buf = [0u8; 20];
        let mut i = buf.len();
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        Self { buf, start: i }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[self.start..]).unwrap()
    }
}

/// Prebuilt repeat-`'X'` padding template for `!config.tokenish` configs,
/// allowing zero-allocation zero-copy slicing per request across all padding
/// placements (`Referer`, `Header`, `QueryInHeader`, `Cookie`, `Query`).
enum PrebuiltPadding {
    Header {
        name: HeaderName,
        buf: Bytes,
        prefix_len: usize,
    },
    Cookie {
        buf: Bytes,
        prefix_len: usize,
    },
    Query(Bytes),
    Dynamic,
}

/// Precomputed URI parts (`Scheme`, `Authority`, static `PathAndQuery`) and
/// pre-parsed static headers for XHTTP requests, avoiding repeated URI/header
/// parsing and allocations on every POST.
struct RequestTemplate {
    scheme: Scheme,
    authority: Authority,
    base_path: String,
    static_pq: PathAndQuery,
    base_url: String,
    padding: PrebuiltPadding,
    static_headers: Vec<(HeaderName, HeaderValue)>,
    padding_header_name: Option<HeaderName>,
    session_header_name: Option<HeaderName>,
    seq_header_name: Option<HeaderName>,
}

impl RequestTemplate {
    fn new(target: &Target<'_>) -> Result<Self> {
        let config = target.config;
        let scheme: Scheme = target.scheme.parse()?;
        let authority: Authority = target.authority.parse()?;
        let base_path = config.path.clone();
        let static_pq: PathAndQuery = if config.query.is_empty() {
            config.path.parse()?
        } else {
            let mut pq = BytesMut::with_capacity(config.path.len() + 1 + config.query.len());
            pq.extend_from_slice(config.path.as_bytes());
            pq.put_u8(b'?');
            pq.extend_from_slice(config.query.as_bytes());
            PathAndQuery::from_maybe_shared(pq.freeze())?
        };
        let base_url = format!("{}://{}{}", target.scheme, target.authority, config.path);
        let padding_header_name = if config.padding_obfs
            && !matches!(config.padding_place, Place::Query | Place::Cookie)
        {
            Some(HeaderName::from_bytes(config.padding_header.as_bytes())?)
        } else {
            None
        };
        let max_pad = config.padding.to.max(config.padding.from) as usize;
        let padding = if config.tokenish {
            PrebuiltPadding::Dynamic
        } else if !config.padding_obfs {
            let prefix_len = base_url.len() + "?x_padding=".len();
            let mut buf = BytesMut::with_capacity(prefix_len + max_pad);
            buf.extend_from_slice(base_url.as_bytes());
            buf.extend_from_slice(b"?x_padding=");
            buf.put_bytes(b'X', max_pad);
            let frozen = buf.freeze();
            // Validate once up front so any invalid base_url bytes still error.
            HeaderValue::from_maybe_shared(frozen.clone())?;
            PrebuiltPadding::Header {
                name: REFERER,
                buf: frozen,
                prefix_len,
            }
        } else {
            match config.padding_place {
                Place::Header => {
                    let name = padding_header_name
                        .clone()
                        .expect("pre-parsed padding header");
                    let mut buf = BytesMut::with_capacity(max_pad);
                    buf.put_bytes(b'X', max_pad);
                    let frozen = buf.freeze();
                    HeaderValue::from_maybe_shared(frozen.clone())?;
                    PrebuiltPadding::Header {
                        name,
                        buf: frozen,
                        prefix_len: 0,
                    }
                }
                Place::Query => {
                    let mut buf = BytesMut::with_capacity(max_pad);
                    buf.put_bytes(b'X', max_pad);
                    PrebuiltPadding::Query(buf.freeze())
                }
                Place::Cookie => {
                    let prefix_len = config.padding_key.len() + 1;
                    let mut buf = BytesMut::with_capacity(prefix_len + max_pad);
                    buf.extend_from_slice(config.padding_key.as_bytes());
                    buf.put_u8(b'=');
                    buf.put_bytes(b'X', max_pad);
                    let frozen = buf.freeze();
                    HeaderValue::from_maybe_shared(frozen.clone())?;
                    PrebuiltPadding::Cookie {
                        buf: frozen,
                        prefix_len,
                    }
                }
                _ => {
                    let name = padding_header_name
                        .clone()
                        .expect("pre-parsed padding header");
                    let prefix_len = base_url.len() + 2 + config.padding_key.len();
                    let mut buf = BytesMut::with_capacity(prefix_len + max_pad);
                    buf.extend_from_slice(base_url.as_bytes());
                    buf.put_u8(b'?');
                    buf.extend_from_slice(config.padding_key.as_bytes());
                    buf.put_u8(b'=');
                    buf.put_bytes(b'X', max_pad);
                    let frozen = buf.freeze();
                    HeaderValue::from_maybe_shared(frozen.clone())?;
                    PrebuiltPadding::Header {
                        name,
                        buf: frozen,
                        prefix_len,
                    }
                }
            }
        };
        let mut static_headers = Vec::with_capacity(config.headers.len() + 1);
        // Xray only fills in the default User-Agent when `headers` has none.
        if !config
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            static_headers.push((USER_AGENT, HeaderValue::from_str(target.agent)?));
        }
        for (name, value) in &config.headers {
            static_headers.push((
                HeaderName::from_bytes(name.as_bytes())?,
                HeaderValue::from_str(value)?,
            ));
        }
        let session_header_name = if config.session_place == Place::Header {
            Some(HeaderName::from_bytes(config.session_key.as_bytes())?)
        } else {
            None
        };
        let seq_header_name = if config.seq_place == Place::Header {
            Some(HeaderName::from_bytes(config.seq_key.as_bytes())?)
        } else {
            None
        };
        Ok(Self {
            scheme,
            authority,
            base_path,
            static_pq,
            base_url,
            padding,
            static_headers,
            padding_header_name,
            session_header_name,
            seq_header_name,
        })
    }

    /// Precomputes the constant `HeaderValue` for the tunnel's session ID when
    /// placed in a header or cookie so `packet-up` POSTs clone an `Arc`-backed
    /// `HeaderValue` instead of re-allocating and re-validating per POST.
    fn session_header_value(&self, config: &Config, session: &str) -> Result<Option<HeaderValue>> {
        if session.is_empty() {
            return Ok(None);
        }
        match config.session_place {
            Place::Header => Ok(Some(HeaderValue::from_str(session)?)),
            Place::Cookie => {
                let mut cookie =
                    BytesMut::with_capacity(config.session_key.len() + 1 + session.len());
                cookie.extend_from_slice(config.session_key.as_bytes());
                cookie.put_u8(b'=');
                cookie.extend_from_slice(session.as_bytes());
                Ok(Some(HeaderValue::from_maybe_shared(cookie.freeze())?))
            }
            _ => Ok(None),
        }
    }

    fn build_request(
        &self,
        config: &Config,
        method: &Method,
        session: &str,
        seq: Option<u64>,
        extra: &[(HeaderName, HeaderValue)],
    ) -> Result<Request<()>> {
        self.build_request_with_session(config, method, session, seq, extra, None)
    }

    fn build_request_with_session(
        &self,
        config: &Config,
        method: &Method,
        session: &str,
        seq: Option<u64>,
        extra: &[(HeaderName, HeaderValue)],
        prebuilt_session: Option<&HeaderValue>,
    ) -> Result<Request<()>> {
        let seq_buf = seq.map(SeqBuf::new);
        let seq_str = seq_buf.as_ref().map(SeqBuf::as_str);
        let session_opt = Some(session).filter(|id| !id.is_empty());

        let mut pad_header: Option<(HeaderName, HeaderValue)> = None;
        let mut pad_query: Option<Cow<'_, str>> = None;
        let mut cookies: [Option<HeaderValue>; 3] = [None, None, None];
        let mut cookie_count = 0usize;
        let pad_len = config.padding.random();
        match &self.padding {
            PrebuiltPadding::Header {
                name,
                buf,
                prefix_len,
            } if *prefix_len + pad_len <= buf.len() => {
                // SAFETY: `buf` was validated once in `RequestTemplate::new` via
                // `HeaderValue::from_maybe_shared`, and every byte at index
                // `>= prefix_len` is ASCII `b'X'`, so slicing at
                // `prefix_len + pad_len` preserves UTF-8 and HeaderValue validity.
                let value = unsafe {
                    HeaderValue::from_maybe_shared_unchecked(buf.slice(..*prefix_len + pad_len))
                };
                pad_header = Some((name.clone(), value));
            }
            PrebuiltPadding::Cookie { buf, prefix_len } if *prefix_len + pad_len <= buf.len() => {
                // SAFETY: `buf` was validated once in `RequestTemplate::new` via
                // `HeaderValue::from_maybe_shared`, and every byte at index
                // `>= prefix_len` is ASCII `b'X'`.
                let value = unsafe {
                    HeaderValue::from_maybe_shared_unchecked(buf.slice(..*prefix_len + pad_len))
                };
                cookies[cookie_count] = Some(value);
                cookie_count += 1;
            }
            PrebuiltPadding::Query(buf) if pad_len <= buf.len() => {
                // Every byte in `buf` is ASCII `b'X'`.
                pad_query = Some(Cow::Borrowed(
                    std::str::from_utf8(&buf[..pad_len]).expect("ASCII X padding"),
                ));
            }
            _ => {
                let padding = config.padding_value(pad_len);
                if !config.padding_obfs {
                    let mut referer = BytesMut::with_capacity(
                        self.base_url.len() + "?x_padding=".len() + padding.len(),
                    );
                    referer.extend_from_slice(self.base_url.as_bytes());
                    referer.extend_from_slice(b"?x_padding=");
                    referer.extend_from_slice(padding.as_bytes());
                    pad_header = Some((REFERER, HeaderValue::from_maybe_shared(referer.freeze())?));
                } else {
                    match config.padding_place {
                        Place::Header => {
                            let name = self
                                .padding_header_name
                                .clone()
                                .expect("pre-parsed padding header");
                            pad_header = Some((name, HeaderValue::from_str(&padding)?));
                        }
                        Place::Query => pad_query = Some(Cow::Owned(padding)),
                        Place::Cookie => {
                            let mut cookie = BytesMut::with_capacity(
                                config.padding_key.len() + 1 + padding.len(),
                            );
                            cookie.extend_from_slice(config.padding_key.as_bytes());
                            cookie.put_u8(b'=');
                            cookie.extend_from_slice(padding.as_bytes());
                            cookies[cookie_count] =
                                Some(HeaderValue::from_maybe_shared(cookie.freeze())?);
                            cookie_count += 1;
                        }
                        _ => {
                            let name = self
                                .padding_header_name
                                .clone()
                                .expect("pre-parsed padding header");
                            let mut val = BytesMut::with_capacity(
                                self.base_url.len() + 2 + config.padding_key.len() + padding.len(),
                            );
                            val.extend_from_slice(self.base_url.as_bytes());
                            val.put_u8(b'?');
                            val.extend_from_slice(config.padding_key.as_bytes());
                            val.put_u8(b'=');
                            val.extend_from_slice(padding.as_bytes());
                            pad_header =
                                Some((name, HeaderValue::from_maybe_shared(val.freeze())?));
                        }
                    }
                }
            }
        }

        let mut meta_headers: [Option<(HeaderName, HeaderValue)>; 2] = [None, None];
        let mut path_parts: [Option<&str>; 2] = [None, None];
        let mut query_parts: [Option<(&str, &str)>; 2] = [None, None];
        let metadata = [
            (
                0usize,
                config.session_place,
                config.session_key.as_str(),
                &self.session_header_name,
                session_opt,
                prebuilt_session,
            ),
            (
                1usize,
                config.seq_place,
                config.seq_key.as_str(),
                &self.seq_header_name,
                seq_str,
                None,
            ),
        ];
        for (idx, place, key, header_name, value, prebuilt) in metadata {
            let Some(value) = value else { continue };
            match place {
                Place::Query => query_parts[idx] = Some((key, value)),
                Place::Header => {
                    let name = header_name.clone().expect("pre-parsed metadata header");
                    let header_value = match prebuilt {
                        Some(v) => v.clone(),
                        None => HeaderValue::from_str(value)?,
                    };
                    meta_headers[idx] = Some((name, header_value));
                }
                Place::Cookie => {
                    let cookie_value = match prebuilt {
                        Some(v) => v.clone(),
                        None => {
                            let mut cookie = BytesMut::with_capacity(key.len() + 1 + value.len());
                            cookie.extend_from_slice(key.as_bytes());
                            cookie.put_u8(b'=');
                            cookie.extend_from_slice(value.as_bytes());
                            HeaderValue::from_maybe_shared(cookie.freeze())?
                        }
                    };
                    cookies[cookie_count] = Some(cookie_value);
                    cookie_count += 1;
                }
                _ => path_parts[idx] = Some(value),
            }
        }

        let has_dynamic_pq = path_parts.iter().any(Option::is_some)
            || pad_query.is_some()
            || query_parts.iter().any(Option::is_some);
        let path_and_query = if !has_dynamic_pq {
            self.static_pq.clone()
        } else {
            let mut cap = self.base_path.len() + config.query.len() + 2;
            for seg in path_parts.into_iter().flatten() {
                cap += 1 + seg.len();
            }
            if let Some(pad) = &pad_query {
                cap += 2 + config.padding_key.len() + pad.len();
            }
            for (k, v) in query_parts.into_iter().flatten() {
                cap += 2 + k.len() + v.len();
            }
            let mut pq = BytesMut::with_capacity(cap);
            pq.extend_from_slice(self.base_path.as_bytes());
            for seg in path_parts.into_iter().flatten() {
                append_path_bytes(&mut pq, seg);
            }
            let mut has_query = false;
            if !config.query.is_empty() {
                pq.put_u8(b'?');
                pq.extend_from_slice(config.query.as_bytes());
                has_query = true;
            }
            if let Some(pad) = &pad_query {
                append_query_bytes(&mut pq, &mut has_query, &config.padding_key, pad);
            }
            for (k, v) in query_parts.into_iter().flatten() {
                append_query_bytes(&mut pq, &mut has_query, k, v);
            }
            PathAndQuery::from_maybe_shared(pq.freeze())?
        };

        let mut uri_parts = http::uri::Parts::default();
        uri_parts.scheme = Some(self.scheme.clone());
        uri_parts.authority = Some(self.authority.clone());
        uri_parts.path_and_query = Some(path_and_query);
        let uri = Uri::from_parts(uri_parts)?;

        let mut request = Request::new(());
        *request.method_mut() = method.clone();
        *request.uri_mut() = uri;
        let headers_map = request.headers_mut();
        headers_map.reserve(self.static_headers.len() + extra.len() + 3 + cookie_count);
        for (name, value) in &self.static_headers {
            headers_map.append(name.clone(), value.clone());
        }
        for (name, value) in extra {
            headers_map.append(name.clone(), value.clone());
        }
        if let Some((name, value)) = pad_header {
            headers_map.append(name, value);
        }
        for (name, value) in meta_headers.into_iter().flatten() {
            headers_map.append(name, value);
        }
        for cookie in cookies.into_iter().take(cookie_count).flatten() {
            headers_map.append(COOKIE, cookie);
        }
        Ok(request)
    }
}

impl Target<'_> {
    /// A request with its padding, session and sequence placed as configured.
    fn request(
        &self,
        method: &Method,
        session: &str,
        seq: Option<u64>,
        extra: &[(HeaderName, HeaderValue)],
    ) -> Result<Request<()>> {
        RequestTemplate::new(self)?.build_request(self.config, method, session, seq, extra)
    }

    fn session_id(&self) -> String {
        let config = self.config;
        let table = config.session_table.as_bytes();
        let length = config.session_length.random();
        if table.is_empty() || length == 0 {
            return uuid::Uuid::new_v4().to_string();
        }
        pick_session_id(table, length)
    }

    fn grpc_header(&self) -> &'static [(HeaderName, HeaderValue)] {
        if self.config.grpc_header {
            &GRPC_CONTENT_TYPE
        } else {
            &[]
        }
    }
}

/// Uniform draw from `table` (rejection sampling, no modulo bias).
fn pick_session_id(table: &[u8], length: usize) -> String {
    // A table over 256 bytes cannot be bias-free with one byte; take it modulo.
    let limit = if table.len() > 256 {
        256
    } else {
        256 - 256 % table.len()
    };
    let mut id = String::with_capacity(length);
    let mut random = [0u8; 64];
    while id.len() < length {
        let _ = aws_lc_rs::rand::fill(&mut random);
        for &byte in &random {
            if id.len() == length {
                break;
            }
            if usize::from(byte) < limit {
                id.push(char::from(table[usize::from(byte) % table.len()]));
            }
        }
    }
    id
}

/// Reads a response nobody uses, failing on a refusal.
async fn drain(answer: Answer) -> Result<()> {
    answer.await?.drain().await
}

/// Copies both ways between a streamed request, its response and the tunnel.
async fn relay(answer: Answer, mut upload: Upload, bridge: DuplexStream) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(bridge);
    let transmit = async {
        let mut frames = BytesMut::with_capacity(OUTGOING_SLAB);
        loop {
            ensure_outgoing_slab(&mut frames, CHUNK);
            let mut room = (&mut frames).limit(CHUNK);
            let size = input.read_buf(&mut room).await?;
            if size == 0 {
                return upload.finish().await;
            }
            upload.send(frames.split().freeze()).await?;
        }
    };
    let receive = async {
        let mut body = answer.await?;
        while let Some(data) = body.next().await? {
            output.write_all(&data).await?;
            body.consumed(data.len())?;
        }
        output.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(transmit, receive);
    tokio::select! {
        result = &mut receive => result,
        result = &mut transmit => match result {
            Ok(()) => receive.await,
            Err(error) => Err(error),
        },
    }
}

/// Direct HTTP/2 `AsyncRead + AsyncWrite` wrapper for client XHTTP
/// `stream-one` and `stream-up` tunnels (zero duplex / extra relay task).
pub(crate) struct H2Stream {
    download: H2Download,
    upload: SendStream<Bytes>,
    #[expect(dead_code, reason = "held while the upload stream lives")]
    upload_slot: Arc<Slot>,
    /// In `stream-up`, the upload POST's response is drained for keepalive
    /// padding and checked for server refusals.
    up_response: Option<H2Download>,
    up_poll_ticks: u32,
    pending: Bytes,
    outgoing: BytesMut,
    closed: bool,
    ended: Option<io::Result<()>>,
    #[expect(dead_code, reason = "held while the tunnel lives")]
    leases: (Option<Lease>, Option<Lease>),
}

impl H2Stream {
    fn new(
        download: H2Download,
        upload: SendStream<Bytes>,
        upload_slot: Arc<Slot>,
        up_response: Option<H2Download>,
        leases: (Option<Lease>, Option<Lease>),
    ) -> Self {
        Self {
            download,
            upload,
            upload_slot,
            up_response,
            up_poll_ticks: 0,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            closed: false,
            ended: None,
            leases,
        }
    }

    fn poll_up_response(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some(resp) = &mut self.up_response else {
            return Ok(());
        };
        let mut consumed = 0usize;
        loop {
            match resp.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => {
                    consumed += chunk.len();
                }
                Poll::Ready(Ok(None)) => {
                    if consumed != 0 {
                        let _ = resp.consumed(consumed);
                    }
                    self.up_response = None;
                    return Ok(());
                }
                Poll::Ready(Err(err)) => {
                    self.up_response = None;
                    return Err(err);
                }
                Poll::Pending => {
                    if consumed != 0
                        && let Err(err) = resp.consumed(consumed)
                    {
                        self.up_response = None;
                        return Err(err);
                    }
                    return Ok(());
                }
            }
        }
    }

    fn poll_reserve(&mut self, cx: &mut Context<'_>, requested: usize) -> Poll<io::Result<usize>> {
        self.upload.reserve_capacity(requested);
        let mut cap = self.upload.capacity();
        while cap == 0 {
            match self.upload.poll_capacity(cx) {
                Poll::Ready(Some(Ok(n))) => cap = n,
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(cap))
    }

    fn finish(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.upload.send_data(Bytes::new(), true);
        }
        if self.outgoing.capacity() != 0 {
            self.outgoing = BytesMut::new();
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            if self.ended.is_some() {
                if let Err(err) = self.poll_up_response(cx) {
                    return Poll::Ready(Err(err));
                }
                if let Some(ended) = &mut self.ended {
                    return Poll::Ready(std::mem::replace(ended, Ok(())));
                }
            }
            let tick = self.up_poll_ticks;
            self.up_poll_ticks = tick.wrapping_add(1);
            let mut polled_up = false;
            if self.up_response.is_some() && (tick & 63) == 0 {
                polled_up = true;
                if let Err(err) = self.poll_up_response(cx) {
                    return Poll::Ready(Err(err));
                }
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    if !polled_up && let Err(err) = self.poll_up_response(cx) {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    if !polled_up && let Err(err) = self.poll_up_response(cx) {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Pending;
                }
            }
        }
        let mut consumed = 0usize;
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            consumed += length;
            if buffer.remaining() == 0 {
                break;
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Ready(Err(err)) => {
                    self.ended = Some(Err(err));
                    break;
                }
                Poll::Pending => break,
            }
        }
        if consumed != 0
            && let Err(err) = self.download.consumed(consumed)
            && self.ended.is_none()
        {
            self.ended = Some(Err(err));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let requested = buffer.len().min(CHUNK);
        let cap = ready!(this.poll_reserve(cx, requested))?;
        let length = cap.min(requested);
        ensure_outgoing_slab(&mut this.outgoing, length);
        this.outgoing.extend_from_slice(&buffer[..length]);
        this.upload
            .send_data(this.outgoing.split().freeze(), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total = bufs
            .iter()
            .fold(0usize, |acc, b| acc.saturating_add(b.len()));
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let requested = total.min(CHUNK);
        let cap = ready!(this.poll_reserve(cx, requested))?;
        let length = cap.min(requested);
        ensure_outgoing_slab(&mut this.outgoing, length);
        let mut remaining = length;
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            if take != 0 {
                this.outgoing.extend_from_slice(&slice[..take]);
                remaining -= take;
            }
        }
        this.upload
            .send_data(this.outgoing.split().freeze(), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

enum H3SendState {
    Idle(H3SendStream),
    /// An in-flight `send_data` future for `usize` payload bytes whose
    /// completion has not yet been reported by `poll_write`.
    Sending(usize),
    Finishing,
    Closed,
}

async fn drive_h3_send(
    send: H3SendStream,
    data: Option<Bytes>,
) -> Result<H3SendStream, h3::error::StreamError> {
    struct ResetOnDrop(Option<H3SendStream>);
    impl Drop for ResetOnDrop {
        fn drop(&mut self) {
            // Reset the QUIC stream before `quinn::SendStream::drop` can emit
            // a clean `FIN` mid-HTTP/3-DATA-frame (which would abort the entire
            // HTTP/3 connection with `H3_FRAME_ERROR`).
            if let Some(mut send) = self.0.take() {
                send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }
        }
    }
    let mut guard = ResetOnDrop(Some(send));
    let res = match data {
        Some(buf) => guard.0.as_mut().unwrap().send_data(buf).await,
        None => guard.0.as_mut().unwrap().finish().await,
    };
    res?;
    Ok(guard.0.take().unwrap())
}

/// Direct HTTP/3 `AsyncRead + AsyncWrite` wrapper for client XHTTP
/// `stream-one` and `stream-up` tunnels (zero duplex / extra relay task).
pub(crate) struct H3Stream {
    download: H3Download,
    /// In `stream-up`, the upload POST's response is drained for keepalive
    /// padding and checked for server refusals.
    up_response: Option<H3Download>,
    up_poll_ticks: u32,
    pending: Bytes,
    outgoing: BytesMut,
    send_state: H3SendState,
    send_fut: ReusableBoxFuture<'static, Result<H3SendStream, h3::error::StreamError>>,
    ended: Option<io::Result<()>>,
    #[expect(dead_code, reason = "held while the tunnel lives")]
    leases: (Option<Lease>, Option<Lease>),
}

impl H3Stream {
    fn new(
        download: H3Download,
        upload: H3SendStream,
        up_response: Option<H3Download>,
        leases: (Option<Lease>, Option<Lease>),
    ) -> Self {
        Self {
            download,
            up_response,
            up_poll_ticks: 0,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            send_state: H3SendState::Idle(upload),
            send_fut: ReusableBoxFuture::new(std::future::pending()),
            ended: None,
            leases,
        }
    }

    fn poll_up_response(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some(resp) = &mut self.up_response else {
            return Ok(());
        };
        loop {
            match resp.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(_chunk))) => {}
                Poll::Ready(Ok(None)) => {
                    self.up_response = None;
                    return Ok(());
                }
                Poll::Ready(Err(err)) => {
                    self.up_response = None;
                    return Err(err);
                }
                Poll::Pending => return Ok(()),
            }
        }
    }

    fn poll_in_flight_write(
        &mut self,
        cx: &mut Context<'_>,
        max_len: usize,
    ) -> Option<Poll<io::Result<usize>>> {
        match self.send_state {
            H3SendState::Idle(_) => None,
            H3SendState::Sending(pending_len) => Some(match self.send_fut.poll(cx) {
                Poll::Ready(Ok(send)) => {
                    self.send_state = H3SendState::Idle(send);
                    if pending_len <= max_len {
                        Poll::Ready(Ok(pending_len))
                    } else {
                        Poll::Ready(Err(io::Error::other(
                            "HTTP/3 write buffer shrank while send was pending",
                        )))
                    }
                }
                Poll::Ready(Err(err)) => {
                    self.send_state = H3SendState::Closed;
                    self.outgoing = BytesMut::new();
                    Poll::Ready(Err(io::Error::other(err)))
                }
                Poll::Pending => Poll::Pending,
            }),
            H3SendState::Finishing | H3SendState::Closed => {
                Some(Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())))
            }
        }
    }

    fn start_h3_send(
        &mut self,
        cx: &mut Context<'_>,
        data: Bytes,
        length: usize,
    ) -> Poll<io::Result<usize>> {
        let send = match std::mem::replace(&mut self.send_state, H3SendState::Closed) {
            H3SendState::Idle(send) => send,
            _ => unreachable!(),
        };
        self.send_fut.set(drive_h3_send(send, Some(data)));
        match self.send_fut.poll(cx) {
            Poll::Ready(Ok(send)) => {
                self.send_state = H3SendState::Idle(send);
                Poll::Ready(Ok(length))
            }
            Poll::Ready(Err(err)) => {
                self.send_state = H3SendState::Closed;
                self.outgoing = BytesMut::new();
                Poll::Ready(Err(io::Error::other(err)))
            }
            Poll::Pending => {
                self.send_state = H3SendState::Sending(length);
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for H3Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            if self.ended.is_some() {
                if let Err(err) = self.poll_up_response(cx) {
                    return Poll::Ready(Err(err));
                }
                if let Some(ended) = &mut self.ended {
                    return Poll::Ready(std::mem::replace(ended, Ok(())));
                }
            }
            let tick = self.up_poll_ticks;
            self.up_poll_ticks = tick.wrapping_add(1);
            let mut polled_up = false;
            if self.up_response.is_some() && (tick & 63) == 0 {
                polled_up = true;
                if let Err(err) = self.poll_up_response(cx) {
                    return Poll::Ready(Err(err));
                }
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    if !polled_up && let Err(err) = self.poll_up_response(cx) {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    if !polled_up && let Err(err) = self.poll_up_response(cx) {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Pending;
                }
            }
        }
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            if buffer.remaining() == 0 {
                break;
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Ready(Err(err)) => {
                    self.ended = Some(Err(err));
                    break;
                }
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if let Some(res) = this.poll_in_flight_write(cx, buffer.len()) {
            return res;
        }
        let length = buffer.len().min(CHUNK);
        ensure_outgoing_slab(&mut this.outgoing, length);
        this.outgoing.extend_from_slice(&buffer[..length]);
        let data = this.outgoing.split().freeze();
        this.start_h3_send(cx, data, length)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total = bufs
            .iter()
            .fold(0usize, |acc, b| acc.saturating_add(b.len()));
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if let Some(res) = this.poll_in_flight_write(cx, total) {
            return res;
        }
        let length = total.min(CHUNK);
        ensure_outgoing_slab(&mut this.outgoing, length);
        let mut remaining = length;
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            if take != 0 {
                this.outgoing.extend_from_slice(&slice[..take]);
                remaining -= take;
            }
        }
        let data = this.outgoing.split().freeze();
        this.start_h3_send(cx, data, length)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match &this.send_state {
            H3SendState::Sending(_) => match ready!(this.send_fut.poll(cx)) {
                Ok(send) => {
                    this.send_state = H3SendState::Idle(send);
                    Poll::Ready(Ok(()))
                }
                Err(err) => {
                    this.send_state = H3SendState::Closed;
                    this.outgoing = BytesMut::new();
                    Poll::Ready(Err(io::Error::other(err)))
                }
            },
            H3SendState::Finishing => {
                let res = ready!(this.send_fut.poll(cx));
                this.send_state = H3SendState::Closed;
                match res {
                    Ok(_) => Poll::Ready(Ok(())),
                    Err(err) => Poll::Ready(Err(io::Error::other(err))),
                }
            }
            H3SendState::Idle(_) | H3SendState::Closed => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.outgoing.capacity() != 0 {
            this.outgoing = BytesMut::new();
        }
        loop {
            match &this.send_state {
                H3SendState::Sending(_) => match ready!(this.send_fut.poll(cx)) {
                    Ok(send) => this.send_state = H3SendState::Idle(send),
                    Err(err) => {
                        this.send_state = H3SendState::Closed;
                        return Poll::Ready(Err(io::Error::other(err)));
                    }
                },
                H3SendState::Idle(_) => {
                    let send = match std::mem::replace(&mut this.send_state, H3SendState::Closed) {
                        H3SendState::Idle(send) => send,
                        _ => unreachable!(),
                    };
                    this.send_fut.set(drive_h3_send(send, None));
                    this.send_state = H3SendState::Finishing;
                }
                H3SendState::Finishing => {
                    let res = ready!(this.send_fut.poll(cx));
                    this.send_state = H3SendState::Closed;
                    return match res {
                        Ok(_) => Poll::Ready(Ok(())),
                        Err(err) => Poll::Ready(Err(io::Error::other(err))),
                    };
                }
                H3SendState::Closed => return Poll::Ready(Ok(())),
            }
        }
    }
}

enum DirectDownload {
    H2(H2Download),
    H3(H3Download),
}

impl DirectDownload {
    fn poll_next_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        match self {
            Self::H2(download) => download.poll_next_chunk(cx),
            Self::H3(download) => download.poll_next_chunk(cx),
        }
    }

    fn consumed(&mut self, length: usize) -> io::Result<()> {
        match self {
            Self::H2(download) => download.consumed(length),
            Self::H3(_) => Ok(()),
        }
    }
}

struct UploadErrorState {
    error: Option<String>,
    read_waker: Option<Waker>,
}

/// Shared error propagation slot between the background `packet-up` uploader
/// task and `PacketUpStream`: lock-free on the read hot path (`failed` atomic),
/// waking a parked reader immediately if the uploader fails.
struct UploadErrorSlot {
    failed: AtomicBool,
    state: Mutex<UploadErrorState>,
}

impl UploadErrorSlot {
    fn new() -> Self {
        Self {
            failed: AtomicBool::new(false),
            state: Mutex::new(UploadErrorState {
                error: None,
                read_waker: None,
            }),
        }
    }

    fn set_error(&self, msg: String) {
        let waker = {
            let mut state = self.state.lock().unwrap();
            if state.error.is_none() {
                state.error = Some(msg);
            }
            self.failed.store(true, Ordering::Release);
            state.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn take_error(&self) -> io::Error {
        let state = self.state.lock().unwrap();
        match &state.error {
            Some(msg) => io::Error::other(msg.clone()),
            None => io::ErrorKind::BrokenPipe.into(),
        }
    }

    fn register_read_waker(&self, cx: &Context<'_>) -> Option<io::Error> {
        let mut state = self.state.lock().unwrap();
        if self.failed.load(Ordering::Acquire) {
            return Some(match &state.error {
                Some(msg) => io::Error::other(msg.clone()),
                None => io::ErrorKind::BrokenPipe.into(),
            });
        }
        match &mut state.read_waker {
            Some(existing) if existing.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        None
    }
}

struct UploadPipeInner {
    buf: VecDeque<u8>,
    writer_closed: bool,
    reader_closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

struct UploadPipeWriter {
    inner: Arc<Mutex<UploadPipeInner>>,
    upload_err: Arc<UploadErrorSlot>,
}

struct UploadPipeReader {
    inner: Arc<Mutex<UploadPipeInner>>,
}

fn upload_pipe(upload_err: Arc<UploadErrorSlot>) -> (UploadPipeWriter, UploadPipeReader) {
    let inner = Arc::new(Mutex::new(UploadPipeInner {
        buf: VecDeque::new(),
        writer_closed: false,
        reader_closed: false,
        read_waker: None,
        write_waker: None,
    }));
    (
        UploadPipeWriter {
            inner: inner.clone(),
            upload_err,
        },
        UploadPipeReader { inner },
    )
}

impl UploadPipeWriter {
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.upload_err.failed.load(Ordering::Acquire) {
            return Poll::Ready(Err(self.upload_err.take_error()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (written, waker) = {
            let mut inner = self.inner.lock().unwrap();
            if inner.writer_closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if inner.reader_closed {
                drop(inner);
                return Poll::Ready(Err(if self.upload_err.failed.load(Ordering::Acquire) {
                    self.upload_err.take_error()
                } else {
                    io::ErrorKind::BrokenPipe.into()
                }));
            }
            let room = BRIDGE.saturating_sub(inner.buf.len());
            if room == 0 {
                match &mut inner.write_waker {
                    Some(existing) if existing.will_wake(cx.waker()) => {}
                    slot => *slot = Some(cx.waker().clone()),
                }
                return Poll::Pending;
            }
            if inner.buf.capacity() == 0 {
                inner.buf.reserve_exact(BRIDGE);
            }
            let take = data.len().min(room);
            inner.buf.extend(&data[..take]);
            (take, inner.read_waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.upload_err.failed.load(Ordering::Acquire) {
            return Poll::Ready(Err(self.upload_err.take_error()));
        }
        if bufs.iter().all(|b| b.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let (written, waker) = {
            let mut inner = self.inner.lock().unwrap();
            if inner.writer_closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if inner.reader_closed {
                drop(inner);
                return Poll::Ready(Err(if self.upload_err.failed.load(Ordering::Acquire) {
                    self.upload_err.take_error()
                } else {
                    io::ErrorKind::BrokenPipe.into()
                }));
            }
            let room = BRIDGE.saturating_sub(inner.buf.len());
            if room == 0 {
                match &mut inner.write_waker {
                    Some(existing) if existing.will_wake(cx.waker()) => {}
                    slot => *slot = Some(cx.waker().clone()),
                }
                return Poll::Pending;
            }
            if inner.buf.capacity() == 0 {
                inner.buf.reserve_exact(BRIDGE);
            }
            let mut written = 0usize;
            for slice in bufs {
                let take = slice.len().min(room - written);
                if take != 0 {
                    inner.buf.extend(&slice[..take]);
                    written += take;
                    if written == room {
                        break;
                    }
                }
            }
            (written, inner.read_waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(&mut self) -> Poll<io::Result<()>> {
        if self.upload_err.failed.load(Ordering::Acquire) {
            return Poll::Ready(Err(self.upload_err.take_error()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self) -> Poll<io::Result<()>> {
        let waker = {
            let mut inner = self.inner.lock().unwrap();
            inner.writer_closed = true;
            inner.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        if self.upload_err.failed.load(Ordering::Acquire) {
            return Poll::Ready(Err(self.upload_err.take_error()));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for UploadPipeWriter {
    fn drop(&mut self) {
        let waker = {
            let mut inner = self.inner.lock().unwrap();
            inner.writer_closed = true;
            inner.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl AsyncRead for UploadPipeReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let waker = {
            let mut inner = self.inner.lock().unwrap();
            if inner.buf.is_empty() {
                if inner.writer_closed {
                    return Poll::Ready(Ok(()));
                }
                match &mut inner.read_waker {
                    Some(existing) if existing.will_wake(cx.waker()) => {}
                    slot => *slot = Some(cx.waker().clone()),
                }
                return Poll::Pending;
            }
            let n = inner.buf.len().min(buf.remaining());
            let (front, back) = inner.buf.as_slices();
            let first = n.min(front.len());
            buf.put_slice(&front[..first]);
            let second = n - first;
            if second != 0 {
                buf.put_slice(&back[..second]);
            }
            inner.buf.drain(..n);
            inner.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for UploadPipeReader {
    fn drop(&mut self) {
        let waker = {
            let mut inner = self.inner.lock().unwrap();
            inner.reader_closed = true;
            inner.buf = VecDeque::new();
            inner.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// Direct-download `packet-up` stream for HTTP/2 and HTTP/3 downloads:
/// reads directly from `H2Download`/`H3Download` with zero `duplex` copy or
/// cross-task wakeup, while `AsyncWrite` feeds the background `Packets`
/// uploader task through a bounded vectored upload pipe.
pub(crate) struct PacketUpStream {
    download: DirectDownload,
    upload: UploadPipeWriter,
    upload_err: Arc<UploadErrorSlot>,
    cancel: CancellationToken,
    pending: Bytes,
    ended: Option<io::Result<()>>,
    #[expect(dead_code, reason = "held while the tunnel lives")]
    leases: (Option<Arc<Lease>>, Option<Lease>),
}

impl AsyncRead for PacketUpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.upload_err.failed.load(Ordering::Acquire) {
            self.cancel.cancel();
            return Poll::Ready(Err(self.upload_err.take_error()));
        }
        if self.pending.is_empty() {
            if let Some(ended) = &mut self.ended {
                return Poll::Ready(std::mem::replace(ended, Ok(())));
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    self.cancel.cancel();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(err)) => {
                    self.cancel.cancel();
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    if let Some(err) = self.upload_err.register_read_waker(cx) {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Pending;
                }
            }
        }
        let mut consumed = 0usize;
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            consumed += length;
            if buffer.remaining() == 0 {
                break;
            }
            match self.download.poll_next_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => self.pending = chunk,
                Poll::Ready(Ok(None)) => {
                    self.cancel.cancel();
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Ready(Err(err)) => {
                    self.cancel.cancel();
                    self.ended = Some(Err(err));
                    break;
                }
                Poll::Pending => break,
            }
        }
        if consumed != 0
            && let Err(err) = self.download.consumed(consumed)
            && self.ended.is_none()
        {
            self.cancel.cancel();
            self.ended = Some(Err(err));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PacketUpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.upload.poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.upload.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.upload.poll_flush()
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.upload.poll_shutdown()
    }
}

impl Drop for PacketUpStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Client XHTTP tunnel stream: direct zero-copy over HTTP/2 and HTTP/3 for
/// `stream-one`, `stream-up`, and `packet-up` downloads, or duplex-bridged for
/// HTTP/1.1 / mixed split `stream-up` transports.
pub struct ClientStream(ClientStreamInner);

enum ClientStreamInner {
    Direct(Box<H2Stream>),
    DirectH3(Box<H3Stream>),
    PacketUp(Box<PacketUpStream>),
    Bridged(DuplexStream),
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            ClientStreamInner::PacketUp(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            ClientStreamInner::PacketUp(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => {
                Pin::new(&mut **stream).poll_write_vectored(cx, bufs)
            }
            ClientStreamInner::DirectH3(stream) => {
                Pin::new(&mut **stream).poll_write_vectored(cx, bufs)
            }
            ClientStreamInner::PacketUp(stream) => {
                Pin::new(&mut **stream).poll_write_vectored(cx, bufs)
            }
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.0 {
            ClientStreamInner::Direct(stream) => (**stream).is_write_vectored(),
            ClientStreamInner::DirectH3(stream) => (**stream).is_write_vectored(),
            ClientStreamInner::PacketUp(stream) => (**stream).is_write_vectored(),
            ClientStreamInner::Bridged(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_flush(cx),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_flush(cx),
            ClientStreamInner::PacketUp(stream) => Pin::new(&mut **stream).poll_flush(cx),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ClientStreamInner::Direct(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            ClientStreamInner::DirectH3(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            ClientStreamInner::PacketUp(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            ClientStreamInner::Bridged(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Where `downloadSettings` sends the download.
pub struct Down<'a> {
    pub link: Link,
    pub lease: Option<Lease>,
    pub target: Target<'a>,
}

/// A tunnel over `link`, which `lease` counts it on. The download takes the
/// same way unless `separate` names another.
pub async fn tunnel(
    link: Link,
    lease: Option<Lease>,
    target: &Target<'_>,
    mode: Mode,
    separate: Option<Down<'_>>,
) -> Result<ClientStream> {
    ensure!(
        separate.is_none() || mode != Mode::StreamOne,
        "stream-one has no separate download"
    );
    let separate_down = separate.is_some();
    let (down_link, down_lease, down_target) = match separate {
        Some(down) => (down.link, down.lease, Some(down.target)),
        None => (link.clone(), None, None),
    };
    let down_target = down_target.as_ref().unwrap_or(target);
    let method: Method = target.config.uplink_method.parse()?;
    match mode {
        Mode::StreamOne => {
            let request = target.request(&method, "", None, target.grpc_header())?;
            if let Some(lease) = &lease {
                lease.requested();
            }
            if let Link::H2(connections) = &link {
                let (download, upload, slot) =
                    xhttp_link::h2_open_direct(connections, request, false).await?;
                return Ok(ClientStream(ClientStreamInner::Direct(Box::new(
                    H2Stream::new(download, upload, slot, None, (lease, None)),
                ))));
            }
            if let Link::H3 { sender, .. } = &link {
                let (download, upload) = xhttp_link::h3_open_direct(sender, request, false).await?;
                let upload = upload.context("no request body")?;
                return Ok(ClientStream(ClientStreamInner::DirectH3(Box::new(
                    H3Stream::new(download, upload, None, (lease, None)),
                ))));
            }
            let (local, remote) = tokio::io::duplex(BRIDGE);
            let (answer, upload) = link.open(request, true).await?;
            let upload = upload.context("no request body")?;
            tokio::spawn(async move {
                let _lease = lease;
                report(relay(answer, upload, remote).await);
            });
            Ok(ClientStream(ClientStreamInner::Bridged(local)))
        }
        Mode::StreamUp => {
            let session = target.session_id();
            let (down, up) = if separate_down {
                (
                    down_target.request(&Method::GET, &session, None, &[])?,
                    target.request(&method, &session, None, target.grpc_header())?,
                )
            } else {
                let template = RequestTemplate::new(target)?;
                let session_header = template.session_header_value(target.config, &session)?;
                let down = template.build_request_with_session(
                    target.config,
                    &Method::GET,
                    &session,
                    None,
                    &[],
                    session_header.as_ref(),
                )?;
                let up = template.build_request_with_session(
                    target.config,
                    &method,
                    &session,
                    None,
                    target.grpc_header(),
                    session_header.as_ref(),
                )?;
                (down, up)
            };
            if let (Link::H2(up_conns), Link::H2(down_conns)) = (&link, &down_link) {
                let (download, _down_send, _down_slot) =
                    xhttp_link::h2_open_direct(down_conns, down, true).await?;
                if let Some(lease) = &lease {
                    lease.requested();
                }
                let (up_response, upload, upload_slot) =
                    xhttp_link::h2_open_direct(up_conns, up, false).await?;
                return Ok(ClientStream(ClientStreamInner::Direct(Box::new(
                    H2Stream::new(
                        download,
                        upload,
                        upload_slot,
                        Some(up_response),
                        (lease, down_lease),
                    ),
                ))));
            }
            if let (
                Link::H3 {
                    sender: up_sender, ..
                },
                Link::H3 {
                    sender: down_sender,
                    ..
                },
            ) = (&link, &down_link)
            {
                let (download, _) = xhttp_link::h3_open_direct(down_sender, down, true).await?;
                if let Some(lease) = &lease {
                    lease.requested();
                }
                let (up_response, upload) =
                    xhttp_link::h3_open_direct(up_sender, up, false).await?;
                let upload = upload.context("no request body")?;
                return Ok(ClientStream(ClientStreamInner::DirectH3(Box::new(
                    H3Stream::new(download, upload, Some(up_response), (lease, down_lease)),
                ))));
            }
            let (local, remote) = tokio::io::duplex(BRIDGE);
            let (download, _) = down_link.open(down, false).await?;
            if let Some(lease) = &lease {
                lease.requested();
            }
            let (refusal, upload) = link.open(up, true).await?;
            let upload = upload.context("no request body")?;
            tokio::spawn(async move {
                let _leases = (lease, down_lease);
                // The upload's answer only matters if it is a refusal.
                let refused = async {
                    drain(refusal).await?;
                    std::future::pending::<Result<()>>().await
                };
                report(tokio::select! {
                    result = relay(download, upload, remote) => result,
                    result = refused => result,
                });
            });
            Ok(ClientStream(ClientStreamInner::Bridged(local)))
        }
        Mode::PacketUp => {
            let session = target.session_id();
            let template = RequestTemplate::new(target)?;
            let session_header = template.session_header_value(target.config, &session)?;
            let down = if separate_down {
                down_target.request(&Method::GET, &session, None, &[])?
            } else {
                template.build_request_with_session(
                    target.config,
                    &Method::GET,
                    &session,
                    None,
                    &[],
                    session_header.as_ref(),
                )?
            };
            let packets = Packets {
                config: Arc::new(target.config.clone()),
                template,
                session,
                session_header,
                method,
                link,
            };
            let direct = match &down_link {
                Link::H2(down_conns) => {
                    let (download, _down_send, _down_slot) =
                        xhttp_link::h2_open_direct(down_conns, down, true).await?;
                    DirectDownload::H2(download)
                }
                Link::H3 {
                    sender: down_sender,
                    ..
                } => {
                    let (download, _) = xhttp_link::h3_open_direct(down_sender, down, true).await?;
                    DirectDownload::H3(download)
                }
                Link::H1 { .. } => {
                    let (local, remote) = tokio::io::duplex(BRIDGE);
                    let (download, _) = down_link.open(down, false).await?;
                    tokio::spawn(async move {
                        let _down_lease = down_lease;
                        report(packets.relay(download, remote, lease).await);
                    });
                    return Ok(ClientStream(ClientStreamInner::Bridged(local)));
                }
            };
            let cancel = CancellationToken::new();
            let upload_err = Arc::new(UploadErrorSlot::new());
            let (upload_tx, mut upload_rx) = upload_pipe(upload_err.clone());
            let lease = lease.map(Arc::new);
            let up_lease = lease.clone();
            let up_cancel = cancel.clone();
            let up_err = upload_err.clone();
            tokio::spawn(async move {
                let result = packets
                    .transmit_direct(&mut upload_rx, up_lease, up_cancel)
                    .await;
                if let Err(error) = result {
                    up_err.set_error(format!("{error:#}"));
                    drop(upload_rx);
                    report(Err(error));
                }
            });
            Ok(ClientStream(ClientStreamInner::PacketUp(Box::new(
                PacketUpStream {
                    download: direct,
                    upload: upload_tx,
                    upload_err,
                    cancel,
                    pending: Bytes::new(),
                    ended: None,
                    leases: (lease, down_lease),
                },
            ))))
        }
    }
}

fn report(result: Result<()>) {
    if let Err(error) = result {
        crate::log::emit(
            crate::log::session_level(&error),
            "transport/internet/splithttp",
            &format!("outbound stream closed: {error:#}"),
        );
    }
}

/// Fills `data` with up to `size` bytes for one upload, taking what arrives until
/// `due` (or draining immediately-available bytes without creating a timer when
/// `due` is `None`), as Xray's pipe does while it waits. False once the input has ended.
async fn gather(
    input: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &mut BytesMut,
    size: usize,
    due: Option<Instant>,
) -> std::io::Result<bool> {
    let Some(due) = due else {
        while data.len() < size {
            data.reserve((size - data.len()).min(CHUNK));
            let held = !data.is_empty();
            let left = size - data.len();
            let mut room = (&mut *data).limit(left);
            let read = if !held {
                input.read_buf(&mut room).await?
            } else {
                match std::future::poll_fn(|cx| {
                    let fut = input.read_buf(&mut room);
                    tokio::pin!(fut);
                    match fut.poll(cx) {
                        Poll::Ready(res) => Poll::Ready(Some(res)),
                        Poll::Pending => Poll::Ready(None),
                    }
                })
                .await
                {
                    Some(res) => res?,
                    None => break,
                }
            };
            if read == 0 {
                break;
            }
        }
        return Ok(!data.is_empty());
    };
    let timer = tokio::time::sleep_until(due);
    tokio::pin!(timer);
    while data.len() < size {
        data.reserve((size - data.len()).min(CHUNK));
        let held = !data.is_empty();
        let left = size - data.len();
        let mut room = (&mut *data).limit(left);
        let read = tokio::select! {
            biased;
            read = input.read_buf(&mut room) => read?,
            () = &mut timer, if held => break,
        };
        if read == 0 {
            break;
        }
    }
    // Early because full: the request still waits its turn.
    if !timer.is_elapsed() {
        timer.await;
    }
    Ok(!data.is_empty())
}

/// The state of a packet-up tunnel.
struct Packets {
    config: Arc<Config>,
    template: RequestTemplate,
    session: String,
    session_header: Option<HeaderValue>,
    method: Method,
    link: Link,
}

/// Requests whose answers may be outstanding at once.
const IN_FLIGHT: usize = 24;
/// Bytes of uploads one tunnel may have outstanding.
const IN_FLIGHT_BYTES: usize = 8 << 20;

impl Packets {
    async fn transmit(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        lease: Option<&Lease>,
    ) -> Result<()> {
        let config = self.config.clone();
        // Where uploads go, once the tunnel's own connection is spent. The
        // download stays where it started, and so does that lease.
        let mut moved: Option<Lease> = None;
        // One size for the whole tunnel, drawn from the range, as in Xray.
        let size = config.post_size.random().clamp(1, 1 << 20);
        let mut data = BytesMut::new();
        let mut last_post_len = 0usize;
        let mut answers = FuturesUnordered::new();
        let mut sent: Option<Instant> = None;
        for seq in 0.. {
            // Xray waits only when scMinPostsIntervalMs.from > 0.
            let interval = if config.post_interval.from == 0 {
                Duration::ZERO
            } else {
                Duration::from_millis(config.post_interval.random() as u64)
            };
            let due = if interval.is_zero() {
                None
            } else {
                sent.map(|sent| sent + interval)
            };
            let target_reserve = last_post_len.clamp(CHUNK.min(size), size);
            if data.capacity() < target_reserve {
                data.reserve(target_reserve.saturating_sub(data.len()));
            }
            let gathered = {
                let gather_fut = gather(input, &mut data, size, due);
                tokio::pin!(gather_fut);
                loop {
                    tokio::select! {
                        biased;
                        Some(result) = answers.next(), if !answers.is_empty() => {
                            result?;
                        }
                        result = &mut gather_fut => break result?,
                    }
                }
            };
            if !gathered {
                break;
            }
            last_post_len = data.len();
            if config.post_interval.from != 0 {
                sent = Some(Instant::now());
            }
            if let Some(current) = moved.as_ref().or(lease)
                && current.spent()
                && matches!(self.link, Link::H2(..))
            {
                match current.renew().await {
                    Some(Ok((link, next))) => {
                        self.link = link;
                        moved = Some(next);
                    }
                    // The old connection may still take it.
                    Some(Err(error)) => crate::log::debug(
                        "transport/internet/splithttp",
                        &format!("upload stays on the old connection: {error:#}"),
                    ),
                    None => {}
                }
            }
            let answer = self.post(seq, data.split().freeze()).await?;
            answers.push(drain(answer));
            if let Some(current) = moved.as_ref().or(lease) {
                current.requested();
            }
            let limit = match self.link {
                Link::H1 { .. } => H1_IN_FLIGHT,
                // A slow uplink would otherwise hold every outstanding post in memory.
                _ => IN_FLIGHT.min((IN_FLIGHT_BYTES / size).max(2)),
            };
            while answers.len() >= limit {
                if let Some(result) = answers.next().await {
                    result?;
                }
            }
        }
        while let Some(result) = answers.next().await {
            result?;
        }
        Ok(())
    }

    async fn transmit_direct(
        mut self,
        input: &mut UploadPipeReader,
        lease: Option<Arc<Lease>>,
        cancel: CancellationToken,
    ) -> Result<()> {
        tokio::select! {
            biased;
            () = cancel.cancelled() => Ok(()),
            result = self.transmit(input, lease.as_deref()) => result,
        }
    }

    async fn relay(
        mut self,
        download: Answer,
        bridge: DuplexStream,
        lease: Option<Lease>,
    ) -> Result<()> {
        let (mut input, mut output) = tokio::io::split(bridge);
        let receive = async {
            let mut body = download.await?;
            while let Some(data) = body.next().await? {
                output.write_all(&data).await?;
                body.consumed(data.len())?;
            }
            output.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let transmit = self.transmit(&mut input, lease.as_ref());
        tokio::pin!(receive, transmit);
        tokio::select! {
            result = &mut receive => result,
            result = &mut transmit => match result {
                Ok(()) => receive.await,
                Err(error) => Err(error),
            },
        }
    }

    async fn post(&self, seq: u64, data: Bytes) -> Result<Answer> {
        use base64::Engine;
        let config = &self.config;
        let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        let in_body = matches!(config.data_place, Place::Auto | Place::Body);
        if !in_body {
            let mut rest = Bytes::from(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(&data)
                    .into_bytes(),
            );
            let est_chunks = rest.len().div_ceil(2048).max(1);
            headers.reserve(est_chunks);
            let key_bytes = config.data_key.as_bytes();
            let mut name_stack = [0u8; 128];
            let stack_prefix = if config.data_place == Place::Header
                && key_bytes.len() + 1 + 20 <= name_stack.len()
            {
                name_stack[..key_bytes.len()].copy_from_slice(key_bytes);
                name_stack[key_bytes.len()] = b'-';
                Some(key_bytes.len() + 1)
            } else {
                None
            };
            let mut cookie_slab = if config.data_place == Place::Cookie {
                BytesMut::with_capacity(rest.len() + est_chunks * (key_bytes.len() + 12))
            } else {
                BytesMut::new()
            };
            for index in 0u64.. {
                if rest.is_empty() {
                    break;
                }
                let take = config.chunk_size().min(rest.len());
                let chunk = rest.split_to(take);
                match config.data_place {
                    Place::Header => {
                        let idx = SeqBuf::new(index);
                        let idx_bytes = idx.as_str().as_bytes();
                        let name = if let Some(prefix_len) = stack_prefix {
                            let end = prefix_len + idx_bytes.len();
                            name_stack[prefix_len..end].copy_from_slice(idx_bytes);
                            HeaderName::from_bytes(&name_stack[..end])?
                        } else {
                            HeaderName::from_bytes(
                                format!("{}-{}", config.data_key, idx.as_str()).as_bytes(),
                            )?
                        };
                        headers.push((name, HeaderValue::from_maybe_shared(chunk)?));
                    }
                    Place::Cookie => {
                        let idx = SeqBuf::new(index);
                        let needed = key_bytes.len() + 2 + idx.as_str().len() + chunk.len();
                        cookie_slab.reserve(needed);
                        cookie_slab.extend_from_slice(key_bytes);
                        cookie_slab.put_u8(b'_');
                        cookie_slab.extend_from_slice(idx.as_str().as_bytes());
                        cookie_slab.put_u8(b'=');
                        cookie_slab.extend_from_slice(&chunk);
                        headers.push((
                            COOKIE,
                            HeaderValue::from_maybe_shared(cookie_slab.split().freeze())?,
                        ));
                    }
                    _ => bail!("unsupported uplink data placement"),
                }
            }
        }
        let request = self.template.build_request_with_session(
            config,
            &self.method,
            &self.session,
            Some(seq),
            &headers,
            self.session_header.as_ref(),
        )?;
        let body = if in_body { data } else { Bytes::new() };
        self.link.post(request, body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A narrow bridge must not narrow the requests.
    #[tokio::test(start_paused = true)]
    async fn an_upload_gathers_what_arrives_until_it_is_due() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            writer.write_all(&[7; 10_000]).await.unwrap();
            writer
        });
        let mut data = BytesMut::new();
        let due = Instant::now() + Duration::from_millis(30);
        assert!(
            gather(&mut reader, &mut data, 8000, Some(due))
                .await
                .unwrap()
        );
        assert_eq!((data.len(), Instant::now() >= due), (8000, true));
        data.clear();
        let due = Instant::now() + Duration::from_millis(30);
        assert!(
            gather(&mut reader, &mut data, 8000, Some(due))
                .await
                .unwrap()
        );
        assert_eq!(data.len(), 2000);
    }

    #[tokio::test]
    async fn gather_zero_interval_drains_ready_bytes_without_blocking() {
        let upload_err = Arc::new(UploadErrorSlot::new());
        let (mut tx, mut rx) = upload_pipe(upload_err);
        let written = std::future::poll_fn(|cx| {
            let bufs = [io::IoSlice::new(b"hello "), io::IoSlice::new(b"world")];
            tx.poll_write_vectored(cx, &bufs)
        })
        .await
        .unwrap();
        assert_eq!(written, 11);
        let mut data = BytesMut::new();
        assert!(gather(&mut rx, &mut data, 8000, None).await.unwrap());
        assert_eq!(&data[..], b"hello world");
        drop(tx);
        data.clear();
        assert!(!gather(&mut rx, &mut data, 8000, None).await.unwrap());
    }

    #[test]
    fn session_ids_use_only_the_table() {
        let id = pick_session_id(b"abc", 500);
        assert_eq!(id.len(), 500);
        assert!(id.bytes().all(|b| b"abc".contains(&b)));
        assert_eq!(pick_session_id(b"x", 0), "");
    }

    #[test]
    fn auto_mode_depends_on_reality() {
        assert_eq!(mode("auto", true), Mode::StreamOne);
        assert_eq!(mode("", false), Mode::PacketUp);
        assert_eq!(mode("stream-up", true), Mode::StreamUp);
    }

    // What the client builds, the server reads back.
    #[test]
    fn requests_carry_what_the_server_looks_for() {
        for settings in [
            serde_json::json!({"path": "/p?v=1"}),
            serde_json::json!({"path": "/p", "mode": "packet-up", "xPaddingObfsMode": true,
                "xPaddingPlacement": "query", "xPaddingMethod": "tokenish",
                "sessionIDPlacement": "cookie", "seqPlacement": "header"}),
        ] {
            let config = Config::parse(settings).unwrap();
            let target = Target {
                config: &config,
                scheme: "https",
                authority: "a.test",
                agent: "t",
            };
            let request = target.request(&Method::POST, "abc", Some(7), &[]).unwrap();
            let (parts, ()) = request.into_parts();
            assert!(
                config.padding_valid(&parts.uri, &parts.headers),
                "{}",
                parts.uri
            );
            assert_eq!(
                config.metadata(&parts.uri, &parts.headers),
                ("abc".into(), "7".into())
            );
        }
    }

    #[test]
    fn default_referer_template_slices_exact_padding() {
        let config = Config::parse(serde_json::json!({
            "path": "/p",
            "mode": "packet-up",
            "xPaddingBytes": "100-200"
        }))
        .unwrap();
        let target = Target {
            config: &config,
            scheme: "https",
            authority: "a.test",
            agent: "t",
        };
        let template = RequestTemplate::new(&target).unwrap();
        for seq in 0..32u64 {
            let req = template
                .build_request(&config, &Method::POST, "sid", Some(seq), &[])
                .unwrap();
            let referer = req.headers()[REFERER].to_str().unwrap();
            let pad = referer
                .strip_prefix("https://a.test/p/?x_padding=")
                .unwrap();
            assert!((100..=200).contains(&pad.len()), "{referer}");
            assert!(pad.bytes().all(|b| b == b'X'));
            assert!(config.padding_valid(req.uri(), req.headers()));
            assert_eq!(req.uri().scheme_str(), Some("https"));
            assert_eq!(req.uri().authority().map(|a| a.as_str()), Some("a.test"));
            assert_eq!(req.uri().path(), format!("/p/sid/{seq}"));
        }
    }

    #[test]
    fn prebuilt_padding_covers_obfs_placements() {
        for settings in [
            serde_json::json!({
                "path": "/p",
                "mode": "packet-up",
                "xPaddingBytes": "64-128",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "header",
                "xPaddingHeader": "X-Pad",
                "sessionIDPlacement": "header",
                "seqPlacement": "header"
            }),
            serde_json::json!({
                "path": "/p",
                "mode": "packet-up",
                "xPaddingBytes": "64-128",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "cookie",
                "xPaddingKey": "pad_c",
                "sessionIDPlacement": "cookie",
                "seqPlacement": "cookie"
            }),
            serde_json::json!({
                "path": "/p",
                "mode": "packet-up",
                "xPaddingBytes": "64-128",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "query",
                "xPaddingKey": "pad_q"
            }),
            serde_json::json!({
                "path": "/p",
                "mode": "packet-up",
                "xPaddingBytes": "64-128",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "queryInHeader",
                "xPaddingHeader": "X-Pad-Q",
                "xPaddingKey": "pad_qh"
            }),
        ] {
            let config = Config::parse(settings).unwrap();
            let target = Target {
                config: &config,
                scheme: "https",
                authority: "a.test",
                agent: "t",
            };
            let template = RequestTemplate::new(&target).unwrap();
            let session_header = template.session_header_value(&config, "sid").unwrap();
            let req = template
                .build_request_with_session(
                    &config,
                    &Method::POST,
                    "sid",
                    Some(9),
                    &[],
                    session_header.as_ref(),
                )
                .unwrap();
            assert!(config.padding_valid(req.uri(), req.headers()));
            assert_eq!(
                config.metadata(req.uri(), req.headers()),
                ("sid".into(), "9".into())
            );
        }
    }

    #[test]
    fn h3_stream_and_client_stream_are_send_and_unpin() {
        fn assert_stream<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>() {}
        assert_stream::<H2Stream>();
        assert_stream::<H3Stream>();
        assert_stream::<PacketUpStream>();
        assert_stream::<ClientStream>();
    }

    async fn h3_loopback_connections(
        client_stream_window: u32,
        server_stream_window: u32,
    ) -> (
        quinn::Endpoint,
        quinn::Endpoint,
        quinn::Connection,
        quinn::Connection,
    ) {
        use quinn::crypto::rustls::QuicServerConfig;
        use quinn::rustls as tls;

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = tls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = tls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cert_der);
        let mut pin = [0u8; 32];
        pin.copy_from_slice(digest.as_ref());

        let mut tls_server = tls::ServerConfig::builder_with_provider(crate::quic::provider())
            .with_protocol_versions(&[&tls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        tls_server.alpn_protocols = vec![b"h3".to_vec()];
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls_server).unwrap(),
        ));
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.stream_receive_window(quinn::VarInt::from_u32(server_stream_window));
        server_transport.receive_window(quinn::VarInt::from_u32(
            server_stream_window.max(65_536) * 4,
        ));
        server_cfg.transport_config(Arc::new(server_transport));

        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let client_crypto = crate::quic::client_crypto(vec![pin], || Ok(vec![]), b"h3").unwrap();
        let mut client_cfg = quinn::ClientConfig::new(client_crypto);
        let mut client_transport = quinn::TransportConfig::default();
        client_transport.stream_receive_window(quinn::VarInt::from_u32(client_stream_window));
        client_transport.receive_window(quinn::VarInt::from_u32(
            client_stream_window.max(65_536) * 4,
        ));
        client_cfg.transport_config(Arc::new(client_transport));

        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);

        let (client_conn, server_conn) = tokio::join!(
            async {
                client_ep
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            },
            async { server_ep.accept().await.unwrap().await.unwrap() },
        );
        (client_ep, server_ep, client_conn, server_conn)
    }

    #[tokio::test]
    async fn h3_stream_write_all_without_flush_does_not_deadlock_under_small_window() {
        let (_client_ep, _server_ep, client_conn, server_conn) =
            h3_loopback_connections(65_536, 4096).await;

        let payload = vec![0xABu8; 32 * 1024];
        let expected_len = payload.len();

        let server_task = tokio::spawn(async move {
            let mut h3_server: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::builder()
                    .send_grease(false)
                    .build(h3_quinn::Connection::new(server_conn))
                    .await
                    .unwrap();
            let resolver = h3_server.accept().await.unwrap().unwrap();
            let (_req, stream) = resolver.resolve_request().await.unwrap();
            let (mut send, mut recv) = stream.split();
            send.send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();

            let mut received = 0usize;
            while received < expected_len {
                let chunk = recv.recv_data().await.unwrap().expect("unexpected EOF");
                received += chunk.remaining();
            }
            send.send_data(Bytes::from_static(b"pong")).await.unwrap();
            send.finish().await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(200), h3_server.accept()).await;
        });

        let (mut driver, sender) = h3::client::builder()
            .send_grease(false)
            .build(h3_quinn::Connection::new(client_conn))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        let req = Request::post("https://localhost/").body(()).unwrap();
        let (download, upload) = xhttp_link::h3_open_direct(&sender, req, false)
            .await
            .unwrap();
        let mut stream = H3Stream::new(download, upload.unwrap(), None, (None, None));

        // Non-flushing caller: `write_all` exceeds the 4 KiB QUIC stream receive
        // window, then immediately enters `read_exact` without calling `flush`.
        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(&payload).await.unwrap();
            let mut resp = [0u8; 4];
            stream.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong");
            stream.shutdown().await.unwrap();
        })
        .await
        .expect("H3Stream write_all + read_exact without flush deadlocked");

        server_task.await.unwrap();
        driver_task.abort();
    }

    #[tokio::test]
    async fn h3_stream_drop_while_sending_resets_stream_without_killing_connection() {
        let (_client_ep, _server_ep, client_conn, server_conn) =
            h3_loopback_connections(65_536, 4096).await;

        let (resp1_sent_tx, resp1_sent_rx) = tokio::sync::oneshot::channel::<()>();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
        let (client_done_tx, client_done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut h3_server: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::builder()
                    .send_grease(false)
                    .build(h3_quinn::Connection::new(server_conn))
                    .await
                    .unwrap();

            // Stream 1: hold without reading so the 4 KiB receive window stays
            // full until the client drops `H3Stream` mid-DATA-frame, then drain
            // stream 1 so `h3` parses the stream termination (RESET vs FIN).
            let resolver1 = h3_server.accept().await.unwrap().unwrap();
            let (_req1, mut stream1) = resolver1.resolve_request().await.unwrap();
            stream1
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            let _ = resp1_sent_tx.send(());

            let _ = dropped_rx.await;
            let mut stream1_reset = false;
            loop {
                match stream1.recv_data().await {
                    Ok(Some(_)) => continue,
                    Ok(None) => break,
                    Err(_) => {
                        stream1_reset = true;
                        break;
                    }
                }
            }
            assert!(
                stream1_reset,
                "expected dropped mid-frame H3Stream to reset QUIC stream"
            );

            // Stream 2: normal request/response on the SAME HTTP/3 connection.
            let resolver2 = h3_server.accept().await.unwrap().unwrap();
            let (_req2, stream2) = resolver2.resolve_request().await.unwrap();
            let (mut send2, mut recv2) = stream2.split();
            send2
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            let mut got = Vec::new();
            while let Some(mut chunk) = recv2.recv_data().await.unwrap() {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                got.extend_from_slice(&bytes);
                if got.len() >= 5 {
                    break;
                }
            }
            assert_eq!(&got[..5], b"alive");
            send2.send_data(Bytes::from_static(b"ok")).await.unwrap();
            send2.finish().await.unwrap();
            let _ = client_done_rx.await;
        });

        let (mut driver, sender) = h3::client::builder()
            .send_grease(false)
            .build(h3_quinn::Connection::new(client_conn.clone()))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        // Open Stream 1 and push a 32 KiB write that blocks mid-DATA-frame on the 4 KiB window.
        let req1 = Request::post("https://localhost/s1").body(()).unwrap();
        let (dl1, up1) = xhttp_link::h3_open_direct(&sender, req1, false)
            .await
            .unwrap();
        let mut s1 = H3Stream::new(dl1, up1.unwrap(), None, (None, None));
        let big = vec![0xCDu8; 32 * 1024];
        let mut pending_hit = false;
        for _ in 0..8 {
            let poll =
                std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut s1).poll_write(cx, &big)))
                    .await;
            if poll.is_pending() {
                pending_hit = true;
                break;
            }
        }
        assert!(pending_hit, "expected H3Stream poll_write to hit Pending");
        assert!(matches!(s1.send_state, H3SendState::Sending(_)));

        // Wait until the server has sent its 200 OK headers so dropping s1
        // resets Stream 1 during DATA reception rather than racing send_response().
        resp1_sent_rx.await.unwrap();
        // Drop Stream 1 while `Sending`: must reset the stream rather than emitting
        // a clean QUIC FIN mid-DATA-frame (which would cause connection-fatal H3_FRAME_ERROR).
        drop(s1);
        let _ = dropped_tx.send(());

        // Stream 2 on the exact same HTTP/3 connection must still work cleanly.
        let req2 = Request::post("https://localhost/s2").body(()).unwrap();
        let (dl2, up2) = xhttp_link::h3_open_direct(&sender, req2, false)
            .await
            .unwrap();
        let mut s2 = H3Stream::new(dl2, up2.unwrap(), None, (None, None));
        tokio::time::timeout(Duration::from_secs(5), async {
            s2.write_all(b"alive").await.unwrap();
            let mut resp = [0u8; 2];
            s2.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"ok");
            s2.shutdown().await.unwrap();
        })
        .await
        .expect("sibling HTTP/3 stream failed after mid-frame drop");

        assert!(client_conn.close_reason().is_none());
        let _ = client_done_tx.send(());
        server_task.await.unwrap();
        driver_task.abort();
    }
}
