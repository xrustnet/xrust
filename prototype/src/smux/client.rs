// SPDX-License-Identifier: MPL-2.0
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail, ensure};
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::brutal::{BrutalConfig, BrutalOpts};
use super::h2mux::{ActiveGuard, H2Carrier};
use super::{HANDSHAKE, Session, Stream, brutal, engine, wire};
use crate::backend::Tunnel;
use crate::egress::put_socks_target;
use crate::routing::Target;

const MAX_CARRIERS: usize = 8;

const NEG_UNKNOWN: u8 = 0;
const NEG_ENHANCED: u8 = 1;
const NEG_LEGACY: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    Smux,
    H2Mux,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HalfCloseMode {
    Off,
    Auto,
    Require,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Settings {
    enabled: bool,
    protocol: String,
    padding: bool,
    #[serde(rename = "onlyTCP")]
    only_tcp: bool,
    max_connections: usize,
    min_streams: usize,
    max_streams: usize,
    logical_half_close: String,
    #[serde(rename = "brutal-opts")]
    brutal_opts: Option<BrutalOpts>,
}

impl Settings {
    pub(crate) fn compile(self) -> Result<Option<Arc<Client>>> {
        let protocol = match self.protocol.to_ascii_lowercase().as_str() {
            "" | "smux" => Protocol::Smux,
            "h2mux" => Protocol::H2Mux,
            _ => bail!("smux.protocol must be smux or h2mux"),
        };
        let half_close = match self.logical_half_close.to_ascii_lowercase().as_str() {
            "" | "off" => HalfCloseMode::Off,
            "auto" => HalfCloseMode::Auto,
            "require" => HalfCloseMode::Require,
            _ => bail!("smux.logicalHalfClose must be off, auto, or require"),
        };
        ensure!(
            !(protocol == Protocol::H2Mux && half_close != HalfCloseMode::Off),
            "smux.logicalHalfClose is not supported with h2mux"
        );
        ensure!(
            self.max_connections <= MAX_CARRIERS,
            "smux.maxConnections exceeds {MAX_CARRIERS}"
        );
        ensure!(
            self.max_streams.max(self.min_streams) <= engine::LIMIT,
            "smux stream threshold exceeds {}",
            engine::LIMIT
        );
        ensure!(
            self.max_streams == 0 || (self.min_streams == 0 && self.max_connections == 0),
            "smux.maxStreams conflicts with minStreams or maxConnections"
        );
        let brutal = match self.brutal_opts {
            Some(opts) => opts.compile()?,
            None => None,
        };
        let threshold = self.max_streams.max(self.min_streams);
        let carriers = if brutal.is_some() {
            1
        } else if self.max_connections == 0 {
            MAX_CARRIERS
        } else {
            self.max_connections
        };
        Ok(self.enabled.then(|| {
            Arc::new(Client {
                protocol,
                half_close,
                negotiation: AtomicU8::new(NEG_UNKNOWN),
                brutal,
                padding: self.padding,
                only_tcp: self.only_tcp,
                carriers,
                threshold: if threshold == 0 { 8 } else { threshold },
                pool: Mutex::default(),
                opening: tokio::sync::Mutex::new(()),
            })
        }))
    }
}

pub(crate) struct Client {
    protocol: Protocol,
    half_close: HalfCloseMode,
    negotiation: AtomicU8,
    brutal: Option<BrutalConfig>,
    padding: bool,
    pub(crate) only_tcp: bool,
    carriers: usize,
    threshold: usize,
    pool: Mutex<Pool>,
    opening: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Pool {
    entries: Vec<Carrier>,
    reset: CancellationToken,
}

enum Carrier {
    Smux { session: Arc<Session>, last_id: u32 },
    H2Mux(Arc<H2Carrier>),
}

impl Drop for Carrier {
    fn drop(&mut self) {
        match self {
            Carrier::Smux { session, .. } => session.closed.cancel(),
            // Ordinary replacement drains active streams. Forced resets explicitly close.
            Carrier::H2Mux(_) => {}
        }
    }
}

impl Carrier {
    fn is_closed(&self) -> bool {
        match self {
            Carrier::Smux { session, .. } => session.closed.is_cancelled(),
            Carrier::H2Mux(h2) => h2.is_closed(),
        }
    }

    fn count(&self) -> usize {
        match self {
            Carrier::Smux { session, .. } => session.count(),
            Carrier::H2Mux(h2) => h2.count(),
        }
    }

    fn open_smux(&mut self, request: &[u8]) -> Result<Stream> {
        let Carrier::Smux { session, last_id } = self else {
            bail!("not an SMUX carrier");
        };
        *last_id = last_id
            .checked_add(2)
            .ok_or_else(|| anyhow::anyhow!("SMUX IDs exhausted"))?;
        session.open(*last_id, request)
    }

    fn open_smux_raw(&mut self, request: &[u8]) -> Result<Stream> {
        let Carrier::Smux { session, last_id } = self else {
            bail!("not an SMUX carrier");
        };
        *last_id = last_id
            .checked_add(2)
            .ok_or_else(|| anyhow::anyhow!("SMUX IDs exhausted"))?;
        session.open_raw(*last_id, request)
    }
}

fn brutal_request() -> Result<Vec<u8>> {
    let mut request = vec![0, 0];
    put_socks_target(&mut request, &brutal::brutal_target())?;
    Ok(request)
}

enum PickResult {
    Smux(Arc<Session>, u32),
    H2Mux(Arc<H2Carrier>, ActiveGuard),
    NeedNew(CancellationToken),
}

impl Client {
    pub(crate) fn needs_socket(&self) -> bool {
        self.brutal.is_some()
    }

    pub(crate) fn reset_connections(&self) {
        let mut pool = self.pool.lock().unwrap();
        pool.reset.cancel();
        for entry in &pool.entries {
            if let Carrier::H2Mux(h2) = entry {
                h2.close();
            }
        }
        *pool = Pool::default();
    }

    fn try_pick_existing(&self) -> Result<PickResult> {
        let mut pool = self.pool.lock().unwrap();
        pool.entries.retain(|c| !c.is_closed());
        let full = pool.entries.len() >= self.carriers;
        if let Some(carrier) = pool.entries.iter_mut().min_by_key(|c| c.count())
            && (full || carrier.count() < self.threshold)
        {
            match carrier {
                Carrier::Smux { session, last_id } => {
                    *last_id = last_id
                        .checked_add(2)
                        .ok_or_else(|| anyhow::anyhow!("SMUX IDs exhausted"))?;
                    Ok(PickResult::Smux(Arc::clone(session), *last_id))
                }
                Carrier::H2Mux(h2) => Ok(PickResult::H2Mux(h2.clone(), h2.acquire_slot())),
            }
        } else {
            Ok(PickResult::NeedNew(pool.reset.clone()))
        }
    }

    pub(crate) async fn open<F>(
        &self,
        target: &Target,
        udp: bool,
        mut dial: impl FnMut() -> F,
    ) -> Result<Box<dyn Tunnel>>
    where
        F: Future<Output = Result<(Box<dyn Tunnel>, Option<super::CarrierSocket>)>>,
    {
        ensure!(
            target.port != 0 && !wire::sentinel(target),
            "invalid SMUX target"
        );
        let mut request = Vec::with_capacity(32);
        request.extend_from_slice(&[0, if udp { 3 } else { 0 }]);
        put_socks_target(&mut request, target)?;
        // Fast path checks existing healthy carriers without contending on
        // `self.opening`; slow path serializes carrier creation and double-checks
        // the pool before dialing, dropping `opening` before opening streams.
        timeout(HANDSHAKE, async {
            match self.try_pick_existing()? {
                PickResult::Smux(session, id) => {
                    return Ok(Box::new(session.open(id, &request)?) as Box<dyn Tunnel>);
                }
                PickResult::H2Mux(h2, slot) => {
                    let stream = h2.open_with_slot(&request, slot).await?;
                    return Ok(Box::new(stream) as Box<dyn Tunnel>);
                }
                PickResult::NeedNew(_) => {}
            }

            let guard = self.opening.lock().await;
            let reset = match self.try_pick_existing()? {
                PickResult::Smux(session, id) => {
                    drop(guard);
                    return Ok(Box::new(session.open(id, &request)?) as Box<dyn Tunnel>);
                }
                PickResult::H2Mux(h2, slot) => {
                    drop(guard);
                    let stream = h2.open_with_slot(&request, slot).await?;
                    return Ok(Box::new(stream) as Box<dyn Tunnel>);
                }
                PickResult::NeedNew(reset) => reset,
            };

            match self.protocol {
                Protocol::H2Mux => {
                    let connect = async {
                        let (mut tunnel, fd) = dial().await?;
                        tunnel
                            .write_all(&wire::hello_proto(wire::PROTO_H2MUX, self.padding)?)
                            .await?;
                        tunnel.flush().await?;
                        let io: Box<dyn Tunnel> = if self.padding {
                            Box::new(wire::PaddedIo::new(tunnel))
                        } else {
                            tunnel
                        };
                        let h2 = H2Carrier::connect(io).await?;
                        Ok::<_, anyhow::Error>((h2, fd))
                    };
                    let (h2, fd) = tokio::select! {
                        result = connect => result?,
                        _ = reset.cancelled() => bail!("SMUX pool reset"),
                    };
                    let pending = h2.cancel_on_drop();
                    if let Some(brutal_cfg) = self.brutal {
                        let req = brutal_request()?;
                        let mut ctrl = h2.open_raw(&req).await?;
                        timeout(
                            HANDSHAKE,
                            brutal::client_exchange(&mut ctrl, brutal_cfg, fd),
                        )
                        .await??;
                    }
                    let stream = h2.open(&request).await?;
                    let mut pool = self.pool.lock().unwrap();
                    ensure!(!reset.is_cancelled(), "SMUX pool reset");
                    pool.entries.push(Carrier::H2Mux(h2));
                    pending.disarm();
                    Ok(Box::new(stream) as Box<dyn Tunnel>)
                }
                Protocol::Smux => {
                    let connect = async {
                        let neg = self.negotiation.load(Ordering::Acquire);
                        let try_v2 = match self.half_close {
                            HalfCloseMode::Require => true,
                            HalfCloseMode::Auto => neg != NEG_LEGACY,
                            HalfCloseMode::Off => false,
                        };
                        let (mut tunnel, mut fd) = dial().await?;
                        let logical_half_close = if try_v2 {
                            let mut nonce = [0u8; 16];
                            aws_lc_rs::rand::fill(&mut nonce)
                                .map_err(|_| anyhow::anyhow!("SMUX nonce RNG failed"))?;
                            let v2_res: Result<()> = async {
                                tunnel
                                    .write_all(&wire::hello_v2(
                                        self.padding,
                                        wire::FEATURE_LOGICAL_HALF_CLOSE,
                                        nonce,
                                    )?)
                                    .await?;
                                tunnel.flush().await?;
                                timeout(
                                    HANDSHAKE,
                                    wire::read_v2_response(
                                        &mut tunnel,
                                        nonce,
                                        wire::FEATURE_LOGICAL_HALF_CLOSE,
                                    ),
                                )
                                .await
                                .map_err(anyhow::Error::from)
                                .and_then(|res| res)?;
                                Ok(())
                            }
                            .await;
                            match v2_res {
                                Ok(_) => {
                                    if self.half_close == HalfCloseMode::Auto {
                                        self.negotiation.store(NEG_ENHANCED, Ordering::Release);
                                    }
                                    true
                                }
                                Err(err) => {
                                    if self.half_close == HalfCloseMode::Auto && neg == NEG_UNKNOWN
                                    {
                                        drop(tunnel);
                                        drop(fd);
                                        let (mut fresh, fresh_fd) = dial().await?;
                                        fresh
                                            .write_all(&wire::hello_proto(
                                                wire::PROTO_SMUX,
                                                self.padding,
                                            )?)
                                            .await?;
                                        fresh.flush().await?;
                                        tunnel = fresh;
                                        fd = fresh_fd;
                                        self.negotiation.store(NEG_LEGACY, Ordering::Release);
                                        false
                                    } else {
                                        return Err(err);
                                    }
                                }
                            }
                        } else {
                            tunnel
                                .write_all(&wire::hello_proto(wire::PROTO_SMUX, self.padding)?)
                                .await?;
                            tunnel.flush().await?;
                            false
                        };
                        Ok::<_, anyhow::Error>((tunnel, fd, logical_half_close))
                    };
                    let (tunnel, fd, logical_half_close) = tokio::select! {
                        result = connect => result?,
                        _ = reset.cancelled() => bail!("SMUX pool reset"),
                    };
                    let (session, queue) = Session::new_with_options(logical_half_close);
                    let mut carrier = Carrier::Smux {
                        session: session.clone(),
                        last_id: 1,
                    };
                    let padding = self.padding;
                    let run_session = session.clone();
                    tokio::spawn(async move {
                        let (r, w) = crate::split_boxed_tunnel(tunnel);
                        let _ = run_session.run(r, w, queue, padding, None, None).await;
                    });
                    if let Some(brutal_cfg) = self.brutal {
                        let req = brutal_request()?;
                        let mut ctrl = carrier.open_smux_raw(&req)?;
                        timeout(
                            HANDSHAKE,
                            brutal::client_exchange(&mut ctrl, brutal_cfg, fd),
                        )
                        .await??;
                    }
                    let stream = carrier.open_smux(&request)?;
                    let mut pool = self.pool.lock().unwrap();
                    ensure!(!reset.is_cancelled(), "SMUX pool reset");
                    pool.entries.push(carrier);
                    Ok(Box::new(stream) as Box<dyn Tunnel>)
                }
            }
        })
        .await?
    }
}
