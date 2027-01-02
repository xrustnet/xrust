use super::wire::*;
use super::*;
use crate::egress::put_socks_target;
use crate::mux::tests::test_mux_context;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn padding_can_split_headers_and_end_mid_frame() -> Result<()> {
    let mut raw = encode(OPEN, 3, &[]);
    raw.extend(encode(DATA, 3, b"payload"));
    let mut encoded = vec![];
    for &byte in &raw[..16] {
        encoded.extend(padded(&[byte])?);
    }
    encoded.extend(&raw[16..]);
    let mut frames = Frames::new(&encoded[..], true);
    assert_eq!(frames.next().await?, (OPEN, 3, vec![]));
    assert_eq!(frames.next().await?, (DATA, 3, b"payload".to_vec()));
    assert!(!preface(&mut &[1, 0, 0][..]).await?.padding);
    for header in [[3, 0, 0], [0, 1, 0], [1, 0, 2]] {
        assert!(preface(&mut &header[..]).await.is_err());
    }
    for invalid in [
        encode(5, 3, &[]),
        encode(OPEN, 3, b"x"),
        encode(DATA, 0, &[]),
        encode(3, 3, &[]),
    ] {
        assert!(Frames::new(&invalid[..], false).next().await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn udp_address_and_datagram_boundaries() -> Result<()> {
    let mut bytes = vec![];
    let v4 = Target::socket("127.0.0.1:1234".parse()?);
    let v6 = Target::socket("[::1]:4321".parse()?);
    bytes.extend(datagram(Some(&v4), b"one")?);
    bytes.extend(datagram(Some(&v6), b"two")?);
    bytes.extend(datagram(None, b"three")?);
    let mut input = &bytes[..];
    for (t, p, fixed) in [
        (&v4, "one", None),
        (&v6, "two", None),
        (&v4, "three", Some(&v4)),
    ] {
        let got = packet(&mut input, fixed).await?;
        assert_eq!(&got.target, t);
        assert_eq!(got.data, p.as_bytes());
    }
    assert!(input.is_empty());
    Ok(())
}

#[tokio::test]
async fn fin_drains_upload_and_bad_sibling_is_isolated() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (mut client, server) = tokio::io::duplex(8192);
    let (r, w) = tokio::io::split(server);
    let server = tokio::spawn(relay(r, w, test_mux_context(addr), None));
    let mut req = vec![0, 0];
    put_socks_target(&mut req, &Target::socket(addr))?;
    req.extend(b"accepted");
    client
        .write_all(
            &[
                vec![0, 0],
                encode(OPEN, 3, &[]),
                encode(DATA, 3, &[0, 2]),
                encode(OPEN, 5, &[]),
                encode(DATA, 5, &req),
                encode(FIN, 5, &[]),
                encode(DATA, 5, b"late"),
            ]
            .concat(),
        )
        .await?;
    timeout(Duration::from_secs(3), async {
        let (mut remote, _) = listener.accept().await?;
        let mut bytes = vec![];
        remote.read_to_end(&mut bytes).await?;
        assert_eq!(bytes, b"accepted");
        let mut frames = Frames::new(&mut client, false);
        loop {
            let (cmd, id, data) = frames.next().await?;
            if id == 3 {
                assert_eq!(cmd, DATA);
                assert_eq!(data[0], 1);
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    drop(client);
    assert!(timeout(Duration::from_secs(2), server).await??.is_err());
    Ok(())
}

#[tokio::test]
async fn authenticated_carrier_shares_user_limit_and_kick_closes_children() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let ctx = test_mux_context(addr);
    let account = ctx.user.clone().with_id(ctx.id);
    ctx.inbound
        .users
        .write()
        .unwrap()
        .insert(crate::state::user_key(ctx.id), account.clone());
    let limit = ctx.traffic.user_limiter.clone();
    limit.set_max_per_user(2);

    let mut startup = vec![0];
    startup.extend(ctx.id.as_bytes());
    startup.extend([0, 1]);
    crate::vless::put_target(&mut startup, &carrier_target());
    startup.extend(hello(false)?);
    let (mut client, server) = tokio::io::duplex(8192);
    let session = tokio::spawn(async move {
        crate::vless_session(
            server,
            ctx.peer,
            ctx.listener,
            &ctx.inbound,
            &ctx.backend,
            ctx.traffic,
            None,
        )
        .await
    });
    timeout(Duration::from_secs(3), async {
        client.write_all(&startup).await?;
        assert_eq!(client.read_u16().await?, 0);
        let mut req = vec![0, 0];
        put_socks_target(&mut req, &Target::socket(addr))?;
        req.extend(b"data");
        let (r, mut w) = tokio::io::split(client);
        let mut frames = Frames::new(r, false);
        let mut peers = Vec::new();
        for id in [3, 5, 7] {
            w.write_all(&[encode(OPEN, id, &[]), encode(DATA, id, &req)].concat())
                .await?;
            let (cmd, sid, status) = frames.next().await?;
            assert_eq!((cmd, sid), (DATA, id));
            if id == 7 {
                assert_eq!(status[0], 1);
                break;
            }
            assert_eq!(status, [0]);
            let (mut peer, _) = listener.accept().await?;
            let mut buf = [0; 4];
            peer.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"data");
            peers.push(peer);
        }
        assert_eq!(limit.active_for(&account.email), 2);
        account.kick();
        session.await??;
        assert_eq!(limit.active_for(&account.email), 0);
        for mut peer in peers {
            assert_eq!(peer.read(&mut [0]).await?, 0);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn carrier_and_stream_handshakes_expire() -> Result<()> {
    for preface in [false, true] {
        let (mut client, server) = tokio::io::duplex(512);
        let (r, w) = tokio::io::split(server);
        let task = tokio::spawn(relay(r, w, test_mux_context("127.0.0.1:1".parse()?), None));
        if preface {
            client
                .write_all(&[vec![0, 0], encode(OPEN, 3, &[])].concat())
                .await?;
            assert_eq!(
                Frames::new(&mut client, false).next().await?,
                (FIN, 3, vec![])
            );
            drop(client);
        }
        assert!(task.await?.is_err());
    }
    Ok(())
}

#[test]
fn proxy_protocol_requires_an_unshared_vless_connection() -> Result<()> {
    use crate::egress::Egress;
    use serde_json::json;

    let mut outbound = json!({
        "protocol": "vless",
        "settings": {"address":"127.0.0.1", "port":443, "id":Uuid::new_v4().to_string(), "encryption":"none"},
        "streamSettings": {"network":"raw", "finalmask":{"tcp":[
            {"type":"proxy-protocol", "settings":{"version":1}}
        ]}}
    });
    Egress::compile(serde_json::from_value(outbound.clone())?)?;
    outbound["smux"] = json!({"enabled":false});
    Egress::compile(serde_json::from_value(outbound.clone())?)?;
    outbound["smux"]["enabled"] = json!(true);
    let error = Egress::compile(serde_json::from_value(outbound)?)
        .err()
        .expect("shared carrier must reject PROXY");
    assert!(
        error
            .to_string()
            .contains("smux conflicts with finalmask proxy-protocol")
    );
    Ok(())
}

#[test]
fn config_rejects_unsupported_options_and_conflicts() -> Result<()> {
    use crate::egress::Egress;
    use serde_json::json;
    let compile = |smux, mux, protocol| -> Result<_> {
        Egress::compile(serde_json::from_value(json!({
            "protocol":protocol, "settings":{"address":"127.0.0.1","port":1,
            "id":Uuid::new_v4().to_string(),"encryption":"none"},
            "smux":smux, "mux":{"enabled":mux}
        }))?)
    };
    let enabled = json!({"enabled":true, "protocol":"smux","maxConnections":1,"padding":true});
    assert!(
        matches!(compile(enabled.clone(), false, "vless")?, Egress::Vless(v) if v.smux.is_some())
    );
    assert!(compile(enabled.clone(), true, "vless").is_err());
    assert!(compile(enabled, false, "freedom").is_err());
    for ok in [
        json!({"enabled":true, "protocol":"h2mux"}),
        json!({"enabled":true, "logicalHalfClose":"auto"}),
        json!({"enabled":true, "logicalHalfClose":"require"}),
        json!({"enabled":true, "onlyTCP":true}),
        json!({"enabled":true, "brutal-opts":{"enabled":true, "up":"100Mbps", "down":"100Mbps"}}),
    ] {
        assert!(compile(ok.clone(), false, "vless").is_ok(), "{ok}");
    }
    for bad in [
        json!({"enabled":true, "protocol":"yamux"}),
        json!({"enabled":true, "protocol":"h2mux", "logicalHalfClose":"auto"}),
        json!({"enabled":true, "logicalHalfClose":"invalid"}),
        json!({"enabled":true, "brutal-opts":{"enabled":true}}),
        json!({"enabled":true, "minStreams":1, "maxStreams":2}),
        json!({"enabled":true, "maxConnections":1, "maxStreams":2}),
        json!({"enabled":true, "maxConnections":9}),
        json!({"enabled":true, "maxStreams":65}),
        json!({"enabled":true, "minStreams":-1}),
    ] {
        assert!(compile(bad.clone(), false, "vless").is_err(), "{bad}");
    }
    Ok(())
}

#[tokio::test]
async fn pool_isolates_rejection_delivers_before_eof_and_resets() -> Result<()> {
    let settings: Settings = serde_json::from_str(r#"{"enabled":true,"maxConnections":1}"#)?;
    let client = settings.compile()?.unwrap();
    let target = Target::socket("127.0.0.1:123".parse()?);
    let (a, mut b) = tokio::io::duplex(8192);
    let mut first = Some(a);
    let mut rejected = client
        .open(&target, false, || {
            let a = first.take();
            async move {
                Ok((
                    Box::new(a.expect("unexpected redial")) as Box<dyn crate::backend::Tunnel>,
                    None,
                ))
            }
        })
        .await?;
    let mut accepted = client
        .open(&target, false, || async { panic!("unexpected redial") })
        .await?;
    let mut waiting = client
        .open(&target, false, || async { panic!("unexpected redial") })
        .await?;
    accepted.write_all(b"before status").await?;
    timeout(Duration::from_secs(2), async {
        assert!(!preface(&mut b).await?.padding);
        let mut frames = Frames::new(&mut b, false);
        for id in [3, 5, 7] {
            assert_eq!(frames.next().await?, (OPEN, id, vec![]));
            let (cmd, sid, bytes) = frames.next().await?;
            assert_eq!((cmd, sid), (DATA, id));
            assert_eq!(request(&mut bytes.as_slice()).await?, (0, target.clone()));
        }
        assert_eq!(frames.next().await?, (DATA, 5, b"before status".to_vec()));
        b.write_all(
            &[
                encode(DATA, 3, b"\x01\x03bad"),
                encode(DATA, 5, b"\0ok"),
                encode(FIN, 5, &[]),
            ]
            .concat(),
        )
        .await?;
        assert!(rejected.read_u8().await.is_err());
        let mut data = vec![];
        accepted.read_to_end(&mut data).await?;
        assert_eq!(data, b"ok");
        assert!(accepted.write_all(b"late").await.is_err());
        client.reset_connections();
        assert!(waiting.read_u8().await.is_err());
        assert!(waiting.write_all(b"late").await.is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn ready_carrier_yields_to_reader_across_multiple_windows() -> Result<()> {
    // All frames are ready before the session starts: no socket wakeup
    // accidentally gives the consumer a chance to release its credits.
    let (a, mut b) = tokio::io::duplex(3 * 1024 * 1024);
    let (session, queue) = Session::new();
    let mut bulk = session.open(3, &[0, 0])?;
    let mut other = session.open(5, &[0, 0])?;
    b.write_all(&encode(DATA, 3, &[0])).await?;
    for n in 0..128 {
        b.write_all(&encode(DATA, 3, &[n; 16384])).await?;
        if n == 64 {
            b.write_all(&encode(DATA, 5, b"\0ok")).await?;
        }
    }
    b.write_all(&encode(FIN, 3, &[])).await?;
    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });
    let mut buf = vec![0; 16384];
    for n in 0..128 {
        bulk.read_exact(&mut buf).await?;
        assert!(buf.iter().all(|&b| b == n));
    }
    assert_eq!(bulk.read(&mut buf).await?, 0);
    other.read_exact(&mut buf[..2]).await?;
    assert_eq!(&buf[..2], b"ok");
    drop(b);
    assert!(task.await?.is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn brief_reader_pause_does_not_truncate_a_full_window() -> Result<()> {
    let (a, mut b) = tokio::io::duplex(512 * 1024);
    let (session, queue) = Session::new();
    let mut stream = session.open(3, &[0, 0])?;
    b.write_all(&encode(DATA, 3, &[0])).await?;
    // Several frames beyond the 256 KiB window arrive before the reader runs.
    for i in 0..24 {
        b.write_all(&encode(DATA, 3, &[i; 16384])).await?;
    }
    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut buf = vec![0; 16384];
    for i in 0..24 {
        timeout(Duration::from_secs(1), stream.read_exact(&mut buf)).await??;
        assert!(buf.iter().all(|&b| b == i));
    }
    drop(b);
    assert!(task.await?.is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn overloaded_stream_does_not_block_its_neighbor() -> Result<()> {
    let (a, mut b) = tokio::io::duplex(8192);
    let (session, queue) = Session::new();
    let mut slow = session.open(3, &[0, 0])?;
    let mut other = session.open(5, &[0, 0])?;
    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });
    for _ in 0..135 {
        b.write_all(&encode(DATA, 3, b"\0")).await?;
    }
    b.write_all(&encode(DATA, 5, b"\0alive")).await?;
    let mut data = [0; 5];
    timeout(Duration::from_millis(200), other.read_exact(&mut data)).await??;
    assert_eq!(&data, b"alive");
    assert!(slow.write_all(b"overflow").await.is_err());
    drop(b);
    assert!(task.await?.is_err());
    Ok(())
}

// Standalone stdin target for a byte mutator. No production hooks or extra workspace.
#[tokio::test]
#[ignore = "bounded fuzz input on stdin"]
async fn fuzz_wire() {
    use std::io::Read;
    let mut data = Vec::new();
    std::io::stdin()
        .take(262144)
        .read_to_end(&mut data)
        .unwrap();
    let mut input = data.as_slice();
    if let Ok(pref) = preface(&mut input).await {
        let mut frames = Frames::new(input, pref.padding);
        while let Ok((cmd, _, payload)) = frames.next().await {
            if cmd == DATA {
                let _ = request(&mut payload.as_slice()).await;
            }
        }
    }
    let _ = Frames::new(data.as_slice(), false).next().await;
    let _ = request(&mut data.as_slice()).await;
    let _ = packet(&mut data.as_slice(), None).await;
}

#[tokio::test]
async fn h2mux_vision_end_precedes_plain_and_padded_settings() -> Result<()> {
    let id = Uuid::from_bytes([0x42; 16]);
    for (hello, padding) in [
        (hello_proto(PROTO_H2MUX, false)?, false),
        (vec![1, PROTO_H2MUX, 0], false),
        (hello_proto(PROTO_H2MUX, true)?, true),
    ] {
        let (mut client, server) = tokio::io::duplex(8192);
        let (r, w) = tokio::io::split(server);
        let task = tokio::spawn(relay(
            r,
            w,
            test_mux_context("127.0.0.1:1".parse()?),
            Some(id),
        ));
        client.write_all(&hello).await?;
        let mut frame = [0; 21];
        timeout(Duration::from_secs(2), client.read_exact(&mut frame)).await??;
        assert_eq!(&frame[..16], id.as_bytes());
        assert_eq!(frame[16..], [crate::vision::END, 0, 0, 0, 0]);

        let mut io: Box<dyn crate::backend::Tunnel> = if padding {
            Box::new(PaddedIo::new(client))
        } else {
            Box::new(client)
        };
        io.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await?;
        io.flush().await?;
        let mut header = [0; 9];
        timeout(Duration::from_secs(2), io.read_exact(&mut header)).await??;
        assert_eq!(header[3..], [4, 0, 0, 0, 0, 0], "expected HTTP/2 SETTINGS");
        task.abort();
    }
    Ok(())
}

#[tokio::test]
async fn h2mux_tcp_udp_and_padding_round_trip() -> Result<()> {
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let tcp_addr = tcp_listener.local_addr()?;
    let tcp_echo = tokio::spawn(async move {
        let (mut sock, _) = tcp_listener.accept().await?;
        let mut buf = [0u8; 11];
        sock.read_exact(&mut buf).await?;
        sock.write_all(&buf).await?;
        sock.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_sock.local_addr()?;
    let udp_echo = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (n, peer) = udp_sock.recv_from(&mut buf).await?;
        udp_sock.send_to(&buf[..n], peer).await?;
        Ok::<_, anyhow::Error>(())
    });

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (sr, sw) = tokio::io::split(server_io);
    let server = tokio::spawn(relay_with_config(
        sr,
        sw,
        crate::mux::tests::test_mux_context_addrs(vec![tcp_addr, udp_addr]),
        None,
        Some(InboundConfig {
            brutal: None,
            h2mux_max_read_frame_size: 32_768,
        }),
        None,
    ));

    let settings: Settings =
        serde_json::from_str(r#"{"enabled":true,"protocol":"h2mux","padding":true}"#)?;
    let client = settings.compile()?.unwrap();
    let mut carrier = Some(client_io);

    timeout(Duration::from_secs(5), async {
        // TCP round-trip over padded H2MUX
        let mut tcp_stream = client
            .open(&Target::socket(tcp_addr), false, || {
                let io = carrier.take();
                async move {
                    Ok((
                        Box::new(io.expect("unexpected redial")) as Box<dyn crate::backend::Tunnel>,
                        None,
                    ))
                }
            })
            .await?;
        tcp_stream.write_all(b"hello h2mux").await?;
        let mut reply = [0u8; 11];
        tcp_stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"hello h2mux");
        drop(tcp_stream);

        // UDP round-trip on the same padded H2MUX carrier
        let udp_target = Target::socket(udp_addr);
        let mut udp_stream = client
            .open(&udp_target, true, || async { panic!("unexpected redial") })
            .await?;
        udp_stream
            .write_all(&datagram(Some(&udp_target), b"ping-udp")?)
            .await?;
        let got = packet(&mut udp_stream, None).await?;
        assert_eq!(&got.data[..], b"ping-udp");
        drop(udp_stream);
        Ok::<_, anyhow::Error>(())
    })
    .await??;

    client.reset_connections();
    tcp_echo.await??;
    udp_echo.await??;
    let _ = timeout(Duration::from_secs(2), server).await;
    Ok(())
}

#[tokio::test]
async fn h2mux_force_reset_releases_real_socket_and_blocked_io() -> Result<()> {
    use crate::egress::Egress;
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let egress = Egress::compile(serde_json::from_value(serde_json::json!({
        "protocol":"vless", "settings":{"address":"127.0.0.1","port":addr.port(),
        "id":Uuid::new_v4().to_string(),"encryption":"none"},
        "smux":{"enabled":true,"protocol":"h2mux","maxConnections":1}
    }))?)?;
    let Egress::Vless(proxy) = &egress else {
        unreachable!()
    };
    let client = proxy.smux.as_ref().unwrap();
    let target = Target::socket(addr);
    let initial_tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    for cycle in 0..12 {
        let peer = async {
            let (mut socket, _) = listener.accept().await?;
            assert_eq!(preface(&mut socket).await?.protocol, PROTO_H2MUX);
            // Keep the peer open, never consume the request bodies or grant more window.
            let _ = h2mux::serve(socket, 0, |stream| async move {
                std::future::pending::<()>().await;
                drop(stream);
            })
            .await;
            Ok::<_, anyhow::Error>(())
        };
        let reset = async {
            let mut reader = client
                .open(&target, false, || async {
                    Ok((
                        Box::new(TcpStream::connect(addr).await?)
                            as Box<dyn crate::backend::Tunnel>,
                        None,
                    ))
                })
                .await?;
            let mut writer = client
                .open(&target, false, || async { panic!("unexpected redial") })
                .await?;
            let data = vec![1; 5 * 1024 * 1024];
            let read = reader.read_u8();
            let write = writer.write_all(&data);
            tokio::pin!(read, write);
            tokio::select! {
                _ = &mut read => panic!("read completed before reset"),
                _ = &mut write => panic!("write completed before reset"),
                _ = tokio::time::sleep(Duration::from_millis(10)) => (),
            }
            if cycle % 2 == 0 {
                egress.reset_connections();
            } else {
                egress.on_network_changed();
            }
            let (r, w) = tokio::join!(read, write);
            assert!(r.is_err() && w.is_err());
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(3), async {
            tokio::try_join!(peer, reset)
        })
        .await??;
        tokio::task::yield_now().await;
        assert_eq!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks(),
            initial_tasks
        );
    }
    Ok(())
}

#[tokio::test]
async fn logical_half_close_require_and_auto_fallback() -> Result<()> {
    // 1. `require`: directional half-close allows server to reply after client shutdown.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let mut req = Vec::new();
        sock.read_to_end(&mut req).await?;
        assert_eq!(req, b"half-close-req");
        sock.write_all(b"half-close-resp").await?;
        sock.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (sr, sw) = tokio::io::split(server_io);
    let server = tokio::spawn(relay(sr, sw, test_mux_context(addr), None));

    let settings: Settings =
        serde_json::from_str(r#"{"enabled":true,"logicalHalfClose":"require"}"#)?;
    let client = settings.compile()?.unwrap();
    let mut first = Some(client_io);

    timeout(Duration::from_secs(3), async {
        let mut stream = client
            .open(&Target::socket(addr), false, || {
                let io = first.take();
                async move {
                    Ok((
                        Box::new(io.expect("unexpected redial")) as Box<dyn crate::backend::Tunnel>,
                        None,
                    ))
                }
            })
            .await?;
        stream.write_all(b"half-close-req").await?;
        stream.shutdown().await?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        assert_eq!(resp, b"half-close-resp");
        Ok::<_, anyhow::Error>(())
    })
    .await??;

    client.reset_connections();
    origin.await??;
    let _ = timeout(Duration::from_secs(2), server).await;

    // 2. `auto`: falls back to legacy SMUX v0/v1 when server closes on v2 preface.
    let auto_settings: Settings =
        serde_json::from_str(r#"{"enabled":true,"logicalHalfClose":"auto"}"#)?;
    let auto_client = auto_settings.compile()?.unwrap();
    let (c1, s1) = tokio::io::duplex(4096);
    let (c2, mut s2) = tokio::io::duplex(8192);
    // First dial: legacy server rejects v2 preface by closing immediately.
    drop(s1);
    let mut dials = vec![Some(c1), Some(c2)].into_iter();
    let target = Target::socket("127.0.0.1:8080".parse()?);
    let mut stream = auto_client
        .open(&target, false, || {
            let io = dials.next().flatten();
            async move {
                Ok((
                    Box::new(io.expect("unexpected dial")) as Box<dyn crate::backend::Tunnel>,
                    None,
                ))
            }
        })
        .await?;

    timeout(Duration::from_secs(2), async {
        let pref = preface(&mut s2).await?;
        assert_eq!(pref.protocol, PROTO_SMUX);
        assert!(!pref.logical_half_close);
        assert!(pref.v2_response.is_none());
        let mut frames = Frames::new(&mut s2, false);
        assert_eq!(frames.next().await?, (OPEN, 3, vec![]));
        let (cmd, sid, payload) = frames.next().await?;
        assert_eq!((cmd, sid), (DATA, 3));
        assert_eq!(request(&mut payload.as_slice()).await?, (0, target));
        s2.write_all(&encode(DATA, 3, b"\0fallback")).await?;
        s2.write_all(&encode(FIN, 3, &[])).await?;
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await?;
        assert_eq!(got, b"fallback");
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn brutal_parse_rate_and_wire_exchange() -> Result<()> {
    assert_eq!(brutal::parse_rate("")?, 0);
    assert_eq!(brutal::parse_rate("100")?, 12_500_000);
    assert_eq!(brutal::parse_rate("100Mbps")?, 12_500_000);
    assert_eq!(brutal::parse_rate("1Gbps")?, 125_000_000);
    assert_eq!(brutal::parse_rate("65536Bps")?, 65_536);
    assert_eq!(brutal::parse_rate("524288bps")?, 65_536);
    assert!(brutal::parse_rate(" 100Mbps").is_err());
    assert!(brutal::parse_rate("100Xbps").is_err());
    assert!(brutal::parse_rate("Mbps").is_err());

    let cfg = BrutalConfig {
        send_bps: 12_500_000,
        recv_bps: 25_000_000,
    };

    // Server with brutal disabled rejects cleanly with diagnostic message.
    let (mut c_io, mut s_io) = tokio::io::duplex(4096);
    let flag = AtomicBool::new(false);
    let srv = tokio::spawn(async move {
        let close = brutal::server_exchange(&mut s_io, 0, None, None, &flag).await?;
        assert!(!close);
        Ok::<_, anyhow::Error>(())
    });
    let err = brutal::client_exchange(&mut c_io, cfg, None)
        .await
        .expect_err("disabled server must reject brutal");
    assert!(err.to_string().contains("not enabled"));
    srv.await??;

    let (mut c_io, mut s_io) = tokio::io::duplex(128);
    s_io.write_all(&[0, 1]).await?;
    s_io.write_all(&cfg.recv_bps.to_be_bytes()).await?;
    assert!(
        brutal::client_exchange(&mut c_io, cfg, None)
            .await
            .unwrap_err()
            .to_string()
            .contains("unavailable")
    );

    // InboundSettings validation for h2muxMaxReadFrameSize
    let valid: InboundSettings = serde_json::from_str(
        r#"{"h2muxMaxReadFrameSize":32768,"brutal-opts":{"enabled":true,"up":"100Mbps","down":"100Mbps"}}"#,
    )?;
    let compiled = valid.compile()?;
    assert_eq!(compiled.h2mux_max_read_frame_size, 32_768);
    assert_eq!(compiled.brutal.unwrap().send_bps, 12_500_000);

    let invalid: InboundSettings = serde_json::from_str(r#"{"h2muxMaxReadFrameSize":1024}"#)?;
    assert!(invalid.compile().is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn multi_slow_client_smux_stress_zero_stall() -> Result<()> {
    let (a, mut b) = tokio::io::duplex(4 * 1024 * 1024);
    let (session, queue) = Session::new();

    // 4 slow streams that never read, plus 4 fast sibling streams.
    let slow_ids = [3u32, 5, 7, 9];
    let fast_ids = [11u32, 13, 15, 17];
    let mut slow_streams = Vec::new();
    for id in slow_ids {
        slow_streams.push(session.open(id, &[0, 0])?);
    }
    let mut fast_streams = Vec::new();
    for id in fast_ids {
        fast_streams.push(session.open(id, &[0, 0])?);
    }

    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });

    let start = tokio::time::Instant::now();

    // Flood all 4 slow streams past their 256 KiB receive windows, interleaved
    // with fast sibling frames.
    for &id in &slow_ids {
        b.write_all(&encode(DATA, id, &[0])).await?;
        for _ in 0..20 {
            b.write_all(&encode(DATA, id, &[0xAA; 16_384])).await?;
        }
    }
    for &id in &fast_ids {
        b.write_all(&encode(DATA, id, b"\0fast-ok")).await?;
    }

    // All fast siblings must complete immediately with zero 125ms stalls!
    for s in &mut fast_streams {
        let mut buf = [0u8; 7];
        timeout(Duration::from_millis(50), s.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"fast-ok");
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "fast siblings stalled for {elapsed:?} (expected < 50ms, zero 125ms stalls)"
    );

    // Slow streams were aborted due to overload.
    for s in &mut slow_streams {
        assert!(s.write_all(b"after-abort").await.is_err());
    }

    drop(b);
    assert!(task.await?.is_err());
    Ok(())
}

#[tokio::test]
async fn smux_and_h2mux_concurrent_tcp_udp_stalled_reader_and_forced_reset_return_to_baseline()
-> Result<()> {
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let tcp_addr = tcp_listener.local_addr()?;
    let tcp_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Origin that floods a stream to exercise stalled-reader backpressure / overflow.
    let flood_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let flood_addr = flood_listener.local_addr()?;
    let flood_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = flood_listener.accept().await {
            tokio::spawn(async move {
                let chunk = vec![0x5Au8; 8 * 1024];
                for _ in 0..4 {
                    if sock.write_all(&chunk).await.is_err() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            });
        }
    });

    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_sock.local_addr()?;
    let udp_server = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    for proto in ["smux", "h2mux"] {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (sr, sw) = tokio::io::split(server_io);
        let mut ctx =
            crate::mux::tests::test_mux_context_addrs(vec![tcp_addr, flood_addr, udp_addr]);
        ctx.peer = "198.51.100.241:41000".parse()?;
        let traffic = ctx.traffic.clone();
        let email = ctx.user.email.clone();
        traffic.user_limiter.set_max_per_user(16);

        let server = tokio::spawn(relay_with_config(
            sr,
            sw,
            ctx,
            None,
            Some(InboundConfig {
                brutal: None,
                h2mux_max_read_frame_size: 32_768,
            }),
            None,
        ));

        let settings: Settings = serde_json::from_str(&format!(
            r#"{{"enabled":true,"protocol":"{proto}","maxConnections":1,"padding":true}}"#
        ))?;
        let client = settings.compile()?.unwrap();
        let mut carrier = Some(client_io);

        timeout(Duration::from_secs(5), async {
            // 1. Open a stalled reader stream targeting the flood origin (never read).
            let mut stalled = client
                .open(&Target::socket(flood_addr), false, || {
                    let io = carrier.take();
                    async move {
                        Ok((
                            Box::new(io.expect("unexpected redial"))
                                as Box<dyn crate::backend::Tunnel>,
                            None,
                        ))
                    }
                })
                .await?;
            stalled.write_all(b"go").await?;

            // 2. Concurrently open healthy TCP + UDP streams on the same carrier.
            let mut tcp1 = client
                .open(&Target::socket(tcp_addr), false, || async {
                    panic!("unexpected redial")
                })
                .await?;
            let mut tcp2 = client
                .open(&Target::socket(tcp_addr), false, || async {
                    panic!("unexpected redial")
                })
                .await?;
            let udp_target = Target::socket(udp_addr);
            let mut udp1 = client
                .open(&udp_target, true, || async { panic!("unexpected redial") })
                .await?;

            tcp1.write_all(b"healthy-tcp-1").await?;
            tcp2.write_all(b"healthy-tcp-2").await?;
            udp1.write_all(&datagram(Some(&udp_target), b"healthy-udp")?)
                .await?;

            let mut buf1 = [0u8; 13];
            let mut buf2 = [0u8; 13];
            tcp1.read_exact(&mut buf1)
                .await
                .with_context(|| format!("{proto}: tcp1 read_exact"))?;
            tcp2.read_exact(&mut buf2)
                .await
                .with_context(|| format!("{proto}: tcp2 read_exact"))?;
            assert_eq!(&buf1, b"healthy-tcp-1");
            assert_eq!(&buf2, b"healthy-tcp-2");

            let got = packet(&mut udp1, None)
                .await
                .with_context(|| format!("{proto}: udp1 packet"))?;
            assert_eq!(&got.data[..], b"healthy-udp");

            // 3. Forced reset tears down both stalled and healthy streams promptly.
            client.reset_connections();
            assert!(tcp1.read_u8().await.is_err());
            assert!(udp1.read_u8().await.is_err());
            drop(stalled);
            drop(tcp1);
            drop(tcp2);
            drop(udp1);
            Ok::<_, anyhow::Error>(())
        })
        .await??;

        let _ = timeout(Duration::from_secs(3), server).await;

        // Post-cycle baseline assertions: online presence and active limiter counts return to zero.
        assert!(
            traffic.online().is_empty(),
            "{proto}: online map must return to zero after forced reset"
        );
        assert_eq!(
            traffic.user_limiter.active_for(&email),
            0,
            "{proto}: user_limiter active count must return to zero"
        );
    }

    tcp_server.abort();
    flood_server.abort();
    udp_server.abort();
    Ok(())
}

#[tokio::test]
async fn h2mux_vision_writes_unpadding_header_before_h2_preface() -> Result<()> {
    for padding in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let echo = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = [0u8; 12];
            sock.read_exact(&mut buf).await?;
            sock.write_all(&buf).await?;
            sock.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });

        let vision_id = Uuid::new_v4();
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server_io);
        let server = tokio::spawn(relay_with_config(
            sr,
            sw,
            test_mux_context(addr),
            Some(vision_id),
            None,
            None,
        ));

        timeout(Duration::from_secs(5), async {
            client_io
                .write_all(&hello_proto(PROTO_H2MUX, padding)?)
                .await?;
            client_io.flush().await?;

            // Mandatory 21-byte Vision end-padding header must precede H2MUX downlink traffic.
            let mut hdr = [0u8; 21];
            client_io.read_exact(&mut hdr).await?;
            assert_eq!(&hdr[..16], vision_id.as_bytes());
            assert_eq!(hdr[16], 1);
            assert_eq!(&hdr[17..21], &[0, 0, 0, 0]);

            let h2_io: Box<dyn crate::backend::Tunnel> = if padding {
                Box::new(PaddedIo::new(client_io))
            } else {
                Box::new(client_io)
            };
            let carrier = h2mux::H2Carrier::connect(h2_io).await?;
            let mut req = vec![0, 0];
            put_socks_target(&mut req, &Target::socket(addr))?;
            let mut stream = carrier.open(&req).await?;
            stream.write_all(b"vision-h2mux").await?;
            let mut reply = [0u8; 12];
            stream.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"vision-h2mux");
            drop(stream);
            carrier.close();
            Ok::<_, anyhow::Error>(())
        })
        .await??;

        echo.await??;
        let _ = timeout(Duration::from_secs(2), server).await;
    }
    Ok(())
}

#[tokio::test]
async fn h2mux_and_smux_v2_preserve_upload_when_origin_closes_first() -> Result<()> {
    let cases = [
        (
            "h2mux",
            r#"{"enabled":true,"protocol":"h2mux","maxConnections":1}"#,
        ),
        (
            "smux-v2",
            r#"{"enabled":true,"protocol":"smux","logicalHalfClose":"require","maxConnections":1}"#,
        ),
    ];

    for (label, cfg) in cases {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (uploaded_tx, uploaded_rx) = tokio::sync::oneshot::channel();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            // Origin closes its write half FIRST before reading the client's upload.
            sock.write_all(b"origin-done").await?;
            sock.shutdown().await?;
            let mut uploaded = Vec::new();
            sock.read_to_end(&mut uploaded).await?;
            let _ = uploaded_tx.send(uploaded);
            Ok::<_, anyhow::Error>(())
        });

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server_io);
        let server = tokio::spawn(relay(sr, sw, test_mux_context(addr), None));

        let settings: Settings = serde_json::from_str(cfg)?;
        let client = settings.compile()?.unwrap();
        let mut carrier = Some(client_io);

        timeout(Duration::from_secs(5), async {
            let mut stream = client
                .open(&Target::socket(addr), false, || {
                    let io = carrier.take();
                    async move {
                        Ok((
                            Box::new(io.expect("unexpected redial"))
                                as Box<dyn crate::backend::Tunnel>,
                            None,
                        ))
                    }
                })
                .await?;

            // Wait for origin's download payload and EOF first.
            let mut down = Vec::new();
            stream.read_to_end(&mut down).await?;
            assert_eq!(down, b"origin-done", "{label}: download mismatch");

            // Client upload must still succeed after origin closed its write side.
            stream
                .write_all(b"client-upload-after-origin-eof")
                .await
                .with_context(|| format!("{label}: upload write failed after origin EOF"))?;
            stream.shutdown().await?;

            let uploaded = uploaded_rx.await?;
            assert_eq!(
                uploaded, b"client-upload-after-origin-eof",
                "{label}: origin did not receive post-EOF client upload"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await??;

        client.reset_connections();
        origin.await??;
        let _ = timeout(Duration::from_secs(2), server).await;
    }
    Ok(())
}

#[tokio::test]
async fn smux_open_during_bulk_backpressure_does_not_crash_carrier() -> Result<()> {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct GatedWriter<W> {
        inner: W,
        gate: Option<tokio::sync::oneshot::Receiver<()>>,
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for GatedWriter<W> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(gate) = &mut self.gate {
                if Pin::new(gate).poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.gate = None;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if let Some(gate) = &mut self.gate {
                if Pin::new(gate).poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.gate = None;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct CountingReader<R> {
        inner: R,
        bytes: Arc<AtomicUsize>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &res {
                let n = buf.filled().len() - before;
                if n > 0 {
                    self.bytes.fetch_add(n, Ordering::SeqCst);
                }
            }
            res
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = tokio::spawn(async move {
        // Stream 3: bulk flood to saturate server Session::output (256 slots * 16 KiB).
        let (mut bulk_sock, _) = listener.accept().await?;
        let bulk_task = tokio::spawn(async move {
            let chunk = vec![0x55u8; 16 * 1024];
            for _ in 0..300 {
                if bulk_sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = bulk_sock.shutdown().await;
        });

        // Stream 7: healthy echo after backpressure clears.
        let (mut echo_sock, _) = listener.accept().await?;
        let mut buf = [0u8; 4];
        echo_sock.read_exact(&mut buf).await?;
        echo_sock.write_all(&buf).await?;
        echo_sock.shutdown().await?;
        let _ = bulk_task.await;
        Ok::<_, anyhow::Error>(())
    });

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let (client_r, mut client_w) = tokio::io::split(client_io);
    let (sr, sw) = tokio::io::split(server_io);
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
    let server_read = Arc::new(AtomicUsize::new(0));
    let server_read_task = Arc::clone(&server_read);

    let (session, queue) = Session::new();
    let run_session = Arc::clone(&session);
    let ctx = Arc::new(test_mux_context(addr));
    let server = tokio::spawn(async move {
        run_session
            .run(
                CountingReader {
                    inner: sr,
                    bytes: server_read_task,
                },
                GatedWriter {
                    inner: sw,
                    gate: Some(gate_rx),
                },
                queue,
                false,
                Some(ctx),
                None,
            )
            .await
    });

    let mut req = vec![0, 0];
    put_socks_target(&mut req, &Target::socket(addr))?;
    let stream3_open = [encode(OPEN, 3, &[]), encode(DATA, 3, &req)].concat();
    client_w.write_all(&stream3_open).await?;

    // Wait until Session::output is 100% saturated while transport writer is paused.
    timeout(Duration::from_secs(3), async {
        while session.output_capacity() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("bulk download should saturate SMUX output queue");

    // Send OPEN(5) while output queue is full — carrier must NOT crash.
    let open5 = encode(OPEN, 5, &[]);
    let expected_read = stream3_open.len() + open5.len();
    client_w.write_all(&open5).await?;
    timeout(Duration::from_secs(2), async {
        while server_read.load(Ordering::SeqCst) < expected_read {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("server should read OPEN(5)");
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !server.is_finished(),
        "SMUX carrier crashed on OPEN during bulk download backpressure"
    );

    // Unblock transport writer and verify FIN(5) arrives and stream 3 drains intact.
    let _ = gate_tx.send(());
    let mut frames = Frames::new(client_r, false);
    let mut saw_fin5 = false;
    let mut stream3_bytes = 0usize;
    timeout(Duration::from_secs(5), async {
        loop {
            let (cmd, id, data) = frames.next().await?;
            match (cmd, id) {
                (FIN, 5) => saw_fin5 = true,
                (DATA, 3) => stream3_bytes += data.len(),
                (FIN, 3) => break,
                _ => {}
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(saw_fin5, "expected rejection FIN for stream 5");
    assert_eq!(stream3_bytes, 1 + 300 * 16 * 1024);

    // Verify carrier remains healthy by opening stream 7 and completing an echo.
    let mut req7 = req.clone();
    req7.extend_from_slice(b"ping");
    client_w
        .write_all(&[encode(OPEN, 7, &[]), encode(DATA, 7, &req7)].concat())
        .await?;
    timeout(Duration::from_secs(3), async {
        let mut resp = Vec::new();
        loop {
            let (cmd, id, data) = frames.next().await?;
            if id == 7 {
                if cmd == DATA {
                    resp.extend_from_slice(&data);
                    if resp.len() >= 5 {
                        break;
                    }
                } else if cmd == FIN {
                    break;
                }
            }
        }
        assert_eq!(resp, b"\0ping");
        Ok::<_, anyhow::Error>(())
    })
    .await??;

    drop(client_w);
    drop(frames);
    origin.await??;
    let _ = timeout(Duration::from_secs(2), server).await;
    Ok(())
}

#[tokio::test]
async fn smux_v2_fin_after_half_close_cancels_fin_and_fails_writes() -> Result<()> {
    let (a, mut b) = tokio::io::duplex(16 * 1024);
    let (session, queue) = Session::new_with_options(true);
    let mut s3 = session.open(3, &[0, 0])?;
    let mut s5 = session.open(5, &[0, 0])?;
    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });

    // Peer delivers data then HALF_CLOSE on stream 3: read reaches EOF while writes stay open.
    b.write_all(&[encode(DATA, 3, b"\0hello"), encode(HALF_CLOSE, 3, &[])].concat())
        .await?;
    let mut got = Vec::new();
    timeout(Duration::from_secs(2), s3.read_to_end(&mut got)).await??;
    assert_eq!(got, b"hello");
    s3.write_all(b"still-open").await?;

    // Peer now sends terminal FIN on stream 3, followed by DATA on stream 5 as a causal barrier.
    b.write_all(&[encode(FIN, 3, &[]), encode(DATA, 5, b"\0sync")].concat())
        .await?;
    let mut sync_buf = [0u8; 4];
    timeout(Duration::from_secs(2), s5.read_exact(&mut sync_buf)).await??;
    assert_eq!(&sync_buf, b"sync");

    // Stream 3 must have observed FIN and reject further writes with BrokenPipe.
    let err = s3
        .write_all(b"after-fin")
        .await
        .expect_err("writes after HALF_CLOSE + FIN must fail with BrokenPipe");
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

    drop(b);
    let _ = timeout(Duration::from_secs(2), task).await;
    Ok(())
}
