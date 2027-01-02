use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;

type Endpoints = (SocketAddr, SocketAddr);

fn to_v6_pair(source: SocketAddr, destination: SocketAddr) -> (Ipv6Addr, Ipv6Addr) {
    let src_ip = match source {
        SocketAddr::V4(s) => s.ip().to_ipv6_mapped(),
        SocketAddr::V6(s) => *s.ip(),
    };
    let dst_ip = match destination {
        SocketAddr::V4(d) => d.ip().to_ipv6_mapped(),
        SocketAddr::V6(d) => *d.ip(),
    };
    (src_ip, dst_ip)
}

pub fn encode(version: u8, source: SocketAddr, destination: SocketAddr) -> Result<Vec<u8>> {
    ensure!(
        version == 1 || version == 2,
        "unsupported PROXY protocol version"
    );
    let bytes = match (version, source, destination) {
        (1, SocketAddr::V4(src), SocketAddr::V4(dst)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            src.ip(),
            dst.ip(),
            src.port(),
            dst.port()
        )
        .into_bytes(),
        (1, src, dst) => {
            let (src_ip, dst_ip) = to_v6_pair(src, dst);
            format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                src_ip,
                dst_ip,
                src.port(),
                dst.port()
            )
            .into_bytes()
        }
        (2, SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            header.extend_from_slice(&[0x21, 0x11, 0, 12]);
            header.extend_from_slice(&src.ip().octets());
            header.extend_from_slice(&dst.ip().octets());
            header.extend_from_slice(&src.port().to_be_bytes());
            header.extend_from_slice(&dst.port().to_be_bytes());
            header
        }
        (2, src, dst) => {
            let (src_ip, dst_ip) = to_v6_pair(src, dst);
            let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            header.extend_from_slice(&[0x21, 0x21, 0, 36]);
            header.extend_from_slice(&src_ip.octets());
            header.extend_from_slice(&dst_ip.octets());
            header.extend_from_slice(&src.port().to_be_bytes());
            header.extend_from_slice(&dst.port().to_be_bytes());
            header
        }
        _ => unreachable!(),
    };
    Ok(bytes)
}

#[cfg(test)]
mod encode_tests {
    use super::{addresses, encode};
    use std::net::SocketAddr;
    use tokio::io::AsyncReadExt;

    #[test]
    fn proxy_v1_ipv4() {
        let header = encode(
            1,
            "192.0.2.1:1234".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(header, b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n");
    }

    #[test]
    fn proxy_v2_ipv4() {
        let header = encode(
            2,
            "192.0.2.1:1234".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(&header[..16], b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c");
        assert_eq!(
            &header[16..],
            &[192, 0, 2, 1, 198, 51, 100, 2, 4, 210, 1, 187]
        );
    }

    #[tokio::test]
    async fn xray_proxy_protocol_v1_v2_roundtrip_and_errors() {
        let fallback_peer: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let fallback_listener: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let cases: &[(u8, &str, &str, &str, &str)] = &[
            (
                1,
                "198.51.100.7:12345",
                "127.0.0.1:8443",
                "198.51.100.7:12345",
                "127.0.0.1:8443",
            ),
            (
                1,
                "[2001:db8::7]:12345",
                "[::1]:8443",
                "[2001:db8::7]:12345",
                "[::1]:8443",
            ),
            (
                2,
                "198.51.100.7:12345",
                "127.0.0.1:8443",
                "198.51.100.7:12345",
                "127.0.0.1:8443",
            ),
            (
                2,
                "[2001:db8::7]:12345",
                "[::1]:8443",
                "[2001:db8::7]:12345",
                "[::1]:8443",
            ),
            // Mismatched families map IPv4 to IPv4-mapped IPv6 (`::ffff:a.b.c.d`) preserving client IP.
            (
                1,
                "198.51.100.7:12345",
                "[::1]:8443",
                "[::ffff:198.51.100.7]:12345",
                "[::1]:8443",
            ),
            (
                2,
                "[2001:db8::7]:12345",
                "127.0.0.1:8443",
                "[2001:db8::7]:12345",
                "[::ffff:127.0.0.1]:8443",
            ),
        ];
        for (ver, src, dst, want_src, want_dst) in cases {
            let mut wire = encode(*ver, src.parse().unwrap(), dst.parse().unwrap()).unwrap();
            wire.extend_from_slice(b"application payload");
            let mut cursor = wire.as_slice();
            let (got_src, got_dst) = addresses(&mut cursor, fallback_peer, fallback_listener)
                .await
                .unwrap();
            assert_eq!(got_src, want_src.parse::<SocketAddr>().unwrap());
            assert_eq!(got_dst, want_dst.parse::<SocketAddr>().unwrap());
            let mut rest = String::new();
            cursor.read_to_string(&mut rest).await.unwrap();
            assert_eq!(rest, "application payload");
        }
        assert!(encode(3, fallback_peer, fallback_listener).is_err());
        let mut bad: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
        assert!(
            addresses(&mut bad, fallback_peer, fallback_listener)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn addresses_tcp_handles_v1_v2_fragmentation_and_preserves_payload() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let fallback_peer: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let fallback_listener: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Standard v1 & v2 cases in one write (including trailing payload).
        let cases: &[(u8, &str, &str, &str, &str)] = &[
            (
                1,
                "198.51.100.7:12345",
                "127.0.0.1:8443",
                "198.51.100.7:12345",
                "127.0.0.1:8443",
            ),
            (
                1,
                "[2001:db8::7]:12345",
                "[::1]:8443",
                "[2001:db8::7]:12345",
                "[::1]:8443",
            ),
            (
                1,
                "198.51.100.7:12345",
                "[::1]:8443",
                "[::ffff:198.51.100.7]:12345",
                "[::1]:8443",
            ),
            (
                2,
                "198.51.100.7:12345",
                "127.0.0.1:8443",
                "198.51.100.7:12345",
                "127.0.0.1:8443",
            ),
            (
                2,
                "[2001:db8::7]:12345",
                "[::1]:8443",
                "[2001:db8::7]:12345",
                "[::1]:8443",
            ),
            (
                2,
                "[2001:db8::7]:12345",
                "127.0.0.1:8443",
                "[2001:db8::7]:12345",
                "[::ffff:127.0.0.1]:8443",
            ),
        ];
        for (ver, src, dst, want_src, want_dst) in cases {
            let mut wire = encode(*ver, src.parse().unwrap(), dst.parse().unwrap()).unwrap();
            wire.extend_from_slice(b"\x16\x03\x01tls-client-hello");
            let (mut client, (mut server, _)) =
                tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            let (got_src, got_dst) =
                super::addresses_tcp(&mut server, fallback_peer, fallback_listener)
                    .await
                    .unwrap();
            assert_eq!(got_src, want_src.parse::<SocketAddr>().unwrap());
            assert_eq!(got_dst, want_dst.parse::<SocketAddr>().unwrap());
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"\x16\x03\x01tls-client-hello");
        }

        // Fragmented v1 header across 3 TCP segments, splitting `\r` and `\n`.
        {
            let (mut client, (mut server, _)) =
                tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
            let sender = tokio::spawn(async move {
                client.write_all(b"PROXY TCP4 203.0.113.9").await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                client
                    .write_all(b" 198.51.100.2 54321 443\r")
                    .await
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                client.write_all(b"\nhello-after-v1").await.unwrap();
                client.shutdown().await.unwrap();
            });
            let (got_src, got_dst) =
                super::addresses_tcp(&mut server, fallback_peer, fallback_listener)
                    .await
                    .unwrap();
            assert_eq!(got_src, "203.0.113.9:54321".parse::<SocketAddr>().unwrap());
            assert_eq!(got_dst, "198.51.100.2:443".parse::<SocketAddr>().unwrap());
            let mut rest = String::new();
            server.read_to_string(&mut rest).await.unwrap();
            assert_eq!(rest, "hello-after-v1");
            sender.await.unwrap();
        }

        // Oversized v2 header (> 107 bytes total due to TLVs) falls back to full read cleanly.
        {
            let mut wire = encode(
                2,
                "198.51.100.42:40000".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            )
            .unwrap();
            // Append 120 bytes of dummy TLV padding and update v2 payload length (12 + 120 = 132).
            let tlv_len: u16 = 12 + 120;
            wire[14..16].copy_from_slice(&tlv_len.to_be_bytes());
            wire.extend(std::iter::repeat_n(0xAB_u8, 120));
            wire.extend_from_slice(b"after-large-v2");
            let (mut client, (mut server, _)) =
                tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            let (got_src, got_dst) =
                super::addresses_tcp(&mut server, fallback_peer, fallback_listener)
                    .await
                    .unwrap();
            assert_eq!(
                got_src,
                "198.51.100.42:40000".parse::<SocketAddr>().unwrap()
            );
            assert_eq!(got_dst, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
            let mut rest = String::new();
            server.read_to_string(&mut rest).await.unwrap();
            assert_eq!(rest, "after-large-v2");
        }

        // Overlong v1 header (> 107 bytes without LF) is rejected.
        {
            let (mut client, (mut server, _)) =
                tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
            let mut long = vec![b'P'];
            long.extend(std::iter::repeat_n(b'A', 120));
            client.write_all(&long).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(
                super::addresses_tcp(&mut server, fallback_peer, fallback_listener)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn proxy_v2_accepts_af_unix_stream_and_dgram() {
        let fallback_peer: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let fallback_listener: SocketAddr = "127.0.0.1:2222".parse().unwrap();

        for fam_proto in [0x31u8, 0x32u8] {
            let mut wire = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            wire.push(0x21); // v2 + PROXY
            wire.push(fam_proto); // AF_UNIX + STREAM / DGRAM
            wire.extend_from_slice(&216u16.to_be_bytes());
            wire.extend(std::iter::repeat_n(0u8, 216));
            wire.extend_from_slice(b"after-unix");
            let mut cursor = wire.as_slice();
            let (got_src, got_dst) = addresses(&mut cursor, fallback_peer, fallback_listener)
                .await
                .unwrap();
            assert_eq!(got_src, fallback_peer);
            assert_eq!(got_dst, fallback_listener);
            let mut rest = String::new();
            cursor.read_to_string(&mut rest).await.unwrap();
            assert_eq!(rest, "after-unix");

            // Truncated AF_UNIX (< 216 bytes) must be rejected.
            let mut short = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            short.push(0x21);
            short.push(fam_proto);
            short.extend_from_slice(&215u16.to_be_bytes());
            short.extend(std::iter::repeat_n(0u8, 215));
            let mut short_cursor = short.as_slice();
            assert!(
                addresses(&mut short_cursor, fallback_peer, fallback_listener)
                    .await
                    .is_err()
            );
        }
    }
}

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Fast-path PROXY protocol parser for [`TcpStream`] using `MSG_PEEK` + exact
/// consumption (2 syscalls total for both v1 and standard v2, zero heap
/// allocations, and zero over-read into the following TLS/VLESS payload).
#[allow(dead_code)]
pub async fn addresses_tcp(
    socket: &mut TcpStream,
    peer: SocketAddr,
    listener: SocketAddr,
) -> Result<Endpoints> {
    let endpoints = (peer, listener);
    let mut buf = [0u8; 107];
    let n = socket.peek(&mut buf).await?;
    if n == 0 {
        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
    }
    match buf[0] {
        b'P' => read_v1_tcp(socket, &mut buf, n, endpoints).await,
        b'\r' => read_v2_tcp(socket, &mut buf, n, endpoints).await,
        _ => bail!("missing PROXY protocol header"),
    }
}

async fn read_v1_tcp(
    socket: &mut TcpStream,
    buf: &mut [u8; 107],
    mut peeked: usize,
    endpoints: Endpoints,
) -> Result<Endpoints> {
    let mut pos = 0usize;
    loop {
        if let Some(rel_lf) = buf[pos..pos + peeked].iter().position(|&b| b == b'\n') {
            let lf = pos + rel_lf;
            let to_consume = rel_lf + 1;
            socket.read_exact(&mut buf[pos..pos + to_consume]).await?;
            ensure!(
                lf >= 1 && buf[lf - 1] == b'\r',
                "invalid PROXY v1 line ending"
            );
            return parse_v1(std::str::from_utf8(&buf[..lf - 1])?, endpoints);
        }
        // No LF in the peeked chunk; all peeked bytes belong to the v1 header.
        if pos + peeked >= buf.len() {
            bail!("PROXY v1 header exceeds 107 bytes");
        }
        // Consume the partial header bytes so the next `peek()` blocks until more
        // TCP data arrives instead of spinning on already-buffered bytes.
        socket.read_exact(&mut buf[pos..pos + peeked]).await?;
        pos += peeked;
        peeked = socket.peek(&mut buf[pos..]).await?;
        if peeked == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
    }
}

async fn read_v2_tcp(
    socket: &mut TcpStream,
    buf: &mut [u8; 107],
    peeked: usize,
    endpoints: Endpoints,
) -> Result<Endpoints> {
    if peeked >= 16 {
        ensure!(
            &buf[..12] == V2_SIGNATURE && buf[12] >> 4 == 2,
            "invalid PROXY v2 header"
        );
        let length = usize::from(port(&buf[14..]));
        let total = 16 + length;
        if total <= buf.len() {
            socket.read_exact(&mut buf[..total]).await?;
            let header: [u8; 16] = buf[..16].try_into().expect("16-byte header");
            return parse_v2_payload(&header, &buf[16..total], endpoints);
        }
    }
    let mut header = [0u8; 16];
    socket.read_exact(&mut header).await?;
    ensure!(
        &header[..12] == V2_SIGNATURE && header[12] >> 4 == 2,
        "invalid PROXY v2 header"
    );
    read_v2_body(socket, &header, endpoints).await
}

pub async fn addresses(
    stream: &mut (impl AsyncRead + Unpin),
    peer: SocketAddr,
    listener: SocketAddr,
) -> Result<Endpoints> {
    let endpoints = (peer, listener);
    match stream.read_u8().await? {
        b'P' => read_v1(stream, endpoints).await,
        b'\r' => read_v2(stream, endpoints).await,
        _ => bail!("missing PROXY protocol header"),
    }
}

async fn read_v1(stream: &mut (impl AsyncRead + Unpin), endpoints: Endpoints) -> Result<Endpoints> {
    // Read exactly through CRLF so TLS can continue directly on the socket.
    let mut line = [0; 107];
    line[0] = b'P';
    for end in 1..line.len() {
        line[end] = stream.read_u8().await?;
        if line[end] == b'\n' {
            ensure!(line[end - 1] == b'\r', "invalid PROXY v1 line ending");
            return parse_v1(std::str::from_utf8(&line[..end - 1])?, endpoints);
        }
    }
    bail!("PROXY v1 header exceeds 107 bytes");
}

fn parse_v1(line: &str, endpoints: Endpoints) -> Result<Endpoints> {
    let mut parts = line.split(' ');
    ensure!(parts.next() == Some("PROXY"), "invalid PROXY v1 header");
    match parts.next() {
        Some("UNKNOWN") => Ok(endpoints),
        Some("TCP4") => {
            let (Some(source), Some(destination), Some(source_port), Some(destination_port), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                bail!("invalid PROXY v1 header");
            };
            Ok((
                (source.parse::<Ipv4Addr>()?, source_port.parse::<u16>()?).into(),
                (
                    destination.parse::<Ipv4Addr>()?,
                    destination_port.parse::<u16>()?,
                )
                    .into(),
            ))
        }
        Some("TCP6") => {
            let (Some(source), Some(destination), Some(source_port), Some(destination_port), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                bail!("invalid PROXY v1 header");
            };
            Ok((
                (source.parse::<Ipv6Addr>()?, source_port.parse::<u16>()?).into(),
                (
                    destination.parse::<Ipv6Addr>()?,
                    destination_port.parse::<u16>()?,
                )
                    .into(),
            ))
        }
        _ => bail!("invalid PROXY v1 header"),
    }
}

async fn read_v2(stream: &mut (impl AsyncRead + Unpin), endpoints: Endpoints) -> Result<Endpoints> {
    let mut header = [0; 16];
    header[0] = b'\r';
    stream.read_exact(&mut header[1..]).await?;
    ensure!(
        &header[..12] == V2_SIGNATURE && header[12] >> 4 == 2,
        "invalid PROXY v2 header"
    );
    read_v2_body(stream, &header, endpoints).await
}

async fn read_v2_body(
    stream: &mut (impl AsyncRead + Unpin),
    header: &[u8; 16],
    endpoints: Endpoints,
) -> Result<Endpoints> {
    let length = usize::from(port(&header[14..]));
    let mut stack_payload = [0u8; 64];
    let mut heap_payload;
    let payload: &[u8] = if length <= stack_payload.len() {
        stream.read_exact(&mut stack_payload[..length]).await?;
        &stack_payload[..length]
    } else {
        heap_payload = vec![0u8; length];
        stream.read_exact(&mut heap_payload).await?;
        &heap_payload
    };
    parse_v2_payload(header, payload, endpoints)
}

fn parse_v2_payload(header: &[u8; 16], payload: &[u8], endpoints: Endpoints) -> Result<Endpoints> {
    let length = payload.len();
    match (header[12] & 0x0f, header[13]) {
        (0, _) | (1, 0) => Ok(endpoints),
        (1, 0x31 | 0x32) if length >= 216 => Ok(endpoints),
        (1, 0x11) if length >= 12 => Ok((
            (
                Ipv4Addr::from(<[u8; 4]>::try_from(&payload[..4])?),
                port(&payload[8..]),
            )
                .into(),
            (
                Ipv4Addr::from(<[u8; 4]>::try_from(&payload[4..8])?),
                port(&payload[10..]),
            )
                .into(),
        )),
        (1, 0x21) if length >= 36 => Ok((
            (
                Ipv6Addr::from(<[u8; 16]>::try_from(&payload[..16])?),
                port(&payload[32..]),
            )
                .into(),
            (
                Ipv6Addr::from(<[u8; 16]>::try_from(&payload[16..32])?),
                port(&payload[34..]),
            )
                .into(),
        )),
        _ => bail!("unsupported PROXY v2 command or address family"),
    }
}

fn port(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}
