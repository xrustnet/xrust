//! `limitFallbackUpload` / `limitFallbackDownload`: the throttle REALITY puts on
//! connections it forwards to its target (XTLS/REALITY `RatelimitedConn`).

use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limit {
    #[serde(default)]
    pub after_bytes: u64,
    #[serde(default)]
    pub bytes_per_sec: u64,
    #[serde(default)]
    pub burst_bytes_per_sec: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    pub upload: Limit,
    pub download: Limit,
}

impl Limits {
    pub fn enabled(&self) -> bool {
        self.upload.bytes_per_sec != 0 || self.download.bytes_per_sec != 0
    }
}

/// Copies until EOF, then closes the destination's write side.
pub async fn copy(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    limit: Limit,
) -> std::io::Result<()> {
    // io.Copy's buffer size, which is what upstream charges the bucket in.
    const CHUNK: usize = 32 * 1024;
    let rate = limit.bytes_per_sec as f64;
    let capacity = limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as f64;
    let (mut free, mut tokens, mut filled) = (limit.after_bytes as i64, capacity, Instant::now());
    let mut dirty = false;
    loop {
        // Acquire a pooled buffer only when data is actually ready, releasing it on Pending
        // and before throttle sleeps so stalled probe floods hold 0 B of idle buffer RAM.
        let (buffer, size) = poll_fn(|cx| {
            let mut buffer = crate::half_close::take_buffer();
            let mut read_buf = ReadBuf::new(&mut buffer[..CHUNK]);
            match Pin::new(&mut *from).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let size = read_buf.filled().len();
                    if size == 0 {
                        crate::half_close::give_buffer(buffer);
                        Poll::Ready(Ok((Vec::new(), 0)))
                    } else {
                        Poll::Ready(Ok((buffer, size)))
                    }
                }
                Poll::Ready(Err(err)) => {
                    crate::half_close::give_buffer(buffer);
                    Poll::Ready(Err(err))
                }
                Poll::Pending => {
                    crate::half_close::give_buffer(buffer);
                    if dirty {
                        match Pin::new(&mut *to).poll_flush(cx) {
                            Poll::Ready(Ok(())) => dirty = false,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => {}
                        }
                    }
                    Poll::Pending
                }
            }
        })
        .await?;
        if size == 0 {
            if dirty {
                to.flush().await?;
            }
            return to.shutdown().await;
        }
        let sleep_dur = if free > 0 {
            // As upstream, the read that crosses the boundary is free as a whole.
            free -= size as i64;
            Duration::ZERO
        } else if rate != 0.0 {
            let now = Instant::now();
            tokens = capacity.min(tokens + (now - filled).as_secs_f64() * rate) - size as f64;
            filled = now;
            if tokens < 0.0 {
                Duration::from_secs_f64(-tokens / rate)
            } else {
                Duration::ZERO
            }
        } else {
            Duration::ZERO
        };
        let write_res = to.write_all(&buffer[..size]).await;
        crate::half_close::give_buffer(buffer);
        write_res?;
        dirty = true;
        if !sleep_dur.is_zero() {
            to.flush().await?;
            dirty = false;
            tokio::time::sleep(sleep_dur).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn seconds(bytes: usize, limit: Limit) -> f64 {
        let input = vec![5; bytes];
        let mut output = Vec::new();
        let start = Instant::now();
        copy(&mut input.as_slice(), &mut output, limit)
            .await
            .unwrap();
        assert_eq!(output, input);
        start.elapsed().as_secs_f64()
    }

    #[tokio::test(start_paused = true)]
    async fn throttles_past_the_free_bytes_and_the_burst() {
        let limit = Limit {
            after_bytes: 65_536,
            bytes_per_sec: 32_768,
            burst_bytes_per_sec: 65_536,
        };
        // 64 KiB free, 64 KiB from the full bucket, 128 KiB at 32 KiB/s.
        let took = seconds(262_144, limit).await;
        assert!((3.9..4.1).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn burst_is_never_below_the_rate_and_zero_rate_is_unlimited() {
        let limit = Limit {
            bytes_per_sec: 32_768,
            ..Limit::default()
        };
        let took = seconds(98_304, limit).await;
        assert!((1.9..2.1).contains(&took), "{took}");
        assert_eq!(seconds(1 << 20, Limit::default()).await, 0.0);
    }

    #[tokio::test]
    async fn copy_flushes_buffered_writer_on_pending_throttle_and_eof() {
        use std::task::Context;

        struct BufferedWriter {
            buf: Vec<u8>,
            flushed: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
            flush_count: usize,
            shutdown_called: bool,
        }

        impl AsyncWrite for BufferedWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.buf.extend_from_slice(data);
                Poll::Ready(Ok(data.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                let this = self.get_mut();
                this.flush_count += 1;
                if !this.buf.is_empty() {
                    let _ = this.flushed.send(std::mem::take(&mut this.buf));
                }
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.shutdown_called = true;
                Poll::Ready(Ok(()))
            }
        }

        // 1. Flush on Pending before source closes (prevents request/response deadlock).
        let (mut src_tx, mut src_rx) = tokio::io::duplex(4096);
        let (flushed_tx, mut flushed_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut writer = BufferedWriter {
            buf: Vec::new(),
            flushed: flushed_tx,
            flush_count: 0,
            shutdown_called: false,
        };
        let task = tokio::spawn(async move {
            copy(&mut src_rx, &mut writer, Limit::default())
                .await
                .unwrap();
            (writer.buf, writer.flush_count, writer.shutdown_called)
        });

        src_tx.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let chunk = tokio::time::timeout(Duration::from_secs(1), flushed_rx.recv())
            .await
            .expect("copy must flush buffered writer when source is Pending")
            .expect("flushed chunk");
        assert_eq!(chunk, b"GET / HTTP/1.1\r\n\r\n");

        // 2. Final bytes written right before EOF are also flushed before shutdown.
        src_tx.write_all(b"tail").await.unwrap();
        drop(src_tx);
        let (leftover, flush_count, shutdown_called) = task.await.unwrap();
        assert!(leftover.is_empty());
        assert!(flush_count >= 2);
        assert!(shutdown_called);
        let tail = flushed_rx.recv().await.expect("tail flushed on EOF");
        assert_eq!(tail, b"tail");

        // 3. Flush before throttle sleep so written bytes do not sit buffered during sleep.
        let (mut src_tx, mut src_rx) = tokio::io::duplex(64 * 1024);
        let (flushed_tx, mut flushed_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut writer = BufferedWriter {
            buf: Vec::new(),
            flushed: flushed_tx,
            flush_count: 0,
            shutdown_called: false,
        };
        let limit = Limit {
            after_bytes: 0,
            bytes_per_sec: 1024,
            burst_bytes_per_sec: 1024,
        };
        let task = tokio::spawn(async move {
            copy(&mut src_rx, &mut writer, limit).await.unwrap();
        });
        src_tx.write_all(&vec![0xAB; 4096]).await.unwrap();
        // Even while copy sleeps ~3s for throttling, the 4096 bytes must already be flushed.
        let chunk = tokio::time::timeout(Duration::from_millis(500), flushed_rx.recv())
            .await
            .expect("copy must flush buffered writer before throttle sleep")
            .expect("flushed throttled chunk");
        assert_eq!(chunk.len(), 4096);
        task.abort();
    }
}
