use std::future::Future;
use std::io::Result;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
#[cfg(not(feature = "brutal-shutdown"))]
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(not(feature = "brutal-shutdown"))]
use tokio::time::{Instant, Sleep};

use super::{AsyncIOBuf, CopyBuffer};

/// Idle drain timeout applied to the remaining open direction AFTER the opposite
/// direction has cleanly reached EOF and shut down its write side. Resets on any
/// forward progress so actively streaming half-closed connections (SSH, HTTP/1.0,
/// git, curl, rsync) never drop while leaking silent half-open sockets still close.
#[cfg(not(feature = "brutal-shutdown"))]
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

enum TransferState<B, SR, SW> {
    Running(CopyBuffer<B, SR, SW>),
    ShuttingDown(u64),
    Done(u64),
}

impl<B, SR, SW> TransferState<B, SR, SW> {
    #[cfg(not(feature = "brutal-shutdown"))]
    fn progress(&self) -> (u8, u64, usize, usize) {
        match self {
            TransferState::Running(buf) => (0, buf.amt, buf.pos, buf.cap),
            TransferState::ShuttingDown(amt) => (1, *amt, 0, 0),
            TransferState::Done(amt) => (2, *amt, 0, 0),
        }
    }

    #[cfg(not(feature = "brutal-shutdown"))]
    fn bytes_transferred(&self) -> u64 {
        match self {
            TransferState::Running(buf) => buf.amt,
            TransferState::ShuttingDown(amt) | TransferState::Done(amt) => *amt,
        }
    }
}

fn transfer<B, SL, SR>(
    cx: &mut Context<'_>,
    state: &mut TransferState<B, SL, SR>,
    r: &mut SL,
    w: &mut SR,
) -> Poll<Result<u64>>
where
    B: Unpin,
    SL: AsyncRead + AsyncWrite + Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SL, SR>: AsyncIOBuf<StreamR = SL, StreamW = SR>,
{
    loop {
        match state {
            TransferState::Running(buf) => {
                let count = ready!(buf.poll_copy(cx, r, w))?;

                *state = TransferState::ShuttingDown(count);
            }
            TransferState::ShuttingDown(count) => {
                ready!(Pin::new(&mut *w).poll_shutdown(cx))?;

                *state = TransferState::Done(*count);
            }
            TransferState::Done(count) => return Poll::Ready(Ok(*count)),
        }
    }
}

struct BidiCopy<'a, B, SL, SR>
where
    B: Unpin,
    SL: AsyncRead + AsyncWrite + Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SL, SR>: AsyncIOBuf<StreamR = SL, StreamW = SR>,
    CopyBuffer<B, SR, SL>: AsyncIOBuf<StreamR = SR, StreamW = SL>,
{
    a: &'a mut SL,
    b: &'a mut SR,
    a_to_b: TransferState<B, SL, SR>,
    b_to_a: TransferState<B, SR, SL>,
    #[cfg(not(feature = "brutal-shutdown"))]
    half_close_idle: Option<Pin<Box<Sleep>>>,
    #[cfg(not(feature = "brutal-shutdown"))]
    last_progress: (u8, u64, usize, usize),
    #[cfg(not(feature = "brutal-shutdown"))]
    had_progress: bool,
    #[cfg(not(feature = "brutal-shutdown"))]
    idle_timeout: Duration,
}

impl<'a, B, SL, SR> Future for BidiCopy<'a, B, SL, SR>
where
    B: Unpin,
    SL: AsyncRead + AsyncWrite + Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SL, SR>: AsyncIOBuf<StreamR = SL, StreamW = SR>,
    CopyBuffer<B, SR, SL>: AsyncIOBuf<StreamR = SR, StreamW = SL>,
{
    type Output = Result<(u64, u64)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        #[cfg(not(feature = "brutal-shutdown"))]
        let BidiCopy {
            a,
            b,
            a_to_b,
            b_to_a,
            half_close_idle,
            last_progress,
            had_progress,
            idle_timeout,
        } = self.get_mut();

        #[cfg(feature = "brutal-shutdown")]
        let BidiCopy { a, b, a_to_b, b_to_a } = self.get_mut();

        let ab = transfer(cx, a_to_b, a, b)?;
        let ba = transfer(cx, b_to_a, b, a)?;

        // Graceful half-close with resetting idle drain timer on the remaining side.
        #[cfg(not(feature = "brutal-shutdown"))]
        {
            match (ab, ba) {
                (Poll::Ready(x), Poll::Ready(y)) => Poll::Ready(Ok((x, y))),
                (Poll::Pending, Poll::Pending) => Poll::Pending,
                (Poll::Ready(x), Poll::Pending) => {
                    let cur = b_to_a.progress();
                    match half_close_idle {
                        None => {
                            *last_progress = cur;
                            *had_progress = false;
                            let mut timer = Box::pin(tokio::time::sleep(*idle_timeout));
                            if timer.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(Ok((x, b_to_a.bytes_transferred())));
                            }
                            *half_close_idle = Some(timer);
                            Poll::Pending
                        }
                        Some(timer) => {
                            if cur != *last_progress {
                                *last_progress = cur;
                                *had_progress = true;
                            }
                            if timer.as_mut().poll(cx).is_ready() {
                                if *had_progress && !idle_timeout.is_zero() {
                                    *had_progress = false;
                                    timer.as_mut().reset(Instant::now() + *idle_timeout);
                                    if timer.as_mut().poll(cx).is_ready() {
                                        return Poll::Ready(Ok((x, b_to_a.bytes_transferred())));
                                    }
                                    Poll::Pending
                                } else {
                                    Poll::Ready(Ok((x, b_to_a.bytes_transferred())))
                                }
                            } else {
                                Poll::Pending
                            }
                        }
                    }
                }
                (Poll::Pending, Poll::Ready(y)) => {
                    let cur = a_to_b.progress();
                    match half_close_idle {
                        None => {
                            *last_progress = cur;
                            *had_progress = false;
                            let mut timer = Box::pin(tokio::time::sleep(*idle_timeout));
                            if timer.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(Ok((a_to_b.bytes_transferred(), y)));
                            }
                            *half_close_idle = Some(timer);
                            Poll::Pending
                        }
                        Some(timer) => {
                            if cur != *last_progress {
                                *last_progress = cur;
                                *had_progress = true;
                            }
                            if timer.as_mut().poll(cx).is_ready() {
                                if *had_progress && !idle_timeout.is_zero() {
                                    *had_progress = false;
                                    timer.as_mut().reset(Instant::now() + *idle_timeout);
                                    if timer.as_mut().poll(cx).is_ready() {
                                        return Poll::Ready(Ok((a_to_b.bytes_transferred(), y)));
                                    }
                                    Poll::Pending
                                } else {
                                    Poll::Ready(Ok((a_to_b.bytes_transferred(), y)))
                                }
                            } else {
                                Poll::Pending
                            }
                        }
                    }
                }
            }
        }

        // brutal shutdown (opt-in feature only)
        #[cfg(feature = "brutal-shutdown")]
        {
            match (ab, ba) {
                (Poll::Ready(a), Poll::Ready(b)) => Poll::Ready(Ok((a, b))),
                (Poll::Pending, Poll::Ready(b)) => Poll::Ready(Ok((0, b))),
                (Poll::Ready(a), Poll::Pending) => Poll::Ready(Ok((a, 0))),
                _ => Poll::Pending,
            }
        }
    }
}

/// Copy data bidirectionally between two streams with provided buffer.
pub async fn bidi_copy_buf<B, SR, SW>(
    a: &mut SR,
    b: &mut SW,
    a_to_b_buf: CopyBuffer<B, SR, SW>,
    b_to_a_buf: CopyBuffer<B, SW, SR>,
) -> Result<(u64, u64)>
where
    B: Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    SW: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SR, SW>: AsyncIOBuf<StreamR = SR, StreamW = SW>,
    CopyBuffer<B, SW, SR>: AsyncIOBuf<StreamR = SW, StreamW = SR>,
{
    let a_to_b = TransferState::Running(a_to_b_buf);
    let b_to_a = TransferState::Running(b_to_a_buf);

    BidiCopy {
        a,
        b,
        a_to_b,
        b_to_a,
        #[cfg(not(feature = "brutal-shutdown"))]
        half_close_idle: None,
        #[cfg(not(feature = "brutal-shutdown"))]
        last_progress: (0, 0, 0, 0),
        #[cfg(not(feature = "brutal-shutdown"))]
        had_progress: false,
        #[cfg(not(feature = "brutal-shutdown"))]
        idle_timeout: HALF_CLOSE_IDLE_TIMEOUT,
    }
    .await
}

#[cfg(all(test, not(feature = "brutal-shutdown")))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn graceful_half_close_preserves_active_stream_beyond_idle_timeout() {
        let (mut cli, mut left) = duplex(1024);
        let (mut right, mut srv) = duplex(1024);

        let relay = tokio::spawn(async move {
            let a_to_b = TransferState::Running(CopyBuffer::new(vec![0u8; 256]));
            let b_to_a = TransferState::Running(CopyBuffer::new(vec![0u8; 256]));
            BidiCopy {
                a: &mut left,
                b: &mut right,
                a_to_b,
                b_to_a,
                half_close_idle: None,
                last_progress: (0, 0, 0, 0),
                had_progress: false,
                idle_timeout: Duration::from_millis(60),
            }
            .await
            .unwrap()
        });

        let srv_task = tokio::spawn(async move {
            let mut req = Vec::new();
            srv.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"GET /slow");
            // Stream 5 chunks spaced 25ms apart (125ms > 2x 60ms idle_timeout).
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(25)).await;
                srv.write_all(b"DATA").await.unwrap();
            }
            srv.shutdown().await.unwrap();
        });

        cli.write_all(b"GET /slow").await.unwrap();
        cli.shutdown().await.unwrap();

        let mut resp = Vec::new();
        cli.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"DATADATADATADATADATA");
        srv_task.await.unwrap();
        let (ab, ba) = relay.await.unwrap();
        assert_eq!(ab, 9);
        assert_eq!(ba, 20);
    }

    #[tokio::test]
    async fn graceful_half_close_cleans_up_stalled_peer_after_idle_timeout() {
        let (mut cli, mut left) = duplex(1024);
        let (mut right, mut srv) = duplex(1024);

        let relay = tokio::spawn(async move {
            let a_to_b = TransferState::Running(CopyBuffer::new(vec![0u8; 256]));
            let b_to_a = TransferState::Running(CopyBuffer::new(vec![0u8; 256]));
            BidiCopy {
                a: &mut left,
                b: &mut right,
                a_to_b,
                b_to_a,
                half_close_idle: None,
                last_progress: (0, 0, 0, 0),
                had_progress: false,
                idle_timeout: Duration::from_millis(50),
            }
            .await
            .unwrap()
        });

        cli.write_all(b"hi").await.unwrap();
        cli.shutdown().await.unwrap();

        let mut buf = [0u8; 8];
        let n = srv.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hi");
        // Keep `srv` open and silent without closing; relay must still finish after idle_timeout.
        let (ab, ba) = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("half-closed silent connection leaked")
            .unwrap();
        assert_eq!(ab, 2);
        assert_eq!(ba, 0);
        drop(srv);
    }

    #[cfg(unix)]
    fn count_open_fds() -> usize {
        for dir in ["/proc/self/fd", "/dev/fd"] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                return entries.count();
            }
        }
        0
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stress_200_concurrent_tcp_streams_zero_fd_leak() {
        use tokio::net::{TcpListener, TcpStream};

        let _pipe_pool_guard = crate::pool::lock_pipe_pool_test().await;

        let streams = 200usize;
        let payload_len = 16 * 1024;
        let payload: std::sync::Arc<Vec<u8>> =
            std::sync::Arc::new((0..payload_len).map(|i| (i % 251) as u8).collect());

        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let front_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_lis.local_addr().unwrap();

        let fd_before = count_open_fds();
        let start = std::time::Instant::now();

        let backend_accept = tokio::spawn(async move {
            let mut tasks = Vec::with_capacity(streams);
            for _ in 0..streams {
                let (mut s, _) = backend_lis.accept().await.unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; payload_len];
                    s.read_exact(&mut buf).await.unwrap();
                    s.write_all(&buf).await.unwrap();
                    s.shutdown().await.unwrap();
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        });

        let relay_accept = tokio::spawn(async move {
            let mut tasks = Vec::with_capacity(streams);
            for _ in 0..streams {
                let (mut a, _) = front_lis.accept().await.unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut b = TcpStream::connect(backend_addr).await.unwrap();
                    #[cfg(target_os = "linux")]
                    let res = crate::bidi_zero_copy(&mut a, &mut b).await.unwrap();
                    #[cfg(not(target_os = "linux"))]
                    let res = crate::bidi_copy(&mut a, &mut b).await.unwrap();
                    res
                }));
            }
            for t in tasks {
                let (ab, ba) = t.await.unwrap();
                assert_eq!(ab as usize, payload_len);
                assert_eq!(ba as usize, payload_len);
            }
        });

        // Establish all 200 connections sequentially first so we never overflow macOS's
        // default listen(128) SYN backlog, then drive all 200 streams concurrently.
        let mut connected = Vec::with_capacity(streams);
        for _ in 0..streams {
            connected.push(TcpStream::connect(front_addr).await.unwrap());
        }
        let mut clients = Vec::with_capacity(streams);
        for mut cli in connected {
            let payload = std::sync::Arc::clone(&payload);
            clients.push(tokio::spawn(async move {
                cli.write_all(&payload).await.unwrap();
                cli.shutdown().await.unwrap();
                let mut got = vec![0u8; payload_len];
                cli.read_exact(&mut got).await.unwrap();
                assert_eq!(got, *payload);
            }));
        }

        for c in clients {
            c.await.unwrap();
        }
        relay_accept.await.unwrap();
        backend_accept.await.unwrap();

        let elapsed = start.elapsed();
        // Allow brief socket close reclamation before sampling FD table.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let fd_after = count_open_fds();
        let total_bytes = (streams * payload_len * 2) as f64;
        let mb_per_sec = (total_bytes / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(1e-9);
        eprintln!(
            "[bench] realm_io {} concurrent TCP streams ({} KiB bidir): {:.1} ms ({:.1} MB/s), fds before={} after={}",
            streams,
            payload_len / 1024,
            elapsed.as_secs_f64() * 1000.0,
            mb_per_sec,
            fd_before,
            fd_after
        );
        // On Linux, pooled idle pipes (bounded by shard pool <= 256) may stay cached;
        // on non-Linux no extra pipes exist so delta must be <= 4.
        #[cfg(not(target_os = "linux"))]
        assert!(
            fd_after <= fd_before + 4,
            "FD leak detected after {} concurrent streams: before={} after={}",
            streams,
            fd_before,
            fd_after
        );
    }
}
