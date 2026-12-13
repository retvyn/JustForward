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
    r: &mut <CopyBuffer<B, SL, SR> as AsyncIOBuf>::StreamR,
    w: &mut <CopyBuffer<B, SL, SR> as AsyncIOBuf>::StreamW,
) -> Poll<Result<u64>>
where
    B: Unpin,
    SL: AsyncRead + AsyncWrite + Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SL, SR>: AsyncIOBuf,
    CopyBuffer<B, SR, SL>: AsyncIOBuf,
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

fn transfer2<B, SL, SR>(
    cx: &mut Context<'_>,
    state: &mut TransferState<B, SR, SL>, // reverse
    r: &mut <CopyBuffer<B, SL, SR> as AsyncIOBuf>::StreamW,
    w: &mut <CopyBuffer<B, SL, SR> as AsyncIOBuf>::StreamR,
) -> Poll<Result<u64>>
where
    B: Unpin,
    SL: AsyncRead + AsyncWrite + Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SL, SR>: AsyncIOBuf,
    CopyBuffer<B, SR, SL>: AsyncIOBuf,
{
    // type equality constraints will save this (one day)!
    let r: &mut <CopyBuffer<B, SR, SL> as AsyncIOBuf>::StreamR = unsafe { std::mem::transmute(r) };
    let w: &mut <CopyBuffer<B, SR, SL> as AsyncIOBuf>::StreamW = unsafe { std::mem::transmute(w) };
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
    CopyBuffer<B, SL, SR>: AsyncIOBuf,
    CopyBuffer<B, SR, SL>: AsyncIOBuf,
{
    a: &'a mut <CopyBuffer<B, SL, SR> as AsyncIOBuf>::StreamR,
    b: &'a mut <CopyBuffer<B, SL, SR> as AsyncIOBuf>::StreamW,
    a_to_b: TransferState<B, SL, SR>,
    b_to_a: TransferState<B, SR, SL>,
    #[cfg(not(feature = "brutal-shutdown"))]
    half_close_idle: Option<Pin<Box<Sleep>>>,
    #[cfg(not(feature = "brutal-shutdown"))]
    last_progress: (u8, u64, usize, usize),
    #[cfg(not(feature = "brutal-shutdown"))]
    idle_timeout: Duration,
}

impl<'a, B, SL, SR> Future for BidiCopy<'a, B, SL, SR>
where
    B: Unpin,
    SL: AsyncRead + AsyncWrite + Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SL, SR>: AsyncIOBuf,
    CopyBuffer<B, SR, SL>: AsyncIOBuf,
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
            idle_timeout,
        } = self.get_mut();

        #[cfg(feature = "brutal-shutdown")]
        let BidiCopy { a, b, a_to_b, b_to_a } = self.get_mut();

        let ab = transfer(cx, a_to_b, a, b)?;
        let ba = transfer2::<B, SL, SR>(cx, b_to_a, b, a)?;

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
                                timer.as_mut().reset(Instant::now() + *idle_timeout);
                            }
                            if timer.as_mut().poll(cx).is_ready() {
                                Poll::Ready(Ok((x, b_to_a.bytes_transferred())))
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
                                timer.as_mut().reset(Instant::now() + *idle_timeout);
                            }
                            if timer.as_mut().poll(cx).is_ready() {
                                Poll::Ready(Ok((a_to_b.bytes_transferred(), y)))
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
    a: &mut <CopyBuffer<B, SR, SW> as AsyncIOBuf>::StreamR,
    b: &mut <CopyBuffer<B, SR, SW> as AsyncIOBuf>::StreamW,
    a_to_b_buf: CopyBuffer<B, SR, SW>,
    b_to_a_buf: CopyBuffer<B, SW, SR>,
) -> Result<(u64, u64)>
where
    B: Unpin,
    SR: AsyncRead + AsyncWrite + Unpin,
    SW: AsyncRead + AsyncWrite + Unpin,
    CopyBuffer<B, SR, SW>: AsyncIOBuf,
    CopyBuffer<B, SW, SR>: AsyncIOBuf,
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
}
