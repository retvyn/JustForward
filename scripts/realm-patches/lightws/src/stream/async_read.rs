use std::io::Result;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::detail::read_some;
use super::{Guarded, RoleHelper, Stream};

impl<IO, Role> AsyncRead for Stream<IO, Role>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Stream<IO, Role>: Unpin,
    Role: RoleHelper,
{
    /// Async version of `Stream::read`, proactively flushing any queued
    /// automatic `Pong` reply even when the reverse write side is idle.
    #[rustfmt::skip]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let this = self.get_mut();
        if this.has_pending_pong() {
            if let Poll::Ready(Err(e)) = this.poll_flush_pong(cx) {
                return Poll::Ready(Err(e));
            }
        }
        let res = read_some(
            this,
            |io, buf| {
                let mut buf = ReadBuf::new(buf);
                Pin::new(io)
                    .poll_read(cx, &mut buf)
                    .map_ok(|_| buf.filled().len())
            },
            buf.initialize_unfilled(),
        );
        let decoded_bytes = matches!(res, Poll::Ready(Ok(n)) if n > 0);
        if this.has_pending_pong() {
            if let Poll::Ready(Err(e)) = this.poll_flush_pong(cx) {
                if !decoded_bytes {
                    return Poll::Ready(Err(e));
                }
            }
        }
        res.map_ok(|n| buf.advance(n))
    }
}

impl<IO, Role> AsyncRead for Stream<IO, Role, Guarded>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Stream<IO, Role, Guarded>: Unpin,
    Role: RoleHelper,
{
    /// Async version of `Stream::read`.
    /// Continue to read if frame head is not complete, flushing any automatic
    /// `Pong` reply immediately so idle `transport-boost` WebSocket tunnels
    /// answer CDN/proxy `Ping` keepalives without waiting for reverse traffic.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let this = self.get_mut();

        loop {
            if this.has_pending_pong() {
                if let Poll::Ready(Err(e)) = this.poll_flush_pong(cx) {
                    return Poll::Ready(Err(e));
                }
            }
            let res = read_some(
                this,
                |io, buf| {
                    let mut buf = ReadBuf::new(buf);
                    Pin::new(io)
                        .poll_read(cx, &mut buf)
                        .map_ok(|_| buf.filled().len())
                },
                buf.initialize_unfilled(),
            );
            let decoded_bytes = matches!(res, Poll::Ready(Ok(n)) if n > 0);
            if this.has_pending_pong() {
                if let Poll::Ready(Err(e)) = this.poll_flush_pong(cx) {
                    if !decoded_bytes {
                        return Poll::Ready(Err(e));
                    }
                }
            }
            match res {
                Poll::Ready(Ok(0)) if this.is_read_partial_head() || !this.is_read_end() => {
                    continue
                }
                Poll::Ready(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}
