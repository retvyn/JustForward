use std::io::Result;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::AsyncWrite;

use super::detail::{flush_pending_pong, write_some};
use super::{Guarded, RoleHelper, Stream};

impl<IO, Role, Guard> Stream<IO, Role, Guard>
where
    IO: AsyncWrite + Unpin,
    Role: RoleHelper,
{
    /// Flush any pending automatic `Pong` reply frame when at a clean write-frame boundary.
    pub fn poll_flush_pong(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        ready!(flush_pending_pong(self, |io, iovec| Pin::new(io).poll_write(cx, &iovec[0])))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
}

impl<IO, Role> AsyncWrite for Stream<IO, Role>
where
    IO: AsyncWrite + Unpin,
    Stream<IO, Role>: Unpin,
    Role: RoleHelper,
{
    #[rustfmt::skip]
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        let this = self.get_mut();
        let is_vectored = this.io.is_write_vectored();
        write_some(
            this,
            |io, iovec| {
                if iovec.len() == 1 {
                    Pin::new(io).poll_write(cx, &iovec[0])
                } else {
                    Pin::new(io).poll_write_vectored(cx, iovec)
                }
            },
            buf,
            is_vectored,
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        if this.has_pending_pong() {
            ready!(this.poll_flush_pong(cx))?;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        if this.has_pending_pong() {
            ready!(this.poll_flush_pong(cx))?;
        }
        let res = ready!(Pin::new(&mut this.io).poll_shutdown(cx));
        this.write_shutdown = true;
        this.heartbeat.pong_pending = false;
        Poll::Ready(res)
    }
}

impl<IO, Role> AsyncWrite for Stream<IO, Role, Guarded>
where
    IO: AsyncWrite + Unpin,
    Stream<IO, Role, Guarded>: Unpin,
    Role: RoleHelper,
{
    #[rustfmt::skip]
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        let this = self.get_mut();
        let is_vectored = this.io.is_write_vectored();
        if buf.is_empty() {
            return write_some(
                this,
                |io, iovec| {
                    if iovec.len() == 1 {
                        Pin::new(io).poll_write(cx, &iovec[0])
                    } else {
                        Pin::new(io).poll_write_vectored(cx, iovec)
                    }
                },
                buf,
                is_vectored,
            );
        }
        loop {
            match write_some(
                this,
                |io, iovec| {
                    if iovec.len() == 1 {
                        Pin::new(io).poll_write(cx, &iovec[0])
                    } else {
                        Pin::new(io).poll_write_vectored(cx, iovec)
                    }
                },
                buf,
                is_vectored,
            ) {
                Poll::Ready(Ok(0)) if this.is_write_partial_head() || !this.is_write_zero() => continue,
                Poll::Ready(Ok(n)) => return Poll::Ready(Ok(n)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        if this.has_pending_pong() {
            ready!(this.poll_flush_pong(cx))?;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        if this.has_pending_pong() {
            ready!(this.poll_flush_pong(cx))?;
        }
        let res = ready!(Pin::new(&mut this.io).poll_shutdown(cx));
        this.write_shutdown = true;
        this.heartbeat.pong_pending = false;
        Poll::Ready(res)
    }
}
