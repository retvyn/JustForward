use std::io::{Error, ErrorKind, Result};
use std::time::Duration;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

use kaminari::{AsyncAccept, AsyncConnect, IOStream};
use kaminari::mix::{MixAccept, MixConnect};
use tokio::net::TcpStream;

use realm_io::{CopyBuffer, bidi_copy_buf, buf_size};

pub async fn run_relay(src: TcpStream, dst: TcpStream, ac: &MixAccept, cc: &MixConnect) -> Result<()> {
    // Fast-path plain-to-plain directly through `plain::run_relay` (Linux splice zero-copy
    // without MixStream wrapper overhead or userspace CopyBuffer allocation).
    if matches!((ac, cc), (MixAccept::Plain(_), MixConnect::Plain(_))) {
        return super::plain::run_relay(src, dst).await;
    }

    #[cfg(target_os = "linux")]
    {
        if matches!(
            (ac, cc),
            (MixAccept::Plain(_), MixConnect::Tls(_))
                | (MixAccept::Tls(_), MixConnect::Plain(_))
                | (MixAccept::Tls(_), MixConnect::Tls(_))
        ) {
            return run_relay_ktls_tcp(src, dst, ac, cc).await;
        }
    }

    run_relay_generic(src, dst, ac, cc).await
}

#[cfg(target_os = "linux")]
mod hybrid_copy {
    use std::future::Future;
    use std::io::{Error, ErrorKind, Result};
    use std::os::unix::io::RawFd;
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};
    #[cfg(not(feature = "brutal-shutdown"))]
    use std::time::Duration;

    use realm_io::{
        AsyncRawIO, PooledPipe, buf_size, next_pipe_shard, release_pipe, try_acquire_pipe,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    #[cfg(not(feature = "brutal-shutdown"))]
    use tokio::time::{Instant, Sleep};

    #[cfg(not(feature = "brutal-shutdown"))]
    const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

    #[inline]
    fn splice_n(r: RawFd, w: RawFd, n: usize) -> isize {
        // SAFETY: `r` and `w` are valid open file descriptors (TCP/kTLS socket or kernel pipe)
        // for the duration of the syscall, and null loff_t pointers instruct Linux splice(2) to
        // use stream/pipe positions without dereferencing user pointers.
        unsafe {
            libc::splice(
                r,
                std::ptr::null_mut::<libc::loff_t>(),
                w,
                std::ptr::null_mut::<libc::loff_t>(),
                n,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        }
    }

    struct HybridDir {
        pipe: Option<PooledPipe>,
        pipe_shard: usize,
        pipe_len: usize,
        mem: Vec<u8>,
        mem_pos: usize,
        mem_cap: usize,
        userspace: bool,
        read_done: bool,
        need_flush: bool,
        amt: u64,
    }

    impl Drop for HybridDir {
        fn drop(&mut self) {
            // Return clean pipe to the shard; if `pipe_len > 0` (dirty), `PooledPipe::drop` closes it.
            self.release_clean_pipe();
        }
    }

    impl HybridDir {
        fn new() -> Self {
            // Lazily acquire a pooled pipe on first readable event so idle kTLS connections hold 0 pipe FDs.
            Self {
                pipe: None,
                pipe_shard: next_pipe_shard(),
                pipe_len: 0,
                mem: Vec::new(),
                mem_pos: 0,
                mem_cap: 0,
                userspace: false,
                read_done: false,
                need_flush: false,
                amt: 0,
            }
        }

        #[inline]
        fn release_clean_pipe(&mut self) {
            if self.pipe_len == 0 {
                if let Some(pipe) = self.pipe.take() {
                    release_pipe(self.pipe_shard, pipe);
                }
            }
        }

        fn ensure_mem(&mut self) {
            if self.mem.is_empty() {
                self.mem = vec![0u8; buf_size().max(4096)];
            }
        }

        fn drain_pipe_into_mem(&mut self) -> Result<usize> {
            let Some(pipe_rd) = self.pipe.as_ref().map(|p| p.read_fd()) else {
                self.pipe_len = 0;
                return Ok(0);
            };
            self.ensure_mem();
            let to_read = self.pipe_len.min(self.mem.len());
            if to_read == 0 {
                self.release_clean_pipe();
                return Ok(0);
            }
            loop {
                // SAFETY: `pipe_rd` is the open read end of `self.pipe`, `self.mem` is initialized
                // with length >= `to_read`, and `self.mem.as_mut_ptr()` is uniquely borrowed here.
                let n = unsafe {
                    libc::read(
                        pipe_rd,
                        self.mem.as_mut_ptr() as *mut libc::c_void,
                        to_read,
                    )
                };
                if n > 0 {
                    let n = n as usize;
                    self.pipe_len = self.pipe_len.saturating_sub(n);
                    self.mem_pos = 0;
                    self.mem_cap = n;
                    if self.pipe_len == 0 {
                        self.release_clean_pipe();
                    }
                    return Ok(n);
                }
                if n == 0 {
                    self.pipe_len = 0;
                    self.release_clean_pipe();
                    return Ok(0);
                }
                let err = Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }

        fn poll_copy<R, W>(&mut self, cx: &mut Context<'_>, r: &mut R, w: &mut W) -> Poll<Result<u64>>
        where
            R: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
            W: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
        {
            loop {
                // 1. Drain any pending userspace buffer bytes into `w`.
                while self.mem_pos < self.mem_cap {
                    let n = ready!(Pin::new(&mut *w).poll_write(cx, &self.mem[self.mem_pos..self.mem_cap]))?;
                    if n == 0 {
                        return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                    }
                    self.mem_pos += n;
                    self.amt += n as u64;
                    self.need_flush = true;
                }

                // 2. Drain any bytes already spliced into the kernel pipe before reading more.
                while self.pipe_len > 0 {
                    if self.userspace {
                        if self.drain_pipe_into_mem()? > 0 {
                            break;
                        }
                        break;
                    }
                    let Some(pipe_rd) = self.pipe.as_ref().map(|p| p.read_fd()) else {
                        return Poll::Ready(Err(Error::new(ErrorKind::BrokenPipe, "missing splice pipe")));
                    };
                    let pending = self.pipe_len;
                    match w.poll_write_raw(cx, || splice_n(pipe_rd, w.as_raw_fd(), pending)) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                        }
                        Poll::Ready(Ok(n)) => {
                            self.pipe_len = self.pipe_len.saturating_sub(n);
                            self.amt += n as u64;
                            self.need_flush = true;
                        }
                        Poll::Ready(Err(ref e)) if e.kind() == ErrorKind::Interrupted => continue,
                        Poll::Ready(Err(ref e))
                            if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) =>
                        {
                            // Destination rejected splice(2): switch this direction to userspace
                            // and drain the remaining `pipe_len` bytes via `mem` without loss.
                            self.userspace = true;
                            continue;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if self.mem_pos < self.mem_cap {
                    continue;
                }

                // 3. Buffers are empty: if EOF reached, flush `w` and complete this direction.
                if self.read_done {
                    self.release_clean_pipe();
                    ready!(Pin::new(&mut *w).poll_flush(cx))?;
                    return Poll::Ready(Ok(self.amt));
                }

                // 4. Read more data (zero-copy splice when active, else userspace AsyncRead).
                if !self.userspace {
                    let mut acquire_fallback = false;
                    let pipe_slot = &mut self.pipe;
                    let shard = self.pipe_shard;
                    let res = r.poll_read_raw(cx, || {
                        let p = match pipe_slot.as_ref() {
                            Some(p) => p,
                            None => match try_acquire_pipe(shard) {
                                Ok(Some(p)) => pipe_slot.insert(p),
                                Ok(None) | Err(_) => {
                                    acquire_fallback = true;
                                    // SAFETY: Linux thread-local errno pointer; setting EOPNOTSUPP ensures
                                    // `poll_read_raw` exits immediately without looping on stale errno.
                                    unsafe {
                                        *libc::__errno_location() = libc::EOPNOTSUPP;
                                    }
                                    return -1;
                                }
                            },
                        };
                        splice_n(r.as_raw_fd(), p.write_fd(), p.capacity())
                    });

                    if acquire_fallback {
                        self.userspace = true;
                        self.release_clean_pipe();
                    } else {
                        match res {
                            Poll::Ready(Ok(0)) => {
                                self.read_done = true;
                                self.release_clean_pipe();
                                continue;
                            }
                            Poll::Ready(Ok(n)) => {
                                self.pipe_len = n;
                                continue;
                            }
                            Poll::Ready(Err(ref e)) if e.kind() == ErrorKind::Interrupted => continue,
                            Poll::Ready(Err(ref e))
                                if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) =>
                            {
                                // Pipe is empty (`pipe_len == 0`); switch cleanly to userspace
                                // without disrupting the reverse direction.
                                self.userspace = true;
                                self.release_clean_pipe();
                            }
                            Poll::Ready(Err(e)) => {
                                self.release_clean_pipe();
                                return Poll::Ready(Err(e));
                            }
                            Poll::Pending => {
                                self.release_clean_pipe();
                                if self.need_flush {
                                    ready!(Pin::new(&mut *w).poll_flush(cx))?;
                                    self.need_flush = false;
                                }
                                return Poll::Pending;
                            }
                        }
                    }
                }

                self.ensure_mem();
                let mut rb = ReadBuf::new(&mut self.mem);
                match Pin::new(&mut *r).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.mem_pos = 0;
                            self.mem_cap = n;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(Pin::new(&mut *w).poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }
        }
    }

    enum TransferState {
        Running(HybridDir),
        ShuttingDown(u64),
        Done(u64),
    }

    impl TransferState {
        #[cfg(not(feature = "brutal-shutdown"))]
        fn progress(&self) -> (u8, u64, usize, usize, usize) {
            match self {
                TransferState::Running(dir) => (0, dir.amt, dir.pipe_len, dir.mem_pos, dir.mem_cap),
                TransferState::ShuttingDown(amt) => (1, *amt, 0, 0, 0),
                TransferState::Done(amt) => (2, *amt, 0, 0, 0),
            }
        }

        #[cfg(not(feature = "brutal-shutdown"))]
        fn bytes_transferred(&self) -> u64 {
            match self {
                TransferState::Running(dir) => dir.amt,
                TransferState::ShuttingDown(amt) | TransferState::Done(amt) => *amt,
            }
        }
    }

    fn poll_transfer<R, W>(
        cx: &mut Context<'_>,
        state: &mut TransferState,
        r: &mut R,
        w: &mut W,
    ) -> Poll<Result<u64>>
    where
        R: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
        W: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
    {
        loop {
            match state {
                TransferState::Running(dir) => {
                    let count = ready!(dir.poll_copy(cx, r, w))?;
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

    struct BidiHybrid<'a, A, B> {
        a: &'a mut A,
        b: &'a mut B,
        a_to_b: TransferState,
        b_to_a: TransferState,
        #[cfg(not(feature = "brutal-shutdown"))]
        half_close_idle: Option<Pin<Box<Sleep>>>,
        #[cfg(not(feature = "brutal-shutdown"))]
        last_progress: (u8, u64, usize, usize, usize),
        #[cfg(not(feature = "brutal-shutdown"))]
        had_progress: bool,
    }

    impl<'a, A, B> Future for BidiHybrid<'a, A, B>
    where
        A: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
        B: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
    {
        type Output = Result<(u64, u64)>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            #[cfg(not(feature = "brutal-shutdown"))]
            let BidiHybrid {
                a,
                b,
                a_to_b,
                b_to_a,
                half_close_idle,
                last_progress,
                had_progress,
            } = self.get_mut();
            #[cfg(feature = "brutal-shutdown")]
            let BidiHybrid {
                a,
                b,
                a_to_b,
                b_to_a,
            } = self.get_mut();

            let ab = poll_transfer(cx, a_to_b, *a, *b)?;
            let ba = poll_transfer(cx, b_to_a, *b, *a)?;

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
                                let mut timer = Box::pin(tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT));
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
                                    if *had_progress {
                                        *had_progress = false;
                                        timer.as_mut().reset(Instant::now() + HALF_CLOSE_IDLE_TIMEOUT);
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
                                let mut timer = Box::pin(tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT));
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
                                    if *had_progress {
                                        *had_progress = false;
                                        timer.as_mut().reset(Instant::now() + HALF_CLOSE_IDLE_TIMEOUT);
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

            #[cfg(feature = "brutal-shutdown")]
            {
                match (ab, ba) {
                    (Poll::Ready(x), Poll::Ready(y)) => Poll::Ready(Ok((x, y))),
                    (Poll::Pending, Poll::Ready(y)) => Poll::Ready(Ok((0, y))),
                    (Poll::Ready(x), Poll::Pending) => Poll::Ready(Ok((x, 0))),
                    _ => Poll::Pending,
                }
            }
        }
    }

    pub async fn bidi_hybrid_zero_copy<A, B>(a: &mut A, b: &mut B) -> Result<(u64, u64)>
    where
        A: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
        B: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
    {
        BidiHybrid {
            a,
            b,
            a_to_b: TransferState::Running(HybridDir::new()),
            b_to_a: TransferState::Running(HybridDir::new()),
            #[cfg(not(feature = "brutal-shutdown"))]
            half_close_idle: None,
            #[cfg(not(feature = "brutal-shutdown"))]
            last_progress: (0, 0, 0, 0, 0),
            #[cfg(not(feature = "brutal-shutdown"))]
            had_progress: false,
        }
        .await
    }
}

#[cfg(target_os = "linux")]
async fn run_relay_ktls_tcp(src: TcpStream, dst: TcpStream, ac: &MixAccept, cc: &MixConnect) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    use super::ktls::{MaybeKtlsStream, accept_tls_ktls, connect_tls_ktls};

    async fn zero_copy_or_copy<A, B>(mut a: A, mut b: B, a_drained: &[u8], b_drained: &[u8]) -> Result<()>
    where
        A: tokio::io::AsyncRead + tokio::io::AsyncWrite + realm_io::AsyncRawIO + Unpin,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + realm_io::AsyncRawIO + Unpin,
    {
        let flush_a = async {
            if !b_drained.is_empty() {
                a.write_all(b_drained).await?;
                a.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let flush_b = async {
            if !a_drained.is_empty() {
                b.write_all(a_drained).await?;
                b.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, futures::future::try_join(flush_a, flush_b))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "post-handshake flush timed out"))??;
        hybrid_copy::bidi_hybrid_zero_copy(&mut a, &mut b).await.map(|_| ())
    }

    async fn userspace_relay<A, B>(mut a: A, mut b: B, a_drained: &[u8], b_drained: &[u8]) -> Result<()>
    where
        A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let flush_a = async {
            if !b_drained.is_empty() {
                a.write_all(b_drained).await?;
                a.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let flush_b = async {
            if !a_drained.is_empty() {
                b.write_all(a_drained).await?;
                b.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, futures::future::try_join(flush_a, flush_b))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "post-handshake flush timed out"))??;
        let buf1 = CopyBuffer::new(vec![0u8; buf_size()]);
        let buf2 = CopyBuffer::new(vec![0u8; buf_size()]);
        bidi_copy_buf(&mut a, &mut b, buf1, buf2).await.map(|_| ())
    }

    let left_fut = async {
        match ac {
            MixAccept::Plain(_) => Ok(MaybeKtlsStream::Plain(src)),
            MixAccept::Tls(tls_ac) => accept_tls_ktls(src, tls_ac).await,
            _ => Err(Error::new(
                ErrorKind::Unsupported,
                "unsupported accept transport mix for kTLS path",
            )),
        }
    };
    let right_fut = async {
        match cc {
            MixConnect::Plain(_) => Ok(MaybeKtlsStream::Plain(dst)),
            MixConnect::Tls(tls_cc) => connect_tls_ktls(dst, tls_cc).await,
            _ => Err(Error::new(
                ErrorKind::Unsupported,
                "unsupported connect transport mix for kTLS path",
            )),
        }
    };

    let (left, right) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        futures::future::try_join(left_fut, right_fut),
    )
    .await
    .map_err(|_| Error::new(ErrorKind::TimedOut, "tls handshake timed out"))??;

    match (left, right) {
        (MaybeKtlsStream::Plain(a), MaybeKtlsStream::Ktls { stream: b, drained: bd }) => {
            zero_copy_or_copy(a, b, &[], &bd).await
        }
        (MaybeKtlsStream::Ktls { stream: a, drained: ad }, MaybeKtlsStream::Plain(b)) => {
            zero_copy_or_copy(a, b, &ad, &[]).await
        }
        (
            MaybeKtlsStream::Ktls { stream: a, drained: ad },
            MaybeKtlsStream::Ktls { stream: b, drained: bd },
        ) => zero_copy_or_copy(a, b, &ad, &bd).await,
        (MaybeKtlsStream::Plain(a), MaybeKtlsStream::Plain(b)) => zero_copy_or_copy(a, b, &[], &[]).await,
        (MaybeKtlsStream::Plain(a), MaybeKtlsStream::UserspaceClient(b)) => userspace_relay(a, b, &[], &[]).await,
        (MaybeKtlsStream::Plain(a), MaybeKtlsStream::UserspaceServer(b)) => userspace_relay(a, b, &[], &[]).await,
        (MaybeKtlsStream::UserspaceServer(a), MaybeKtlsStream::Plain(b)) => userspace_relay(a, b, &[], &[]).await,
        (MaybeKtlsStream::UserspaceClient(a), MaybeKtlsStream::Plain(b)) => userspace_relay(a, b, &[], &[]).await,
        (MaybeKtlsStream::UserspaceServer(a), MaybeKtlsStream::UserspaceClient(b)) => {
            userspace_relay(a, b, &[], &[]).await
        }
        (MaybeKtlsStream::UserspaceServer(a), MaybeKtlsStream::UserspaceServer(b)) => {
            userspace_relay(a, b, &[], &[]).await
        }
        (MaybeKtlsStream::UserspaceClient(a), MaybeKtlsStream::UserspaceClient(b)) => {
            userspace_relay(a, b, &[], &[]).await
        }
        (MaybeKtlsStream::UserspaceClient(a), MaybeKtlsStream::UserspaceServer(b)) => {
            userspace_relay(a, b, &[], &[]).await
        }
        (MaybeKtlsStream::Ktls { stream: a, drained: ad }, MaybeKtlsStream::UserspaceClient(b)) => {
            userspace_relay(a, b, &ad, &[]).await
        }
        (MaybeKtlsStream::Ktls { stream: a, drained: ad }, MaybeKtlsStream::UserspaceServer(b)) => {
            userspace_relay(a, b, &ad, &[]).await
        }
        (MaybeKtlsStream::UserspaceClient(a), MaybeKtlsStream::Ktls { stream: b, drained: bd }) => {
            userspace_relay(a, b, &[], &bd).await
        }
        (MaybeKtlsStream::UserspaceServer(a), MaybeKtlsStream::Ktls { stream: b, drained: bd }) => {
            userspace_relay(a, b, &[], &bd).await
        }
    }
}

async fn run_relay_generic<S: IOStream>(src: S, dst: S, ac: &MixAccept, cc: &MixConnect) -> Result<()> {
    macro_rules! hs_relay {
        ($ac: expr, $cc: expr) => {
            handshake_and_relay(src, dst, $ac, $cc).await
        };
    }

    #[cfg(feature = "transport-boost")]
    {
        use MixConnect::*;
        if let Some(ac) = ac.as_plain() {
            return match cc {
                Plain(cc) => hs_relay!(ac, cc),
                Ws(cc) => hs_relay!(ac, cc),
                Tls(cc) => hs_relay!(ac, cc),
                Wss(cc) => hs_relay!(ac, cc),
            };
        }
    }

    #[cfg(feature = "transport-boost")]
    {
        use MixAccept::*;
        if let Some(cc) = cc.as_plain() {
            return match ac {
                Plain(ac) => hs_relay!(ac, cc),
                Ws(ac) => hs_relay!(ac, cc),
                Tls(ac) => hs_relay!(ac, cc),
                Wss(ac) => hs_relay!(ac, cc),
            };
        }
    }

    hs_relay!(ac, cc)
}

async fn handshake_and_relay<S, AC, CC>(src: S, dst: S, ac: &AC, cc: &CC) -> Result<()>
where
    S: IOStream,
    AC: AsyncAccept<S>,
    CC: AsyncConnect<S>,
{
    handshake_and_relay_with_timeout(src, dst, ac, cc, HANDSHAKE_TIMEOUT).await
}

async fn handshake_and_relay_with_timeout<S, AC, CC>(
    src: S,
    dst: S,
    ac: &AC,
    cc: &CC,
    hs_timeout: Duration,
) -> Result<()>
where
    S: IOStream,
    AC: AsyncAccept<S>,
    CC: AsyncConnect<S>,
{
    let mut buf1 = vec![0; buf_size()];
    let mut buf2 = vec![0; buf_size()];

    let (mut src, mut dst) = tokio::time::timeout(
        hs_timeout,
        futures::future::try_join(ac.accept(src, &mut buf1), cc.connect(dst, &mut buf2)),
    )
    .await
    .map_err(|_| Error::new(ErrorKind::TimedOut, "transport handshake timed out"))??;

    let buf1 = CopyBuffer::new(buf1);
    let buf2 = CopyBuffer::new(buf2);

    bidi_copy_buf(&mut src, &mut dst, buf1, buf2).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaminari::nop::{NopAccept, NopConnect};
    use kaminari::ws::{WsAccept, WsConf, WsConnect};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn plain_to_plain_fast_path_relays_bidirectionally() {
        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = backend_lis.accept().await.unwrap();
            let mut buf = vec![0u8; 16];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"0123456789abcdef");
            s.write_all(b"FEDCBA9876543210").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let front_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_lis.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (src, _) = front_lis.accept().await.unwrap();
            let dst = TcpStream::connect(backend_addr).await.unwrap();
            let ac = MixAccept::Plain(NopAccept {});
            let cc = MixConnect::Plain(NopConnect {});
            run_relay(src, dst, &ac, &cc).await.unwrap();
        });

        let mut client = TcpStream::connect(front_addr).await.unwrap();
        client.write_all(b"0123456789abcdef").await.unwrap();
        let mut reply = vec![0u8; 16];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"FEDCBA9876543210");
        client.shutdown().await.unwrap();

        relay_task.await.unwrap();
        backend_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_relay_handles_large_payload_over_64kb() {
        let ws_conf = WsConf {
            host: "tunnel.example.com".to_string(),
            path: "/jf-large".to_string(),
        };

        // Exit side: WS accept -> Plain backend echo.
        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = backend_lis.accept().await.unwrap();
            let mut buf = vec![0u8; 70_000];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let exit_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_lis.local_addr().unwrap();
        let exit_conf = ws_conf.clone();
        let exit_task = tokio::spawn(async move {
            let (src, _) = exit_lis.accept().await.unwrap();
            let dst = TcpStream::connect(backend_addr).await.unwrap();
            let ac = MixAccept::Ws(WsAccept::new(NopAccept {}, exit_conf));
            let cc = MixConnect::Plain(NopConnect {});
            let _ = run_relay(src, dst, &ac, &cc).await;
        });

        // Entry side: Plain client -> WS connect to exit.
        let entry_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry_addr = entry_lis.local_addr().unwrap();
        let entry_task = tokio::spawn(async move {
            let (src, _) = entry_lis.accept().await.unwrap();
            let dst = TcpStream::connect(exit_addr).await.unwrap();
            let ac = MixAccept::Plain(NopAccept {});
            let cc = MixConnect::Ws(WsConnect::new(NopConnect {}, ws_conf));
            let _ = run_relay(src, dst, &ac, &cc).await;
        });

        let mut client = TcpStream::connect(entry_addr).await.unwrap();
        let payload: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        client.shutdown().await.unwrap();

        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let _ = backend_task.await;
            let _ = entry_task.await;
            let _ = exit_task.await;
        })
        .await;
    }

    #[tokio::test]
    async fn ws_idle_ping_receives_pong_under_transport_boost() {
        let ws_conf = WsConf {
            host: "cdn.example.com".to_string(),
            path: "/jf-idle-ping".to_string(),
        };

        // Plain backend stays completely silent so the reverse WS write direction is 100% idle.
        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let _backend_task = tokio::spawn(async move {
            if let Ok((_s, _)) = backend_lis.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let ws_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_lis.local_addr().unwrap();
        let exit_task = tokio::spawn(async move {
            let (src, _) = ws_lis.accept().await.unwrap();
            let dst = TcpStream::connect(backend_addr).await.unwrap();
            let ac = MixAccept::Ws(WsAccept::new(NopAccept {}, ws_conf));
            let cc = MixConnect::Plain(NopConnect {});
            let _ = run_relay(src, dst, &ac, &cc).await;
        });

        // Raw client completes HTTP Upgrade (with split Connection headers too!) then sends a masked Ping.
        let mut cli = TcpStream::connect(ws_addr).await.unwrap();
        let req = b"GET /jf-idle-ping HTTP/1.1\r\nHost: cdn.example.com\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        cli.write_all(req).await.unwrap();
        let mut resp = [0u8; 512];
        let resp_n = tokio::time::timeout(Duration::from_secs(2), cli.read(&mut resp))
            .await
            .expect("upgrade response timed out")
            .unwrap();
        assert!(
            std::str::from_utf8(&resp[..resp_n])
                .unwrap()
                .contains("101 Switching Protocols")
        );

        // Send masked WebSocket Ping ("ping"): FIN|0x9, MASK|4, mask=0x11223344, masked("ping").
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut ping = vec![0x89u8, 0x80 | 4];
        ping.extend_from_slice(&mask);
        for (i, b) in b"ping".iter().enumerate() {
            ping.push(b ^ mask[i % 4]);
        }
        cli.write_all(&ping).await.unwrap();

        // Must immediately receive unmasked Pong (0x8A, 0x04, "ping") despite zero backend traffic!
        let mut pong = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(2), cli.read_exact(&mut pong))
            .await
            .expect("idle WS Ping did not receive automatic Pong under transport-boost")
            .unwrap();
        assert_eq!(&pong, b"\x8a\x04ping");
        drop(cli);
        let _ = tokio::time::timeout(Duration::from_secs(1), exit_task).await;
    }

    #[cfg(not(feature = "brutal-shutdown"))]
    #[tokio::test]
    async fn ws_to_plain_graceful_half_close_drains_final_client_data_and_ping() {
        let ws_conf = WsConf {
            host: "edge.example.com".to_string(),
            path: "/jf-halfclose".to_string(),
        };

        // Backend immediately sends its banner and shuts down its WRITE half while continuing
        // to read the client's remaining upload until EOF!
        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = backend_lis.accept().await.unwrap();
            s.write_all(b"BANNER").await.unwrap();
            s.shutdown().await.unwrap();
            let mut uploaded = Vec::new();
            s.read_to_end(&mut uploaded).await.unwrap();
            uploaded
        });

        let ws_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_lis.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (src, _) = ws_lis.accept().await.unwrap();
            let dst = TcpStream::connect(backend_addr).await.unwrap();
            let ac = MixAccept::Ws(WsAccept::new(NopAccept {}, ws_conf));
            let cc = MixConnect::Plain(NopConnect {});
            run_relay(src, dst, &ac, &cc).await
        });

        let mut cli = TcpStream::connect(ws_addr).await.unwrap();
        let req = b"GET /jf-halfclose HTTP/1.1\r\nHost: edge.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        cli.write_all(req).await.unwrap();

        // Read HTTP 101 + WS Binary("BANNER") + TCP EOF from backend half-close!
        let mut wire = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(2), cli.read(&mut tmp))
                .await
                .expect("timed out waiting for backend half-close")
                .unwrap();
            if n == 0 {
                break;
            }
            wire.extend_from_slice(&tmp[..n]);
        }
        assert!(wire.windows(6).any(|w| w == b"BANNER"), "missing backend banner before half-close");

        // Now that the server's WS write side is already shut down, send masked
        // [Binary("AFTER_HALF_CLOSE"), Ping("hb"), Close]. Relay must NOT fail with BrokenPipe!
        let mask = [0x5Au8, 0xA5, 0x3C, 0xC3];
        let payload = b"AFTER_HALF_CLOSE";
        let mut frame = vec![0x82u8, 0x80 | (payload.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        let ping_data = b"hb";
        frame.extend_from_slice(&[0x89u8, 0x80 | (ping_data.len() as u8)]);
        frame.extend_from_slice(&mask);
        for (i, &b) in ping_data.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        frame.extend_from_slice(&[0x88u8, 0x80]);
        frame.extend_from_slice(&mask);

        cli.write_all(&frame).await.unwrap();
        cli.shutdown().await.unwrap();

        let uploaded = tokio::time::timeout(Duration::from_secs(2), backend_task)
            .await
            .expect("backend did not finish reading after WS half-close")
            .unwrap();
        assert_eq!(uploaded, b"AFTER_HALF_CLOSE");
        tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("relay did not exit cleanly after bidirectional close")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn tls_slow_loris_handshake_times_out_with_default_ktls_disabled() {
        let tls_conf = kaminari::opt::get_tls_server_conf("tls;servername=slowloris.example.com").unwrap();
        assert!(
            !tls_conf.ktls,
            "kTLS must stay opt-in (false by default)"
        );
        let ac = MixAccept::Tls(kaminari::tls::TlsAccept::new(NopAccept {}, tls_conf));
        let cc = MixConnect::Plain(NopConnect {});

        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let _backend_task = tokio::spawn(async move {
            let _ = backend_lis.accept().await;
        });

        let front_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_lis.local_addr().unwrap();

        // Silent slow-loris TCP client connects and never sends a TLS ClientHello.
        let _silent_client = TcpStream::connect(front_addr).await.unwrap();
        let (src, _) = front_lis.accept().await.unwrap();
        let dst = TcpStream::connect(backend_addr).await.unwrap();

        let start = std::time::Instant::now();
        let err = handshake_and_relay_with_timeout(src, dst, &ac, &cc, Duration::from_millis(120))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "slow-loris TLS handshake timed out too slowly: {:?}",
            start.elapsed()
        );
    }
}
