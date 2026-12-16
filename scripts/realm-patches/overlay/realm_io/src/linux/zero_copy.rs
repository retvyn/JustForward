use std::io::{Error, ErrorKind, Result};
use std::os::unix::io::RawFd;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::bidi_copy_buf;
use crate::pool::ShardedPool;
use crate::{AsyncIOBuf, AsyncRawIO, CopyBuffer};

/// Cached clean pipes per shard (16 shards * 16 = 256 max pooled idle pipes).
const PIPE_SHARD_CAP: usize = 16;
/// Global hard ceiling on simultaneously open kernel pipe pairs (pooled + in-use).
const MAX_ACTIVE_PIPES: usize = 2048;

static PIPE_POOL: ShardedPool<PooledPipe> = ShardedPool::new(PIPE_SHARD_CAP, MAX_ACTIVE_PIPES);

#[inline]
fn open_pipe(requested: usize) -> Result<(RawFd, RawFd, usize)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element output buffer for Linux `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        return Err(Error::last_os_error());
    }
    let [rd, wr] = fds;
    let target = requested.clamp(4096, i32::MAX as usize);
    // SAFETY: `wr` is a valid open pipe fd just created by `pipe2`.
    let set_rc = unsafe { libc::fcntl(wr, libc::F_SETPIPE_SZ, target as libc::c_int) };
    let actual_cap = if set_rc > 0 {
        set_rc as usize
    } else {
        // Best-effort fallback when kernel `fs.pipe-max-size` caps requested size.
        // SAFETY: `wr` is a valid open pipe fd.
        let get_rc = unsafe { libc::fcntl(wr, libc::F_GETPIPE_SZ) };
        if get_rc > 0 {
            get_rc as usize
        } else {
            64 * 1024
        }
    };
    Ok((rd, wr, actual_cap))
}

/// Unix pipe.
pub struct Pipe(RawFd, RawFd);

impl Pipe {
    pub fn new() -> Result<Self> {
        let (rd, wr, _) = open_pipe(pipe_size())?;
        Ok(Pipe(rd, wr))
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        // SAFETY: `self.0` and `self.1` are uniquely owned open pipe fds.
        unsafe {
            libc::close(self.0);
            libc::close(self.1);
        }
    }
}

/// Pooled kernel pipe managed by the 16-shard zero-copy pipe pool.
///
/// Dropping a `PooledPipe` without returning it via [`release_pipe`] closes both
/// descriptors and releases its global active reservation (safe for dirty pipes).
pub struct PooledPipe {
    rd: RawFd,
    wr: RawFd,
    cap: usize,
    requested: usize,
}

impl PooledPipe {
    #[inline]
    pub fn read_fd(&self) -> RawFd {
        self.rd
    }

    #[inline]
    pub fn write_fd(&self) -> RawFd {
        self.wr
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.cap
    }
}

impl Drop for PooledPipe {
    fn drop(&mut self) {
        // SAFETY: `self.rd` and `self.wr` are uniquely owned open pipe fds.
        unsafe {
            libc::close(self.rd);
            libc::close(self.wr);
        }
        PIPE_POOL.on_destroy();
    }
}

/// Assign a cache-line-aligned pool shard index for a connection direction.
#[inline]
pub fn next_pipe_shard() -> usize {
    PIPE_POOL.next_shard()
}

/// Acquire a pooled pipe from `shard`, returning `Ok(None)` if the global active
/// pipe ceiling (`MAX_ACTIVE_PIPES`) is reached so callers can fall back cleanly.
pub fn try_acquire_pipe(shard: usize) -> Result<Option<PooledPipe>> {
    let target = pipe_size();
    PIPE_POOL.try_acquire(
        shard,
        |p| p.requested == target,
        || {
            let (rd, wr, cap) = open_pipe(target)?;
            Ok(PooledPipe {
                rd,
                wr,
                cap,
                requested: target,
            })
        },
    )
}

/// Return a **clean** (completely drained) pipe to `shard`; drops/closes if the
/// shard is full or if `pipe_size()` changed since allocation.
#[inline]
pub fn release_pipe(shard: usize, pipe: PooledPipe) {
    let keep = pipe.requested == pipe_size();
    PIPE_POOL.release(shard, pipe, keep);
}

#[inline]
fn splice_n(r: RawFd, w: RawFd, n: usize) -> isize {
    use libc::{SPLICE_F_MOVE, SPLICE_F_NONBLOCK, loff_t};
    let len = n.min(isize::MAX as usize);
    // SAFETY: `r` and `w` are open descriptors (at least one a pipe), offsets are NULL,
    // and `len <= isize::MAX` satisfies Linux `splice(2)` bounds.
    unsafe {
        libc::splice(
            r,
            std::ptr::null_mut::<loff_t>(),
            w,
            std::ptr::null_mut::<loff_t>(),
            len,
            SPLICE_F_MOVE | SPLICE_F_NONBLOCK,
        )
    }
}

impl<SR, SW> AsyncIOBuf for CopyBuffer<Pipe, SR, SW>
where
    SR: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
    SW: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
{
    type StreamR = SR;
    type StreamW = SW;

    fn poll_read_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamR) -> Poll<Result<usize>> {
        stream.poll_read_raw(cx, || splice_n(stream.as_raw_fd(), self.buf.1, pipe_size()))
    }

    fn poll_write_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<usize>> {
        let remaining = self.cap.saturating_sub(self.pos);
        if remaining == 0 {
            return Poll::Ready(Ok(0));
        }
        stream.poll_write_raw(cx, || splice_n(self.buf.0, stream.as_raw_fd(), remaining))
    }

    fn poll_flush_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<()>> {
        Pin::new(stream).poll_flush(cx)
    }
}

impl<'a, SR, SW> AsyncIOBuf for CopyBuffer<&'a mut Pipe, SR, SW>
where
    SR: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
    SW: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
{
    type StreamR = SR;
    type StreamW = SW;

    fn poll_read_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamR) -> Poll<Result<usize>> {
        stream.poll_read_raw(cx, || splice_n(stream.as_raw_fd(), self.buf.1, pipe_size()))
    }

    fn poll_write_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<usize>> {
        let remaining = self.cap.saturating_sub(self.pos);
        if remaining == 0 {
            return Poll::Ready(Ok(0));
        }
        stream.poll_write_raw(cx, || splice_n(self.buf.0, stream.as_raw_fd(), remaining))
    }

    fn poll_flush_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<()>> {
        Pin::new(stream).poll_flush(cx)
    }
}

/// Lazy, pooled pipe buffer for `bidi_zero_copy`:
/// - Holds 0 pipe FDs and 0 heap buffers while connections are idle in epoll.
/// - Reuses one pooled pipe across consecutive active burst chunks without pool traffic.
/// - Releases clean pipes before returning `Poll::Pending`, EOF, or error.
/// - Closes dirty pipes on drop (e.g. cancelled mid-write) without polluting the pool.
/// - Falls back seamlessly to a userspace buffer if the global pipe ceiling or FD limit is hit.
struct LazyPipe {
    pipe: Option<PooledPipe>,
    dirty: bool,
    shard: usize,
    mem: Option<Box<[u8]>>,
}

impl LazyPipe {
    #[inline]
    fn new() -> Self {
        Self {
            pipe: None,
            dirty: false,
            shard: next_pipe_shard(),
            mem: None,
        }
    }

    #[inline]
    fn release_clean_pipe(&mut self) {
        if !self.dirty {
            if let Some(pipe) = self.pipe.take() {
                release_pipe(self.shard, pipe);
            }
        }
    }
}

impl Drop for LazyPipe {
    fn drop(&mut self) {
        // Clean pipes return to the shard; dirty pipes drop via `PooledPipe::drop` (close + decrement).
        self.release_clean_pipe();
    }
}

impl<SR, SW> AsyncIOBuf for CopyBuffer<LazyPipe, SR, SW>
where
    SR: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
    SW: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
{
    type StreamR = SR;
    type StreamW = SW;

    fn poll_read_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamR) -> Poll<Result<usize>> {
        if let Some(ref mut mem) = self.buf.mem {
            let mut rb = ReadBuf::new(mem.as_mut());
            return Pin::new(stream).poll_read(cx, &mut rb).map_ok(|_| rb.filled().len());
        }

        let mut acquire_fallback = false;
        let pipe_slot = &mut self.buf.pipe;
        let shard = self.buf.shard;
        let res = stream.poll_read_raw(cx, || {
            let p = match pipe_slot.as_ref() {
                Some(p) => p,
                None => match try_acquire_pipe(shard) {
                    Ok(Some(p)) => pipe_slot.insert(p),
                    Ok(None) | Err(_) => {
                        acquire_fallback = true;
                        // SAFETY: Linux thread-local errno pointer; setting EOPNOTSUPP guarantees
                        // `poll_read_raw` exits immediately without looping on stale EAGAIN/EINTR.
                        unsafe {
                            *libc::__errno_location() = libc::EOPNOTSUPP;
                        }
                        return -1;
                    }
                },
            };
            splice_n(stream.as_raw_fd(), p.write_fd(), p.capacity())
        });

        if acquire_fallback {
            self.buf.release_clean_pipe();
            let mem = self
                .buf
                .mem
                .get_or_insert_with(|| vec![0u8; crate::buf_size().max(4096)].into_boxed_slice());
            let mut rb = ReadBuf::new(mem.as_mut());
            return Pin::new(stream).poll_read(cx, &mut rb).map_ok(|_| rb.filled().len());
        }

        match res {
            Poll::Ready(Ok(0)) => {
                self.buf.release_clean_pipe();
                Poll::Ready(Ok(0))
            }
            Poll::Ready(Ok(n)) => {
                self.buf.dirty = true;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.buf.release_clean_pipe();
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) {
                    let mem = self
                        .buf
                        .mem
                        .get_or_insert_with(|| vec![0u8; crate::buf_size().max(4096)].into_boxed_slice());
                    let mut rb = ReadBuf::new(mem.as_mut());
                    return Pin::new(stream).poll_read(cx, &mut rb).map_ok(|_| rb.filled().len());
                }
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                self.buf.release_clean_pipe();
                Poll::Pending
            }
        }
    }

    fn poll_write_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<usize>> {
        if let Some(ref mem) = self.buf.mem {
            return Pin::new(stream).poll_write(cx, &mem[self.pos..self.cap]);
        }
        let remaining = self.cap.saturating_sub(self.pos);
        if remaining == 0 {
            self.buf.dirty = false;
            return Poll::Ready(Ok(0));
        }
        let rd = match self.buf.pipe.as_ref() {
            Some(p) => p.read_fd(),
            None => return Poll::Ready(Err(Error::new(ErrorKind::BrokenPipe, "missing splice pipe"))),
        };
        let res = stream.poll_write_raw(cx, || splice_n(rd, stream.as_raw_fd(), remaining));
        if let Poll::Ready(Ok(n)) = res {
            if n >= remaining {
                // Pipe is fully drained; mark clean while keeping it hot for the next burst chunk.
                self.buf.dirty = false;
            }
        }
        res
    }

    fn poll_flush_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<()>> {
        Pin::new(stream).poll_flush(cx)
    }
}

/// Copy data bidirectionally between two streams with lazily acquired pooled kernel pipes.
pub async fn bidi_zero_copy<A, B>(a: &mut A, b: &mut B) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
    B: AsyncRead + AsyncWrite + AsyncRawIO + Unpin,
{
    let a_to_b_buf = CopyBuffer::new(LazyPipe::new());
    let b_to_a_buf = CopyBuffer::new(LazyPipe::new());
    bidi_copy_buf(a, b, a_to_b_buf, b_to_a_buf).await
}

mod pipe_ctl {
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Default Linux splice pipe capacity (256 KiB, best-effort via `F_SETPIPE_SZ`).
    pub const DF_PIPE_SIZE: usize = 256 * 1024;
    static PIPE_SIZE: AtomicUsize = AtomicUsize::new(DF_PIPE_SIZE);

    /// Get pipe capacity.
    #[inline]
    pub fn pipe_size() -> usize {
        PIPE_SIZE.load(Ordering::Relaxed)
    }

    /// Set pipe capacity (values below 4096 clamp to 4096).
    #[inline]
    pub fn set_pipe_size(n: usize) {
        PIPE_SIZE.store(n.clamp(4096, i32::MAX as usize), Ordering::Relaxed);
    }
}

pub use pipe_ctl::{pipe_size, set_pipe_size};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn lazy_bidi_zero_copy_transfers_multi_mb_and_releases_idle_pipes() {
        let _pipe_pool_guard = crate::pool::lock_pipe_pool_test().await;
        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let total = 2 * 1024 * 1024;

        let backend = tokio::spawn(async move {
            let (mut s, _) = backend_lis.accept().await.unwrap();
            let mut buf = vec![0u8; total];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let front_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_lis.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (mut a, _) = front_lis.accept().await.unwrap();
            let mut b = TcpStream::connect(backend_addr).await.unwrap();
            bidi_zero_copy(&mut a, &mut b).await.unwrap()
        });

        let mut cli = TcpStream::connect(front_addr).await.unwrap();
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        cli.write_all(&payload).await.unwrap();
        cli.shutdown().await.unwrap();

        let mut got = vec![0u8; total];
        cli.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);

        let (ab, ba) = relay.await.unwrap();
        backend.await.unwrap();
        assert_eq!(ab as usize, total);
        assert_eq!(ba as usize, total);
        // Active pipes must equal pooled idle pipes (0 leaked FDs outside pool).
        assert_eq!(PIPE_POOL.active_count(), PIPE_POOL.pooled_count());
    }

    #[tokio::test]
    async fn lazy_bidi_zero_copy_backpressure_cancel_drops_dirty_pipe_cleanly() {
        let _pipe_pool_guard = crate::pool::lock_pipe_pool_test().await;
        // Fill destination receive buffer so splice(pipe -> dst) blocks in Poll::Pending
        // with dirty=true, then drop the bidi_zero_copy future mid-write. The dirty pipe
        // MUST be closed (not returned to PIPE_POOL), leaving active == pooled and the next
        // connection free of stale bytes.
        let backend_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_lis.local_addr().unwrap();
        let front_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_lis.local_addr().unwrap();

        let (mut cli, (mut a, _)) = tokio::join!(
            async { TcpStream::connect(front_addr).await.unwrap() },
            async { front_lis.accept().await.unwrap() },
        );
        let (mut b, (stalled_backend, _)) = tokio::join!(
            async { TcpStream::connect(backend_addr).await.unwrap() },
            async { backend_lis.accept().await.unwrap() },
        );

        let relay = tokio::spawn(async move {
            let _ = bidi_zero_copy(&mut a, &mut b).await;
        });

        // Push 4 MiB while `stalled_backend` never reads, saturating socket + pipe buffers.
        let flood = vec![b'X'; 4 * 1024 * 1024];
        let writer = tokio::spawn(async move {
            let _ = cli.write_all(&flood).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        // Abort relay mid-backpressure so LazyPipe::drop runs while dirty == true.
        relay.abort();
        let _ = relay.await;
        writer.abort();
        drop(stalled_backend);

        // Zero active pipes outside the shard pool (dirty pipe closed and reservation released).
        assert_eq!(PIPE_POOL.active_count(), PIPE_POOL.pooled_count());

        // Subsequent clean connection MUST receive exact clean bytes with zero stale pipe data.
        let backend_lis2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr2 = backend_lis2.local_addr().unwrap();
        let front_lis2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr2 = front_lis2.local_addr().unwrap();

        let backend2 = tokio::spawn(async move {
            let (mut s, _) = backend_lis2.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            got
        });
        let relay2 = tokio::spawn(async move {
            let (mut a2, _) = front_lis2.accept().await.unwrap();
            let mut b2 = TcpStream::connect(backend_addr2).await.unwrap();
            bidi_zero_copy(&mut a2, &mut b2).await.unwrap()
        });
        let mut cli2 = TcpStream::connect(front_addr2).await.unwrap();
        cli2.write_all(b"clean-after-cancel").await.unwrap();
        cli2.shutdown().await.unwrap();
        drop(cli2);

        let _ = relay2.await.unwrap();
        let got = backend2.await.unwrap();
        assert_eq!(got, b"clean-after-cancel");
        assert_eq!(PIPE_POOL.active_count(), PIPE_POOL.pooled_count());
    }
}
