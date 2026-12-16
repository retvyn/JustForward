use std::io::Result;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::ReadBuf;
use tokio::io::{AsyncRead, AsyncWrite};

use super::bidi_copy_buf;
use super::{AsyncIOBuf, CopyBuffer};

impl<B, SR, SW> AsyncIOBuf for CopyBuffer<B, SR, SW>
where
    B: AsMut<[u8]>,
    SR: AsyncRead + AsyncWrite + Unpin,
    SW: AsyncRead + AsyncWrite + Unpin,
{
    type StreamR = SR;
    type StreamW = SW;

    #[inline]
    fn poll_read_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamR) -> Poll<Result<usize>> {
        let mut buf = ReadBuf::new(self.buf.as_mut());
        Pin::new(stream).poll_read(cx, &mut buf).map_ok(|_| buf.filled().len())
    }

    #[inline]
    fn poll_write_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<usize>> {
        let buf = self.buf.as_mut();
        let end = self.cap.min(buf.len());
        let start = self.pos.min(end);
        Pin::new(stream).poll_write(cx, &buf[start..end])
    }

    #[inline]
    fn poll_flush_buf(&mut self, cx: &mut Context<'_>, stream: &mut Self::StreamW) -> Poll<Result<()>> {
        Pin::new(stream).poll_flush(cx)
    }
}

/// Copy data bidirectionally between two streams with userspace buffer.
pub async fn bidi_copy<A, B>(a: &mut A, b: &mut B) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let sz = buf_size();
    let a_to_b_buf = CopyBuffer::new(vec![0u8; sz].into_boxed_slice());
    let b_to_a_buf = CopyBuffer::new(vec![0u8; sz].into_boxed_slice());
    bidi_copy_buf(a, b, a_to_b_buf, b_to_a_buf).await
}

mod buf_ctl {
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Default userspace relay buffer size (32 KiB: 2 full TLS records, 4x fewer syscalls vs 8 KiB).
    pub const DF_BUF_SIZE: usize = 32 * 1024;
    static BUF_SIZE: AtomicUsize = AtomicUsize::new(DF_BUF_SIZE);

    /// Get current buffer size.
    #[inline]
    pub fn buf_size() -> usize {
        BUF_SIZE.load(Ordering::Relaxed)
    }

    /// Set current buffer size (zero falls back to default to avoid zero-length copy loops).
    #[inline]
    pub fn set_buf_size(n: usize) {
        BUF_SIZE.store(if n > 0 { n } else { DF_BUF_SIZE }, Ordering::Relaxed);
    }
}

pub use buf_ctl::{buf_size, set_buf_size};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_buf_size_defaults_to_32kib_and_guards_zero() {
        let orig = buf_size();
        assert_eq!(buf_ctl::DF_BUF_SIZE, 32 * 1024);
        set_buf_size(0);
        assert_eq!(buf_size(), 32 * 1024);
        set_buf_size(16 * 1024);
        assert_eq!(buf_size(), 16 * 1024);
        set_buf_size(orig);
    }
}
