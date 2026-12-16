use std::future::poll_fn;
use std::io::{ErrorKind, Result};
use std::pin::Pin;
use std::task::{Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Endpoint;

use crate::error::HandshakeError;
use crate::handshake::derive_accept_key;
use crate::handshake::{HttpHeader, Request, Response};
use crate::role::ServerRole;
use crate::stream::Stream;

impl<IO: AsyncRead + AsyncWrite + Unpin, Role: ServerRole> Endpoint<IO, Role> {
    /// Async version of [`send_response`](Self::send_response).
    pub async fn send_response_async<const N: usize>(
        io: &mut IO,
        buf: &mut [u8],
        response: &Response<'_, '_, N>,
    ) -> Result<usize> {
        let total = response.encode(buf).map_err(std::io::Error::from)?;
        let mut offset = 0usize;
        poll_fn(|cx| {
            while offset < total {
                let n = ready!(Pin::new(&mut *io).poll_write(cx, &buf[offset..total]))?;
                if n == 0 {
                    return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                }
                offset += n;
            }
            ready!(Pin::new(&mut *io).poll_flush(cx))?;
            Poll::Ready(Ok(total))
        })
        .await
    }

    async unsafe fn recv_request_parts_async<'h, 'b: 'h, const N: usize>(
        io: &mut IO,
        buf: &mut [u8],
        request: &mut Request<'h, 'b, N>,
    ) -> Result<(usize, usize)> {
        // Cap HTTP Upgrade header size to bound slow-loris re-parsing work even
        // when callers supply large relay copy buffers (>= 32 KiB).
        const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;
        let total = buf.len().min(MAX_HANDSHAKE_BYTES);
        let mut offset = 0usize;

        poll_fn(|cx| {
            while offset < total {
                let n = {
                    let mut rbuf = ReadBuf::new(&mut buf[offset..total]);
                    ready!(Pin::new(&mut *io).poll_read(cx, &mut rbuf))?;
                    rbuf.filled().len()
                };
                if n == 0 {
                    return Poll::Ready(Err(HandshakeError::NotEnoughData.into()));
                }
                offset += n;
                // Safety: `rbuf` (the `&mut buf[offset..]` borrow) has ended; caller must not
                // mutate `buf` while `request` borrows from it upon `Ok`.
                let slice: &'b [u8] = &*(&buf[..offset] as *const [u8]);
                match request.decode(slice) {
                    Ok(decode_n) => return Poll::Ready(Ok((decode_n, offset))),
                    Err(ref e) if *e == HandshakeError::NotEnoughData => continue,
                    Err(e) => return Poll::Ready(Err(e.into())),
                }
            }
            Poll::Ready(Err(HandshakeError::NotEnoughCapacity.into()))
        })
        .await
    }

    /// Async version of [`recv_request`](Self::recv_request).
    ///
    /// # Safety
    ///
    /// Caller must not modify the buffer while `request` is in use,
    /// otherwise it is undefined behavior!
    pub async unsafe fn recv_request_async<'h, 'b: 'h, const N: usize>(
        io: &mut IO,
        buf: &mut [u8],
        request: &mut Request<'h, 'b, N>,
    ) -> Result<usize> {
        Self::recv_request_parts_async(io, buf, request)
            .await
            .map(|(decode_n, _)| decode_n)
    }

    /// Async version of [`accept`](Self::accept).
    pub async fn accept_async(
        mut io: IO,
        buf: &mut [u8],
        host: &str,
        path: &str,
    ) -> Result<Stream<IO, Role>> {
        let (sec_accept, leftover) = {
            let mut other_headers = HttpHeader::new_storage();
            let mut request = Request::new_storage(&mut other_headers);
            let (decode_n, total_read) =
                unsafe { Self::recv_request_parts_async(&mut io, buf, &mut request) }.await?;

            if !request.host.eq_ignore_ascii_case(host.as_bytes()) {
                return Err(HandshakeError::Manual("host mismatch").into());
            }

            if request.path != path.as_bytes() {
                return Err(HandshakeError::Manual("path mismatch").into());
            }

            let sec_accept = derive_accept_key(request.sec_key);
            let leftover = if total_read > decode_n {
                buf[decode_n..total_read].to_vec()
            } else {
                Vec::new()
            };
            (sec_accept, leftover)
        };

        let response = Response::new(&sec_accept);
        let _ = Self::send_response_async(&mut io, buf, &response).await?;

        Ok(Stream::new_with_pending(io, Role::new(), leftover))
    }
}
