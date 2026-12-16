use std::future::poll_fn;
use std::io::{ErrorKind, Result};
use std::pin::Pin;
use std::task::{Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Endpoint;

use crate::error::HandshakeError;
use crate::handshake::{derive_accept_key, new_sec_key};
use crate::handshake::{HttpHeader, Request, Response};
use crate::role::ClientRole;
use crate::stream::Stream;

impl<IO: AsyncRead + AsyncWrite + Unpin, Role: ClientRole> Endpoint<IO, Role> {
    /// Async version of [`send_request`](Self::send_request).
    pub async fn send_request_async<'h, 'b: 'h, const N: usize>(
        io: &mut IO,
        buf: &mut [u8],
        request: &Request<'h, 'b, N>,
    ) -> Result<usize> {
        let total = request.encode(buf).map_err(std::io::Error::from)?;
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

    async unsafe fn recv_response_parts_async<'h, 'b: 'h, const N: usize>(
        io: &mut IO,
        buf: &mut [u8],
        response: &mut Response<'h, 'b, N>,
    ) -> Result<(usize, usize)> {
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
                // mutate `buf` while `response` borrows from it upon `Ok`.
                let slice: &'b [u8] = &*(&buf[..offset] as *const [u8]);
                match response.decode(slice) {
                    Ok(decode_n) => return Poll::Ready(Ok((decode_n, offset))),
                    Err(ref e) if *e == HandshakeError::NotEnoughData => continue,
                    Err(e) => return Poll::Ready(Err(e.into())),
                }
            }
            Poll::Ready(Err(HandshakeError::NotEnoughCapacity.into()))
        })
        .await
    }

    /// Async version of [`recv_response`](Self::recv_response).
    ///
    /// # Safety
    ///
    /// Caller must not modify the buffer while `response` is in use,
    /// otherwise it is undefined behavior!
    pub async unsafe fn recv_response_async<'h, 'b: 'h, const N: usize>(
        io: &mut IO,
        buf: &mut [u8],
        response: &mut Response<'h, 'b, N>,
    ) -> Result<usize> {
        Self::recv_response_parts_async(io, buf, response)
            .await
            .map(|(decode_n, _)| decode_n)
    }

    /// Async version of [`connect`](Self::connect).
    pub async fn connect_async(
        mut io: IO,
        buf: &mut [u8],
        host: &str,
        path: &str,
    ) -> Result<Stream<IO, Role>> {
        let sec_key = new_sec_key();
        let sec_accept = derive_accept_key(&sec_key);

        let request = Request::new(path.as_bytes(), host.as_bytes(), &sec_key);
        let _ = Self::send_request_async(&mut io, buf, &request).await?;

        let leftover = {
            let mut other_headers = HttpHeader::new_storage();
            let mut response = Response::new_storage(&mut other_headers);
            let (decode_n, total_read) =
                unsafe { Self::recv_response_parts_async(&mut io, buf, &mut response) }.await?;

            if response.sec_accept != sec_accept {
                return Err(HandshakeError::SecWebSocketAccept.into());
            }

            if total_read > decode_n {
                buf[decode_n..total_read].to_vec()
            } else {
                Vec::new()
            }
        };

        Ok(Stream::new_with_pending(io, Role::new(), leftover))
    }
}
