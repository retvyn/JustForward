use std::io::{ErrorKind, Result};
use std::task::{Poll, ready};

use crate::error::HandshakeError;
use crate::handshake::Request;
use crate::handshake::Response;

pub fn send_response<'h, 'b: 'h, F, IO, const N: usize>(
    io: &mut IO,
    buf: &mut [u8],
    response: &Response<'h, 'b, N>,
    mut write: F,
) -> Poll<Result<usize>>
where
    F: FnMut(&mut IO, &[u8]) -> Poll<Result<usize>>,
{
    let total = match response.encode(buf) {
        Ok(n) => n,
        Err(e) => return Poll::Ready(Err(e.into())),
    };

    let mut offset = 0;

    while offset < total {
        let n = ready!(write(io, &buf[offset..total]))?;
        if n == 0 {
            return Poll::Ready(Err(ErrorKind::WriteZero.into()));
        }
        offset += n;
    }

    Poll::Ready(Ok(total))
}

pub unsafe fn recv_request_parts<'h, 'b: 'h, F, IO, const N: usize>(
    io: &mut IO,
    buf: &mut [u8],
    request: &mut Request<'h, 'b, N>,
    mut read: F,
) -> Poll<Result<(usize, usize)>>
where
    F: FnMut(&mut IO, &mut [u8]) -> Poll<Result<usize>>,
{
    let total = buf.len();
    let mut offset = 0;

    while offset < total {
        let n = ready!(read(io, &mut buf[offset..]))?;

        if n == 0 {
            return Poll::Ready(Err(HandshakeError::NotEnoughData.into()));
        }

        offset += n;

        // WARNING: `&mut buf[offset..]` has ended; caller must not modify `buf` while `request`
        // borrows from it upon `Ok`.
        let slice: &'b [u8] = &*(&buf[..offset] as *const [u8]);
        match request.decode(slice) {
            Ok(decode_n) => return Poll::Ready(Ok((decode_n, offset))),
            Err(ref e) if *e == HandshakeError::NotEnoughData => continue,
            Err(e) => return Poll::Ready(Err(e.into())),
        }
    }

    Poll::Ready(Err(HandshakeError::NotEnoughCapacity.into()))
}

pub unsafe fn recv_request<'h, 'b: 'h, F, IO, const N: usize>(
    io: &mut IO,
    buf: &mut [u8],
    request: &mut Request<'h, 'b, N>,
    read: F,
) -> Poll<Result<usize>>
where
    F: FnMut(&mut IO, &mut [u8]) -> Poll<Result<usize>>,
{
    recv_request_parts(io, buf, request, read).map_ok(|(decode_n, _)| decode_n)
}
