use std::io::{ErrorKind, IoSlice, Result};
use std::marker::PhantomData;
use std::task::{Poll, ready};

use super::super::state::{HeadStore, PongStore, WriteState};
use super::super::{RoleHelper, Stream};
use super::min_len;

use crate::frame::mask::{apply_mask4, new_mask_key};
use crate::frame::{Fin, FrameHead, Mask, OpCode, PayloadLen};

/// Coalesce frame header + payload into a single stack write when total size is at most 2 KiB
/// (avoiding rustls `write_vectored` Vec allocation and double-syscall overhead), or up to 4 KiB
/// whenever the underlying IO does not support true vectored writes.
const COALESCE_LIMIT: usize = 2048;
const COALESCE_BUF_SIZE: usize = 4096;

fn encode_pong_frame<Role: RoleHelper>(role: &mut Role, payload: &[u8]) -> PongStore {
    let mut store = PongStore::new();
    let mask = if Role::AUTO_MASK {
        let key = if Role::UPDATE_MASK_KEY {
            let key = new_mask_key();
            role.set_mask_key(key);
            key
        } else {
            role.mask_key().to_key()
        };
        Mask::Key(key)
    } else {
        role.mask_key()
    };

    let head = FrameHead::new(Fin::Y, OpCode::Pong, mask, PayloadLen::from_num(payload.len() as u64));
    let head_len = unsafe { head.encode_unchecked(store.as_mut()) };
    if !payload.is_empty() {
        let dst = &mut store.as_mut()[head_len..head_len + payload.len()];
        dst.copy_from_slice(payload);
        if let Mask::Key(key) = mask {
            apply_mask4(key, dst);
        }
    }
    store.set_wr_pos(head_len + payload.len());
    store
}

/// Flush any queued or in-flight `Pong` frame when at a clean write-frame boundary.
pub fn flush_pending_pong<F, IO, Role, Guard>(
    stream: &mut Stream<IO, Role, Guard>,
    mut write: F,
) -> Poll<Result<()>>
where
    F: FnMut(&mut IO, &[IoSlice]) -> Poll<Result<usize>>,
    Role: RoleHelper,
{
    if stream.heartbeat.pong_pending {
        let at_clean_boundary = matches!(&stream.write_state, WriteState::WriteHead(h) if h.is_empty());
        if at_clean_boundary {
            let payload_len = stream.heartbeat.ping_store.rd_left();
            let mut payload = [0u8; 125];
            payload[..payload_len].copy_from_slice(stream.heartbeat.ping_store.read());
            let store = encode_pong_frame(&mut stream.role, &payload[..payload_len]);
            stream.heartbeat.pong_pending = false;
            stream.write_state = WriteState::WritePong(store);
        }
    }

    while let WriteState::WritePong(ref mut store) = stream.write_state {
        if store.rd_left() == 0 {
            stream.write_state = WriteState::new();
            break;
        }
        let iovec = [IoSlice::new(store.read())];
        let write_n = ready!(write(&mut stream.io, &iovec))?;
        if write_n == 0 {
            stream.write_state = WriteState::WriteZero;
            return Poll::Ready(Err(ErrorKind::WriteZero.into()));
        }
        store.advance_rd_pos(write_n);
        if store.rd_left() == 0 {
            stream.write_state = WriteState::new();
            break;
        }
    }

    Poll::Ready(Ok(()))
}

pub fn write_some<F, IO, Role, Guard>(
    stream: &mut Stream<IO, Role, Guard>,
    mut write: F,
    buf: &[u8],
    is_vectored: bool,
) -> Poll<Result<usize>>
where
    F: FnMut(&mut IO, &[IoSlice]) -> Poll<Result<usize>>,
    Role: RoleHelper,
{
    if stream.has_pending_pong() {
        let can_send_pong = match &stream.write_state {
            WriteState::WritePong(..) => true,
            WriteState::WriteHead(h) => h.is_empty(),
            _ => false,
        };
        if can_send_pong {
            match ready!(flush_pending_pong(stream, &mut write)) {
                Ok(()) => {}
                Err(ref e) if e.kind() == ErrorKind::WriteZero => return Poll::Ready(Ok(0)),
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }

    match stream.write_state {
        // always returns 0
        WriteState::WriteZero => Poll::Ready(Ok(0)),
        WriteState::WritePong(_) => unreachable!("WritePong handled above"),
        // create a new frame
        WriteState::WriteHead(mut head_store) => {
            let frame_len = buf.len();

            if head_store.is_empty() {
                WriteFrameHead::<Role>::write_data_frame(&mut head_store, &mut stream.role, buf);
                // Persist `head_store` BEFORE polling `write`: under `unsafe_auto_mask_write`,
                // `write_data_frame` masks `buf` in-place, so if the IO returns `Poll::Pending`,
                // subsequent polls must reuse this encoded header instead of re-masking `buf`.
                stream.write_state = WriteState::WriteHead(head_store);
            }
            let head_slice = head_store.read();
            let head_len = head_slice.len();

            let write_n = if head_len + frame_len <= COALESCE_LIMIT || !is_vectored {
                let mut coalesced = [0u8; COALESCE_BUF_SIZE];
                let payload_take = frame_len.min(COALESCE_BUF_SIZE - head_len);
                coalesced[..head_len].copy_from_slice(head_slice);
                coalesced[head_len..head_len + payload_take].copy_from_slice(&buf[..payload_take]);
                let total = head_len + payload_take;
                ready!(write(&mut stream.io, &[IoSlice::new(&coalesced[..total])]))?
            } else {
                let iovec = [IoSlice::new(head_slice), IoSlice::new(buf)];
                ready!(write(&mut stream.io, &iovec))?
            };

            if write_n == 0 {
                stream.write_state = WriteState::WriteZero;
                return Poll::Ready(Ok(0));
            }

            if write_n < head_len {
                head_store.advance_rd_pos(write_n);
                stream.write_state = WriteState::WriteHead(head_store);
                return Poll::Ready(Ok(0));
            }

            let write_n = write_n - head_len;

            if write_n == frame_len {
                stream.write_state = WriteState::new();
            } else {
                stream.write_state = WriteState::WriteData((frame_len - write_n) as u64);
            }

            Poll::Ready(Ok(write_n))
        }
        // continue to write to the same frame
        WriteState::WriteData(next) => {
            let len = min_len(buf.len(), next);
            let write_n = ready!(write(&mut stream.io, &[IoSlice::new(&buf[..len])]))?;
            if write_n == 0 {
                stream.write_state = WriteState::WriteZero;
                return Poll::Ready(Ok(0));
            }
            if next == write_n as u64 {
                stream.write_state = WriteState::new()
            } else {
                stream.write_state = WriteState::WriteData(next - write_n as u64)
            }
            Poll::Ready(Ok(write_n))
        }
    }
}

struct WriteFrameHead<Role: RoleHelper> {
    _marker: PhantomData<Role>,
}

trait WriteFrameHeadTrait<R> {
    fn write_data_frame(_: &mut HeadStore, _: &mut R, _: &[u8]);
}

cfg_if::cfg_if! {
    if #[cfg(feature = "unsafe_auto_mask_write")] {
        use crate::bleed::const_cast;
    }
}

impl<Role: RoleHelper> WriteFrameHeadTrait<Role> for WriteFrameHead<Role> {
    #[inline]
    fn write_data_frame(store: &mut HeadStore, role: &mut Role, buf: &[u8]) {
        #[cfg(feature = "unsafe_auto_mask_write")]
        if Role::AUTO_MASK {
            let key = if Role::UPDATE_MASK_KEY {
                let key = new_mask_key();
                role.set_mask_key(key);
                key
            } else {
                role.mask_key().to_key()
            };

            unsafe {
                let buf = const_cast(buf);
                let buf = std::hint::black_box(buf);
                apply_mask4(key, buf);
            }

            let head = FrameHead::new(
                Fin::Y,
                OpCode::Binary,
                Mask::Key(key),
                PayloadLen::from_num(buf.len() as u64),
            );
            let n = unsafe { head.encode_unchecked(store.as_mut()) };
            store.set_wr_pos(n);
            return;
        }

        let head = FrameHead::new(
            Fin::Y,
            OpCode::Binary,
            role.mask_key(),
            PayloadLen::from_num(buf.len() as u64),
        );
        let n = unsafe { head.encode_unchecked(store.as_mut()) };
        store.set_wr_pos(n);
    }
}

#[cfg(all(test, feature = "unsafe_auto_mask_write"))]
mod test {
    use super::*;
    use crate::bleed::Store;
    use crate::role::*;

    fn auto_mask<R: RoleHelper>(role: &mut R, buf: &[u8]) {
        let mut store = Store::new();
        WriteFrameHead::<R>::write_data_frame(&mut store, role, buf)
    }

    #[test]
    fn auto_mask_active() {
        for i in 0..4096 {
            let mut buf: Vec<u8> = std::iter::repeat(rand::random::<u8>()).take(i).collect();
            let buf2 = buf.clone();
            assert_eq!(buf.len(), i);

            let mut role = StandardClient::new();

            for _ in 0..8 {
                auto_mask(&mut role, &buf2);
                let key = role.mask_key().to_key();
                apply_mask4(key, &mut buf);
                assert_eq!(buf, buf2);
            }
        }
    }

    #[test]
    fn auto_mask_active2() {
        for i in 0..4096 {
            let mut buf: Vec<u8> = std::iter::repeat(rand::random::<u8>()).take(i).collect();
            let buf2 = buf.clone();
            assert_eq!(buf.len(), i);

            let mut role = FixedMaskClient::new();
            let key = role.mask_key().to_key();

            for _ in 0..8 {
                auto_mask(&mut role, &buf2);
                assert_eq!(key, role.mask_key().to_key());

                apply_mask4(key, &mut buf);
                assert_eq!(buf, buf2);
            }
        }
    }

    #[test]
    fn auto_mask_inactive() {
        for i in 0..4096 {
            let buf: Vec<u8> = std::iter::repeat(rand::random::<u8>()).take(i).collect();
            let buf2 = buf.clone();
            assert_eq!(buf.len(), i);

            let mut client = Client::new();
            let mut server = Server::new();

            for _ in 0..8 {
                auto_mask(&mut client, &buf2);
                assert_eq!(buf, buf2);
            }

            for _ in 0..8 {
                auto_mask(&mut server, &buf2);
                assert_eq!(buf, buf2);
            }
        }
    }
}
