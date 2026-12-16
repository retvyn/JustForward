use std::io::{Error, ErrorKind, Result};
use std::task::{Poll, ready};

use super::super::state::{HeadStore, ReadState};
use super::super::{RoleHelper, Stream};
use super::min_len;

use crate::error::FrameError;
use crate::frame::mask::apply_mask4;
use crate::frame::{FrameHead, Mask, OpCode};

#[inline]
fn rotate_mask(mask: Mask, offset: usize) -> Mask {
    match mask {
        Mask::Key(mut key) => {
            key.rotate_left(offset & 3);
            Mask::Key(key)
        }
        other => other,
    }
}

#[inline]
fn read_pending_or_io<F, IO, Role, Guard>(
    stream: &mut Stream<IO, Role, Guard>,
    read: &mut F,
    dst: &mut [u8],
) -> Poll<Result<usize>>
where
    F: FnMut(&mut IO, &mut [u8]) -> Poll<Result<usize>>,
{
    if let Some((ref data, ref mut pos)) = stream.pending_in {
        let avail = data.len() - *pos;
        if avail > 0 {
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&data[*pos..*pos + take]);
            *pos += take;
            if *pos >= data.len() {
                stream.pending_in = None;
            }
            return Poll::Ready(Ok(take));
        }
        stream.pending_in = None;
    }
    read(&mut stream.io, dst)
}

pub fn read_some<F, IO, Role, Guard>(
    stream: &mut Stream<IO, Role, Guard>,
    mut read: F,
    buf: &mut [u8],
) -> Poll<Result<usize>>
where
    F: FnMut(&mut IO, &mut [u8]) -> Poll<Result<usize>>,
    Role: RoleHelper,
{
    if buf.len() < 14 {
        return Poll::Ready(Err(Error::new(
            ErrorKind::InvalidInput,
            "lightws read buffer must be at least 14 bytes",
        )));
    }

    loop {
        match stream.read_state {
            ReadState::Eof => return Poll::Ready(Ok(0)),
            ReadState::Close => return Poll::Ready(Ok(0)),
            ReadState::ReadHead(head_store) => {
                let head_store_len = head_store.rd_left();

                if !head_store.is_empty() {
                    let (left, _) = buf.split_at_mut(head_store_len);
                    left.copy_from_slice(head_store.read());
                }

                let read_n = ready!(read_pending_or_io(stream, &mut read, &mut buf[head_store_len..]))?;

                if read_n == 0 {
                    stream.read_state = ReadState::Eof;
                    return Poll::Ready(Ok(0));
                }

                stream.read_state = ReadState::ProcessBuf {
                    beg: 0,
                    end: read_n + head_store_len,
                    processed: 0,
                }
            }
            ReadState::ReadData { next, mask } => {
                let read_n = ready!(read_pending_or_io(stream, &mut read, buf))?;
                if read_n == 0 {
                    stream.read_state = ReadState::Eof;
                    return Poll::Ready(Ok(0));
                }
                let len = min_len(read_n, next);
                if let Mask::Key(key) = mask {
                    apply_mask4(key, &mut buf[..len]);
                }
                if next > read_n as u64 {
                    stream.read_state = ReadState::ReadData {
                        next: next - read_n as u64,
                        mask: rotate_mask(mask, len),
                    };
                    return Poll::Ready(Ok(read_n));
                } else {
                    stream.read_state = ReadState::ProcessBuf {
                        beg: len,
                        end: read_n,
                        processed: len,
                    }
                }
            }
            ReadState::ReadPing { next, mask } => {
                let read_n = {
                    let mut tmp = [0u8; 125];
                    let n = ready!(read_pending_or_io(stream, &mut read, &mut tmp[..next as usize]))?;
                    if n == 0 {
                        stream.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(0));
                    }
                    if let Mask::Key(key) = mask {
                        apply_mask4(key, &mut tmp[..n]);
                    }
                    let dst = stream.heartbeat.ping_store.write();
                    dst[..n].copy_from_slice(&tmp[..n]);
                    n
                };

                stream.heartbeat.ping_store.advance_wr_pos(read_n);

                if next == read_n as u8 {
                    stream.heartbeat.is_complete = true;
                    stream.heartbeat.pong_pending = true;
                    stream.read_state = ReadState::new();
                } else {
                    stream.read_state = ReadState::ReadPing {
                        next: next - read_n as u8,
                        mask: rotate_mask(mask, read_n),
                    };
                }
                return Poll::Ready(Ok(0));
            }
            ReadState::ReadPong { next } => {
                let mut discard = [0u8; 125];
                let read_n = ready!(read_pending_or_io(stream, &mut read, &mut discard[..next as usize]))?;
                if read_n == 0 {
                    stream.read_state = ReadState::Eof;
                    return Poll::Ready(Ok(0));
                }
                if next == read_n as u8 {
                    stream.read_state = ReadState::new();
                } else {
                    stream.read_state = ReadState::ReadPong {
                        next: next - read_n as u8,
                    };
                }
                return Poll::Ready(Ok(0));
            }
            ReadState::ProcessBuf {
                mut beg,
                end,
                mut processed,
            } => {
                let (
                    FrameHead {
                        opcode,
                        mask,
                        length,
                        ..
                    },
                    parse_n,
                ) = match FrameHead::decode(&buf[beg..end]) {
                    Ok(x) => x,
                    Err(ref e) if *e == FrameError::NotEnoughData => {
                        if beg == end {
                            stream.read_state = ReadState::new();
                        } else {
                            stream.read_state =
                                ReadState::ReadHead(HeadStore::new_with_data(&buf[beg..end]));
                        }
                        return Poll::Ready(Ok(processed));
                    }
                    Err(e) => return Poll::Ready(Err(e.into())),
                };
                beg += parse_n;

                let frame_len = length.to_num();
                let buf_len = end - beg;
                let data_len = min_len(buf_len, frame_len);

                match opcode {
                    OpCode::Text => {
                        return Poll::Ready(Err(FrameError::UnsupportedOpcode.into()));
                    }
                    OpCode::Pong => {
                        if frame_len > 125 {
                            return Poll::Ready(Err(FrameError::IllegalData.into()));
                        }
                        beg += data_len;
                        if frame_len > buf_len as u64 {
                            stream.read_state = ReadState::ReadPong {
                                next: frame_len as u8 - data_len as u8,
                            };
                            return Poll::Ready(Ok(processed));
                        }
                        stream.read_state = ReadState::ProcessBuf {
                            beg,
                            end,
                            processed,
                        };
                    }
                    OpCode::Binary | OpCode::Continue => {
                        if data_len != 0 {
                            if let Mask::Key(key) = mask {
                                apply_mask4(key, &mut buf[beg..beg + data_len]);
                            }
                            unsafe {
                                std::ptr::copy(
                                    buf.as_ptr().add(beg),
                                    buf.as_mut_ptr().add(processed),
                                    data_len,
                                );
                            };
                        }
                        beg += data_len;
                        processed += data_len;
                        if frame_len > buf_len as u64 {
                            stream.read_state = ReadState::ReadData {
                                next: frame_len - data_len as u64,
                                mask: rotate_mask(mask, data_len),
                            };
                            return Poll::Ready(Ok(processed));
                        }
                        stream.read_state = ReadState::ProcessBuf {
                            beg,
                            end,
                            processed,
                        };
                    }
                    OpCode::Ping => {
                        if frame_len > 125 {
                            return Poll::Ready(Err(FrameError::IllegalData.into()));
                        }
                        if data_len != 0 {
                            if let Mask::Key(key) = mask {
                                apply_mask4(key, &mut buf[beg..beg + data_len]);
                            }
                            stream
                                .heartbeat
                                .ping_store
                                .replace_with_data(&buf[beg..beg + data_len]);
                        } else {
                            stream.heartbeat.ping_store.reset();
                        }

                        beg += data_len;

                        if frame_len > buf_len as u64 {
                            stream.heartbeat.is_complete = false;
                            stream.read_state = ReadState::ReadPing {
                                next: frame_len as u8 - data_len as u8,
                                mask: rotate_mask(mask, data_len),
                            };
                            return Poll::Ready(Ok(processed));
                        }
                        stream.heartbeat.is_complete = true;
                        stream.heartbeat.pong_pending = true;
                        stream.read_state = ReadState::ProcessBuf {
                            beg,
                            end,
                            processed,
                        };
                    }
                    OpCode::Close => {
                        stream.read_state = ReadState::Close;
                        return Poll::Ready(Ok(processed));
                    }
                }
            }
        }
    }
}
