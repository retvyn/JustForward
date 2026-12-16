//! Websocket stream.

mod read;
mod write;

mod ctrl;
mod detail;
mod special;
mod state;

cfg_if::cfg_if! {
    if #[cfg(feature = "async")] {
        mod async_read;
        mod async_write;
    }
}

use crate::role::RoleHelper;
use state::{HeartBeat, ReadState, WriteState};
use std::marker::PhantomData;

/// Direct read or write.
pub struct Direct {}

/// Wrapped read or write.
pub struct Guarded {}

/// Websocket stream.
pub struct Stream<IO, Role, Guard = Direct> {
    io: IO,
    role: Role,
    read_state: ReadState,
    write_state: WriteState,
    heartbeat: HeartBeat,
    pending_in: Option<(Vec<u8>, usize)>,
    write_shutdown: bool,
    __marker: PhantomData<Guard>,
}

impl<IO, Role, Guard> AsRef<IO> for Stream<IO, Role, Guard> {
    #[inline]
    fn as_ref(&self) -> &IO {
        &self.io
    }
}

impl<IO, Role, Guard> AsMut<IO> for Stream<IO, Role, Guard> {
    #[inline]
    fn as_mut(&mut self) -> &mut IO {
        &mut self.io
    }
}

impl<IO, Role, Guard> std::fmt::Debug for Stream<IO, Role, Guard> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream")
            .field("read_state", &self.read_state)
            .field("write_state", &self.write_state)
            .field("heartbeat", &self.heartbeat)
            .finish()
    }
}

impl<IO, Role> Stream<IO, Role> {
    /// Create websocket stream from IO source directly, without a handshake.
    #[inline]
    pub const fn new(io: IO, role: Role) -> Self {
        Stream {
            io,
            role,
            read_state: ReadState::new(),
            write_state: WriteState::new(),
            heartbeat: HeartBeat::new(),
            pending_in: None,
            write_shutdown: false,
            __marker: PhantomData,
        }
    }

    #[inline]
    pub(crate) fn new_with_pending(io: IO, role: Role, pending: Vec<u8>) -> Self {
        let pending_in = if pending.is_empty() {
            None
        } else {
            Some((pending, 0))
        };
        Stream {
            io,
            role,
            read_state: ReadState::new(),
            write_state: WriteState::new(),
            heartbeat: HeartBeat::new(),
            pending_in,
            write_shutdown: false,
            __marker: PhantomData,
        }
    }

    /// Convert to a guarded stream.
    #[inline]
    pub fn guard(self) -> Stream<IO, Role, Guarded> {
        Stream {
            io: self.io,
            role: self.role,
            read_state: self.read_state,
            write_state: self.write_state,
            heartbeat: self.heartbeat,
            pending_in: self.pending_in,
            write_shutdown: self.write_shutdown,
            __marker: PhantomData,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::frame::*;
    use crate::role::*;
    use std::io::{Read, Result, Write};

    pub struct LimitReadWriter {
        pub buf: Vec<u8>,
        pub rlimit: usize,
        pub wlimit: usize,
        pub cursor: usize,
    }

    impl Read for LimitReadWriter {
        fn read(&mut self, mut buf: &mut [u8]) -> Result<usize> {
            let to_read = std::cmp::min(buf.len(), self.rlimit);
            let left_data = self.buf.len() - self.cursor;
            if left_data == 0 {
                return Ok(0);
            }
            if left_data <= to_read {
                buf.write(&self.buf[self.cursor..]).unwrap();
                self.cursor = self.buf.len();
                return Ok(left_data);
            }

            buf.write(&self.buf[self.cursor..self.cursor + to_read]).unwrap();
            self.cursor += to_read;
            Ok(to_read)
        }
    }

    impl Write for LimitReadWriter {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            let len = std::cmp::min(buf.len(), self.wlimit);
            self.buf.write(&buf[..len])
        }

        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    pub fn make_head(opcode: OpCode, mask: Mask, len: usize) -> Vec<u8> {
        let mut tmp = vec![0; 14];
        let head = FrameHead::new(Fin::Y, opcode, mask, PayloadLen::from_num(len as u64));

        let head_len = head.encode(&mut tmp).unwrap();
        let mut head = Vec::new();
        let write_n = head.write(&tmp[..head_len]).unwrap();
        assert_eq!(write_n, head_len);
        head
    }

    pub fn make_data(len: usize) -> Vec<u8> {
        std::iter::repeat(rand::random::<u8>()).take(len).collect()
    }

    pub fn make_frame<R: RoleHelper>(opcode: OpCode, len: usize) -> (Vec<u8>, Vec<u8>) {
        make_frame_with_mask(opcode, R::new().mask_key(), len)
    }

    pub fn make_frame_with_mask(opcode: OpCode, mask: Mask, len: usize) -> (Vec<u8>, Vec<u8>) {
        let data = make_data(len);
        let mut data2 = data.clone();

        let mut frame = make_head(opcode, mask, len);
        let head_len = frame.len();

        frame.append(&mut data2);
        assert_eq!(frame.len(), len + head_len);

        (frame, data)
    }

    #[test]
    fn read_write_stream() {
        fn read_write<R: RoleHelper>(rlimit: usize, wlimit: usize, len: usize) {
            let io = LimitReadWriter {
                buf: Vec::new(),
                rlimit,
                wlimit,
                cursor: 0,
            };
            let mut stream = Stream::<_, R>::new(io, R::new());

            let data: Vec<u8> = std::iter::repeat(rand::random::<u8>()).take(len).collect();
            let mut data2: Vec<u8> = Vec::new();

            let mut buf = vec![0; 0x2000];
            let mut to_write = data.len();

            while to_write > 0 {
                let wbeg = data.len() - to_write;
                let n = loop {
                    let x = stream.write(&data[wbeg..]).unwrap();
                    if x != 0 {
                        break x;
                    }
                };

                let mut tmp: Vec<u8> = Vec::new();
                loop {
                    if stream.as_ref().cursor == stream.as_ref().buf.len() {
                        break;
                    }
                    let n = stream.read(&mut buf).unwrap();
                    tmp.write(&buf[..n]).unwrap();
                }

                assert_eq!(tmp.len(), n);
                assert_eq!(&data[wbeg..wbeg + n], &tmp);

                to_write -= n;
                data2.append(&mut tmp);
            }

            assert_eq!(&data, &data2);
        }

        for limit in 1..512 {
            for len in 1..=256 {
                read_write::<Client>(limit, 512 - limit, len);
                read_write::<Server>(limit, 512 - limit, len);
            }
        }
    }

    #[test]
    fn fragmented_masked_frame_preserves_mask_phase_and_ignores_pong() {
        let key = [0x12u8, 0x34, 0x56, 0x78];
        let payload: Vec<u8> = (0..257u32).map(|i| (i * 31 % 256) as u8).collect();
        let mut masked_payload = payload.clone();
        apply_mask4(key, &mut masked_payload);

        // Prepend an unsolicited Pong frame (must be silently skipped, not error!),
        // followed by a masked Binary frame, followed by a Close frame.
        let mut wire = make_head(OpCode::Pong, Mask::None, 4);
        wire.extend_from_slice(b"PONG");
        wire.extend_from_slice(&make_head(OpCode::Binary, Mask::Key(key), payload.len()));
        wire.extend_from_slice(&masked_payload);
        wire.extend_from_slice(&make_head(OpCode::Close, Mask::Key(key), 0));

        // Test unaligned chunk sizes (1, 3, 5, 7, 13) so every read splits across non-4-byte mask boundaries.
        for chunk in [1usize, 3, 5, 7, 13] {
            let io = LimitReadWriter {
                buf: wire.clone(),
                rlimit: chunk,
                wlimit: 0,
                cursor: 0,
            };
            let mut stream = Stream::new(io, Server::new()).guard();
            let mut out = Vec::new();
            let n = stream.read_to_end(&mut out).unwrap();
            assert_eq!(n, payload.len(), "chunk={chunk}");
            assert_eq!(out, payload, "mask phase corrupted for chunk={chunk}");
            assert!(stream.is_read_close());
        }
    }

    #[test]
    fn small_frame_coalesces_header_and_payload_into_single_write_call() {
        struct CountingWriter {
            writes: usize,
            buf: Vec<u8>,
        }
        impl Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> Result<usize> {
                self.writes += 1;
                self.buf.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> Result<()> {
                Ok(())
            }
        }

        let mut stream = Stream::new(
            CountingWriter {
                writes: 0,
                buf: Vec::new(),
            },
            Server::new(),
        )
        .guard();
        stream.write_all(b"hello coalesced websocket frame").unwrap();
        assert_eq!(
            stream.as_ref().writes,
            1,
            "header + small payload must coalesce into a single write syscall"
        );
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn async_handshake_fragmented_pipelined_ping_pong_and_close_eof() {
        use crate::endpoint::Endpoint;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Fragmented HTTP Upgrade request + pipelined client frame + Ping -> automatic Pong + Close EOF.
        let (srv_io, mut cli_io) = tokio::io::duplex(8192);

        let srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut ws = Endpoint::<_, Server>::accept_async(srv_io, &mut buf, "example.com", "/jf")
                .await
                .unwrap()
                .guard();

            // Read the pipelined payload that arrived in the same write as the HTTP Upgrade
            // (lightws requires read buffers >= 14 bytes for in-place frame header decoding).
            let mut first = [0u8; 32];
            let first_n = ws.read(&mut first).await.unwrap();
            assert_eq!(&first[..first_n], b"EARLY");

            // Read next (receives Ping + Close -> flushes Pong during poll_read and returns 0 EOF).
            let mut rest = [0u8; 32];
            let n = ws.read(&mut rest).await.unwrap();
            assert_eq!(n, 0);
            assert!(ws.is_read_close());
            ws.flush().await.unwrap();
            assert!(!ws.has_pending_pong());
        });

        let sec_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let part1 = b"GET /jf HTTP/1.1\r\nHost: EXAMPLE.COM\r\nUpgrade: websocket\r\n";
        let part2 = b"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

        cli_io.write_all(part1).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;

        // Pipeline a masked Binary("EARLY") frame immediately behind part2!
        let key = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut early_payload = b"EARLY".to_vec();
        apply_mask4(key, &mut early_payload);
        let mut combined = part2.to_vec();
        combined.extend_from_slice(&make_head(OpCode::Binary, Mask::Key(key), early_payload.len()));
        combined.extend_from_slice(&early_payload);
        cli_io.write_all(&combined).await.unwrap();

        // Read HTTP 101 response.
        let mut resp = vec![0u8; 512];
        let resp_n = cli_io.read(&mut resp).await.unwrap();
        let expected_accept = crate::handshake::derive_accept_key(sec_key.as_bytes());
        let resp_str = std::str::from_utf8(&resp[..resp_n]).unwrap();
        assert!(resp_str.contains("101 Switching Protocols"));
        assert!(resp_str.contains(std::str::from_utf8(&expected_accept).unwrap()));

        // Send masked Ping("hi!") + Close.
        let mut ping_payload = b"hi!".to_vec();
        apply_mask4(key, &mut ping_payload);
        let mut ctrl = make_head(OpCode::Ping, Mask::Key(key), ping_payload.len());
        ctrl.extend_from_slice(&ping_payload);
        ctrl.extend_from_slice(&make_head(OpCode::Close, Mask::Key(key), 0));
        cli_io.write_all(&ctrl).await.unwrap();

        // Server must reply with an unmasked Pong("hi!") frame!
        let mut pong = [0u8; 5];
        cli_io.read_exact(&mut pong).await.unwrap();
        let (head, head_n) = FrameHead::decode(&pong).unwrap();
        assert_eq!(head.opcode, OpCode::Pong);
        assert_eq!(head.length.to_num(), 3);
        assert_eq!(&pong[head_n..head_n + 3], b"hi!");

        srv_task.await.unwrap();
    }

    #[test]
    fn guarded_empty_write_does_not_loop_or_wedge_sync() {
        let io = LimitReadWriter {
            buf: Vec::new(),
            rlimit: 64,
            wlimit: 5,
            cursor: 0,
        };
        let mut stream = Stream::new(io, Server::new()).guard();

        // Empty write at clean frame boundary must return Ok(0) immediately and emit 0 bytes.
        assert_eq!(stream.write(&[]).unwrap(), 0);
        assert!(stream.as_ref().buf.is_empty());
        assert!(!stream.is_write_zero());

        // Subsequent non-empty write must succeed cleanly.
        stream.write_all(b"HELLO").unwrap();
        let mut reader = Stream::new(
            LimitReadWriter {
                buf: stream.as_ref().buf.clone(),
                rlimit: 7,
                wlimit: 0,
                cursor: 0,
            },
            Client::new(),
        )
        .guard();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"HELLO");

        // Empty write mid-WriteData must return Ok(0) and NOT wedge the stream in WriteZero.
        let io2 = LimitReadWriter {
            buf: Vec::new(),
            rlimit: 64,
            wlimit: 5,
            cursor: 0,
        };
        let mut direct = Stream::new(io2, Server::new());
        let first_n = direct.write(b"0123456789").unwrap();
        assert_eq!(first_n, 3); // 2-byte header + 3 payload bytes written; 7 payload bytes left in WriteData
        let mut guarded = direct.guard();
        assert_eq!(guarded.write(&[]).unwrap(), 0);
        assert!(!guarded.is_write_zero());
        guarded.write_all(&b"0123456789"[first_n..]).unwrap();

        let mut reader2 = Stream::new(
            LimitReadWriter {
                buf: guarded.as_ref().buf.clone(),
                rlimit: 7,
                wlimit: 0,
                cursor: 0,
            },
            Client::new(),
        )
        .guard();
        let mut out2 = Vec::new();
        reader2.read_to_end(&mut out2).unwrap();
        assert_eq!(out2, b"0123456789");
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn guarded_empty_write_does_not_loop_or_wedge_async() {
        use tokio::io::AsyncWriteExt;

        let mut ws = Stream::new(Vec::<u8>::new(), Server::new()).guard();
        assert_eq!(AsyncWriteExt::write(&mut ws, &[]).await.unwrap(), 0);
        assert!(ws.as_ref().is_empty());
        assert!(!ws.is_write_zero());

        AsyncWriteExt::write_all(&mut ws, b"WORLD").await.unwrap();
        let mut reader = Stream::new(
            LimitReadWriter {
                buf: ws.as_ref().clone(),
                rlimit: 7,
                wlimit: 0,
                cursor: 0,
            },
            Client::new(),
        )
        .guard();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"WORLD");
    }

    #[cfg(all(feature = "async", feature = "unsafe_auto_mask_write"))]
    #[tokio::test]
    async fn async_write_pending_does_not_double_mask_standard_or_fixed_client() {
        use std::io::IoSlice;
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncWrite, AsyncWriteExt};

        struct PendingLimitAsyncWriter {
            buf: Vec<u8>,
            polls: usize,
            chunk_limit: usize,
            vectored: bool,
        }

        impl PendingLimitAsyncWriter {
            fn write_slices(&mut self, cx: &mut Context<'_>, slices: &[&[u8]]) -> Poll<Result<usize>> {
                let poll_idx = self.polls;
                self.polls += 1;
                // Trigger Poll::Pending on the very first poll (before any header byte is written)
                // and again mid-header on poll #2.
                if poll_idx == 0 || poll_idx == 2 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let budget = if poll_idx == 1 { 2 } else { self.chunk_limit };
                let mut written = 0usize;
                for s in slices {
                    if written >= budget {
                        break;
                    }
                    let take = s.len().min(budget - written);
                    self.buf.extend_from_slice(&s[..take]);
                    written += take;
                }
                Poll::Ready(Ok(written))
            }
        }

        impl AsyncWrite for PendingLimitAsyncWriter {
            fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
                self.write_slices(cx, &[buf])
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<Result<usize>> {
                let refs: Vec<&[u8]> = bufs.iter().map(|s| &**s).collect();
                self.write_slices(cx, &refs)
            }

            fn is_write_vectored(&self) -> bool {
                self.vectored
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        async fn verify_role<R: RoleHelper + Unpin>(payload_len: usize, vectored: bool) {
            let original: Vec<u8> = (0..payload_len).map(|i| ((i * 37 + 11) % 256) as u8).collect();
            let input = original.clone();

            let io = PendingLimitAsyncWriter {
                buf: Vec::new(),
                polls: 0,
                chunk_limit: 113,
                vectored,
            };
            let mut ws = Stream::new(io, R::new()).guard();
            ws.write_all(&input).await.unwrap();
            assert!(
                ws.as_ref().polls >= 4,
                "expected Poll::Pending + partial header polls, got {}",
                ws.as_ref().polls
            );

            // Server decodes and unmasks the wire bytes; any double-masking would corrupt plaintext.
            let mut server = Stream::new(
                LimitReadWriter {
                    buf: ws.as_ref().buf.clone(),
                    rlimit: 19,
                    wlimit: 0,
                    cursor: 0,
                },
                Server::new(),
            )
            .guard();
            let mut decoded = Vec::new();
            server.read_to_end(&mut decoded).unwrap();
            assert_eq!(
                decoded, original,
                "payload corrupted after Poll::Pending (len={payload_len}, vectored={vectored})"
            );
        }

        for &(len, vectored) in &[(64, false), (64, true), (5000, false), (5000, true)] {
            verify_role::<StandardClient>(len, vectored).await;
            verify_role::<FixedMaskClient>(len, vectored).await;
        }
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn async_handshake_rejects_oversize_slow_loris_and_small_read_buf_returns_err() {
        use crate::endpoint::Endpoint;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Oversize WS upgrade (> 16 KiB) MUST fail with NotEnoughCapacity even with a 32 KiB caller buffer.
        let (srv_io, mut cli_io) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            let mut req = b"GET /jf HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
            req.extend(std::iter::repeat(b'A').take(20 * 1024));
            req.extend_from_slice(b"\r\n\r\n");
            let _ = cli_io.write_all(&req).await;
        });
        let mut big_buf = vec![0u8; 32 * 1024];
        let err = Endpoint::<_, Server>::accept_async(srv_io, &mut big_buf, "example.com", "/jf")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("capacity") || err.kind() == std::io::ErrorKind::InvalidData || err.kind() == std::io::ErrorKind::Other,
            "unexpected error for oversize upgrade: {err}"
        );
        writer.abort();

        // 2. Small read buffer (< 14 bytes) returns InvalidInput instead of panicking.
        let (srv_io2, _cli_io2) = tokio::io::duplex(64);
        let mut ws = Stream::new(srv_io2, Server::new()).guard();
        let mut tiny = [0u8; 8];
        let err = ws.read(&mut tiny).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn half_closed_ws_stream_drains_final_binary_and_ping_without_broken_pipe() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (srv_io, mut cli_io) = tokio::io::duplex(4096);
        let mut ws = Stream::new(srv_io, Server::new()).guard();

        // Simulate graceful half-close: server write half shuts down first while client still sends data.
        ws.shutdown().await.unwrap();

        // Client sends coalesced [Binary("FINAL_PAYLOAD"), Ping("hb"), Close].
        let key = [0x11, 0x22, 0x33, 0x44];
        let mut payload = b"FINAL_PAYLOAD".to_vec();
        apply_mask4(key, &mut payload);
        let mut ping = b"hb".to_vec();
        apply_mask4(key, &mut ping);

        let mut wire = make_head(OpCode::Binary, Mask::Key(key), payload.len());
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(&make_head(OpCode::Ping, Mask::Key(key), ping.len()));
        wire.extend_from_slice(&ping);
        wire.extend_from_slice(&make_head(OpCode::Close, Mask::Key(key), 0));
        cli_io.write_all(&wire).await.unwrap();

        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = ws.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"FINAL_PAYLOAD");
        assert!(ws.is_read_close());
    }
}
