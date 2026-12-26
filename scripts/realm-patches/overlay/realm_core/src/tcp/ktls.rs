//! Linux Kernel TLS (kTLS) offload and zero-copy `splice(2)` integration for rustls.

#[cfg(feature = "transport")]
pub use cork::CorkStream;

#[cfg(feature = "transport")]
mod cork {
    use std::{io, pin::Pin, task::{Context, Poll, ready}};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    enum State {
        ReadHeader { header_buf: [u8; 5], offset: usize },
        ReadPayload { msg_size: usize, offset: usize },
        FlushPending { data: [u8; 5], pos: usize, len: usize },
        Passthrough,
    }

    pub struct CorkStream<IO> { pub io: IO, pub corked: bool, state: State }

    impl<IO> CorkStream<IO> {
        pub fn new(io: IO) -> Self { Self { io, corked: false, state: State::ReadHeader { header_buf: [0; 5], offset: 0 } } }
        #[allow(dead_code)] pub fn is_clean_boundary(&self) -> bool { matches!(self.state, State::ReadHeader { offset: 0, .. }) }
        pub fn set_passthrough(&mut self) {
            self.corked = false;
            self.state = match self.state {
                State::ReadHeader { header_buf, offset } if offset > 0 => State::FlushPending { data: header_buf, pos: 0, len: offset },
                State::FlushPending { data, pos, len } if pos < len => State::FlushPending { data, pos, len },
                _ => State::Passthrough,
            };
        }
    }

    #[inline]
    pub(crate) fn decode_tls_record_header(b: [u8; 5]) -> Option<usize> {
        if !(20..=24).contains(&b[0]) || b[1] != 0x03 || b[2] > 0x04 { return None; }
        let len = u16::from_be_bytes([b[3], b[4]]) as usize;
        (len <= 18_432).then_some(len)
    }

    impl<IO: AsyncRead + Unpin> AsyncRead for CorkStream<IO> {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            loop {
                match &mut this.state {
                    State::ReadHeader { header_buf, offset } => {
                        if *offset == 0 && this.corked { return Poll::Ready(Ok(())); }
                        if buf.remaining() < 5 {
                            this.state = if *offset > 0 { State::FlushPending { data: *header_buf, pos: 0, len: *offset } } else { State::Passthrough };
                            continue;
                        }
                        let mut rest = ReadBuf::new(&mut header_buf[*offset..]);
                        ready!(Pin::new(&mut this.io).poll_read(cx, &mut rest))?;
                        let n = rest.filled().len();
                        *offset += n;
                        if n == 0 { buf.put_slice(&header_buf[..*offset]); this.state = State::Passthrough; return Poll::Ready(Ok(())); }
                        if *offset == 5 {
                            buf.put_slice(&header_buf[..]);
                            match decode_tls_record_header(*header_buf) {
                                Some(len) if len > 0 => this.state = State::ReadPayload { msg_size: len, offset: 0 },
                                Some(_) => *offset = 0,
                                None => this.state = State::Passthrough,
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                    State::FlushPending { data, pos, len } => {
                        if *len <= *pos { this.state = State::Passthrough; continue; }
                        let take = (*len - *pos).min(buf.remaining());
                        if take == 0 { return Poll::Ready(Ok(())); }
                        buf.put_slice(&data[*pos..*pos + take]);
                        *pos += take;
                        if *pos >= *len { this.state = State::Passthrough; }
                        return Poll::Ready(Ok(()));
                    }
                    State::ReadPayload { msg_size, offset } => {
                        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
                        let (n, init) = { let mut sub = buf.take(*msg_size - *offset); ready!(Pin::new(&mut this.io).poll_read(cx, &mut sub))?; (sub.filled().len(), sub.initialized().len()) };
                        // SAFETY: `sub` came from `buf.take(...)` and initialized `init` bytes.
                        unsafe { buf.assume_init(init); }
                        buf.advance(n);
                        *offset += n;
                        if n == 0 { this.state = State::Passthrough; } else if *offset >= *msg_size { this.state = State::ReadHeader { header_buf: [0; 5], offset: 0 }; }
                        return Poll::Ready(Ok(()));
                    }
                    State::Passthrough => return Pin::new(&mut this.io).poll_read(cx, buf),
                }
            }
        }
    }

    impl<IO: AsyncWrite + Unpin> AsyncWrite for CorkStream<IO> {
        #[inline] fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> { Pin::new(&mut self.io).poll_write(cx, b) }
        #[inline] fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> { Pin::new(&mut self.io).poll_write_vectored(cx, b) }
        #[inline] fn is_write_vectored(&self) -> bool { self.io.is_write_vectored() }
        #[inline] fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.io).poll_flush(cx) }
        #[inline] fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.io).poll_shutdown(cx) }
    }
}

#[cfg(feature = "transport")]
const MSG_KEY_UPDATE: u8 = 24;

#[cfg(feature = "transport")]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn contains_key_update_handshake_msg(record: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < record.len() {
        if record[pos] == MSG_KEY_UPDATE { return true; }
        if pos + 4 > record.len() { break; }
        let len = ((record[pos + 1] as usize) << 16) | ((record[pos + 2] as usize) << 8) | (record[pos + 3] as usize);
        match pos.checked_add(4 + len) { Some(next) if next > pos => pos = next, _ => break }
    }
    false
}

#[cfg(all(target_os = "linux", feature = "transport"))]
mod linux_impl {
    use std::collections::VecDeque;
    use std::io::{self, Error, ErrorKind, Result};
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::pin::Pin;
    use std::sync::{Mutex, OnceLock, atomic::{AtomicBool, Ordering}};
    use std::task::{Context, Poll, ready};
    use std::time::Duration;

    use kaminari::{nop::{NopAccept, NopConnect}, tls::{TlsAccept, TlsConnect, rustls::{CipherSuite, Connection, ConnectionTrafficSecrets, ProtocolVersion}, tokio_rustls}};
    use realm_io::AsyncRawIO;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
    use tokio::net::TcpStream;

    use super::{CorkStream, MSG_KEY_UPDATE, contains_key_update_handshake_msg};

    const SOL_TCP: libc::c_int = 6;
    const TCP_ULP: libc::c_int = 31;
    const SOL_TLS: libc::c_int = 282;
    const TLS_TX: libc::c_int = 1;
    const TLS_RX: libc::c_int = 2;
    const TLS_SET_RECORD_TYPE: libc::c_int = 1;
    const TLS_GET_RECORD_TYPE: libc::c_int = 2;
    const TLS_1_2: u16 = 0x0303;
    const TLS_1_3: u16 = 0x0304;
    const CIPHER_AES128: u16 = 51;
    const CIPHER_AES256: u16 = 52;
    const CIPHER_CHACHA: u16 = 54;
    const REC_ALERT: u8 = 0x15;
    const REC_HANDSHAKE: u8 = 0x16;
    const REC_APP_DATA: u8 = 0x17;
    const MAX_DRAINED_RUSTLS_BYTES: usize = 256 * 1024;

    #[repr(C)] #[derive(Clone, Copy)] struct TlsCryptoInfo { version: u16, cipher_type: u16 }
    #[repr(C)] #[derive(Clone, Copy)] struct Tls12Aes128 { info: TlsCryptoInfo, iv: [u8; 8], key: [u8; 16], salt: [u8; 4], rec_seq: [u8; 8] }
    #[repr(C)] #[derive(Clone, Copy)] struct Tls12Aes256 { info: TlsCryptoInfo, iv: [u8; 8], key: [u8; 32], salt: [u8; 4], rec_seq: [u8; 8] }
    #[repr(C)] #[derive(Clone, Copy)] struct Tls12ChaCha { info: TlsCryptoInfo, iv: [u8; 12], key: [u8; 32], rec_seq: [u8; 8] }
    enum KernelCryptoInfo { Aes128(Tls12Aes128), Aes256(Tls12Aes256), ChaCha(Tls12ChaCha) }

    #[inline]
    pub(super) fn aes_gcm_ktls_iv(version: ProtocolVersion, iv: &[u8]) -> ([u8; 4], [u8; 8]) {
        let (mut salt, mut tail) = ([0; 4], [0; 8]);
        salt.copy_from_slice(&iv[..4]); tail.copy_from_slice(&iv[4..12]);
        if version == ProtocolVersion::TLSv1_2 { tail = [(tail[0] ^ 0x80) & 0x80, 0, 0, 0, 0, 0, 0, 0]; }
        (salt, tail)
    }

    impl KernelCryptoInfo {
        fn aes128(v: u16, key: [u8; 16], salt: [u8; 4], iv: [u8; 8], rec_seq: [u8; 8]) -> Self { Self::Aes128(Tls12Aes128 { info: TlsCryptoInfo { version: v, cipher_type: CIPHER_AES128 }, iv, key, salt, rec_seq }) }
        fn aes256(v: u16, key: [u8; 32], salt: [u8; 4], iv: [u8; 8], rec_seq: [u8; 8]) -> Self { Self::Aes256(Tls12Aes256 { info: TlsCryptoInfo { version: v, cipher_type: CIPHER_AES256 }, iv, key, salt, rec_seq }) }
        fn chacha(v: u16, key: [u8; 32], iv: [u8; 12], rec_seq: [u8; 8]) -> Self { Self::ChaCha(Tls12ChaCha { info: TlsCryptoInfo { version: v, cipher_type: CIPHER_CHACHA }, iv, key, rec_seq }) }
        fn as_ptr_len(&self) -> (*const libc::c_void, libc::socklen_t) {
            match self {
                Self::Aes128(v) => (v as *const _ as *const _, std::mem::size_of::<Tls12Aes128>() as _),
                Self::Aes256(v) => (v as *const _ as *const _, std::mem::size_of::<Tls12Aes256>() as _),
                Self::ChaCha(v) => (v as *const _ as *const _, std::mem::size_of::<Tls12ChaCha>() as _),
            }
        }
        fn from_rustls(version: ProtocolVersion, (seq, secrets): (u64, ConnectionTrafficSecrets)) -> Result<Self> {
            let kver = match version { ProtocolVersion::TLSv1_2 => TLS_1_2, ProtocolVersion::TLSv1_3 => TLS_1_3, _ => return Err(Error::new(ErrorKind::Unsupported, "unsupported TLS version")) };
            let (seq_be, bad) = (seq.to_be_bytes(), || Error::new(ErrorKind::InvalidData, "invalid kTLS key/IV length"));
            match secrets {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                    if iv.as_ref().len() != 12 { return Err(bad()); }
                    let (s, t) = aes_gcm_ktls_iv(version, iv.as_ref());
                    match key.as_ref().try_into() { Ok(k) => Ok(Self::aes128(kver, k, s, t, seq_be)), Err(_) => Ok(Self::aes256(kver, key.as_ref().try_into().map_err(|_| bad())?, s, t, seq_be)) }
                }
                ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                    if iv.as_ref().len() != 12 { return Err(bad()); }
                    let (s, t) = aes_gcm_ktls_iv(version, iv.as_ref());
                    Ok(Self::aes256(kver, key.as_ref().try_into().map_err(|_| bad())?, s, t, seq_be))
                }
                ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => Ok(Self::chacha(kver, key.as_ref().try_into().map_err(|_| bad())?, iv.as_ref().try_into().map_err(|_| bad())?, seq_be)),
                _ => Err(Error::new(ErrorKind::Unsupported, "unsupported kTLS cipher")),
            }
        }
    }

    fn setup_ulp(fd: RawFd) -> Result<()> {
        // SAFETY: fd is an open TCP socket and b"tls\0" is a valid 4-byte NUL-terminated buffer.
        if unsafe { libc::setsockopt(fd, SOL_TCP, TCP_ULP, b"tls\0".as_ptr().cast(), 4) } < 0 { return Err(Error::last_os_error()); }
        Ok(())
    }

    fn setup_tls_dir(fd: RawFd, dir: libc::c_int, info: &KernelCryptoInfo) -> Result<()> {
        let (ptr, len) = info.as_ptr_len();
        // SAFETY: fd is an open TCP socket with TLS ULP; ptr points to a valid repr(C) struct of len bytes.
        if unsafe { libc::setsockopt(fd, SOL_TLS, dir, ptr, len) } < 0 { return Err(Error::last_os_error()); }
        Ok(())
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct KernelKtlsSupport { pub tls12_aes128: bool, pub tls12_aes256: bool, pub tls12_chacha20: bool, pub tls13_aes128: bool, pub tls13_aes256: bool, pub tls13_chacha20: bool }

    impl KernelKtlsSupport {
        pub fn any_supported(&self) -> bool { self.tls12_aes128 || self.tls12_aes256 || self.tls12_chacha20 || self.tls13_aes128 || self.tls13_aes256 || self.tls13_chacha20 }
        pub fn is_compatible(&self, version: ProtocolVersion, suite: CipherSuite) -> bool {
            use CipherSuite::*;
            match (version, suite) {
                (ProtocolVersion::TLSv1_3, TLS13_AES_128_GCM_SHA256) => self.tls13_aes128,
                (ProtocolVersion::TLSv1_3, TLS13_AES_256_GCM_SHA384) => self.tls13_aes256,
                (ProtocolVersion::TLSv1_3, TLS13_CHACHA20_POLY1305_SHA256) => self.tls13_chacha20,
                (ProtocolVersion::TLSv1_2, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) => self.tls12_aes128,
                (ProtocolVersion::TLSv1_2, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) => self.tls12_aes256,
                (ProtocolVersion::TLSv1_2, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256) => self.tls12_chacha20,
                _ => false,
            }
        }
    }

    fn probe_cipher(info: &KernelCryptoInfo) -> bool {
        let Ok(lis) = std::net::TcpListener::bind("127.0.0.1:0") else { return false; };
        let Ok(addr) = lis.local_addr() else { return false; };
        let Ok(cli) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) else { return false; };
        let Ok((_srv, _)) = lis.accept() else { return false; };
        let fd = cli.as_raw_fd();
        setup_ulp(fd).is_ok() && setup_tls_dir(fd, TLS_TX, info).is_ok() && setup_tls_dir(fd, TLS_RX, info).is_ok()
    }

    pub fn kernel_ktls_support() -> KernelKtlsSupport {
        static SUPPORT: OnceLock<KernelKtlsSupport> = OnceLock::new();
        *SUPPORT.get_or_init(|| {
            let p128 = |v| probe_cipher(&KernelCryptoInfo::aes128(v, [0; 16], [0; 4], [0; 8], [0; 8]));
            let p256 = |v| probe_cipher(&KernelCryptoInfo::aes256(v, [0; 32], [0; 4], [0; 8], [0; 8]));
            let pcc = |v| probe_cipher(&KernelCryptoInfo::chacha(v, [0; 32], [0; 12], [0; 8]));
            let (t13, t12) = (p128(TLS_1_3), p128(TLS_1_2));
            if !t13 && !t12 { return KernelKtlsSupport::default(); }
            KernelKtlsSupport { tls12_aes128: t12, tls12_aes256: p256(TLS_1_2), tls12_chacha20: pcc(TLS_1_2), tls13_aes128: t13, tls13_aes256: p256(TLS_1_3), tls13_chacha20: pcc(TLS_1_3) }
        })
    }

    #[repr(C, align(8))] struct AlignedCmsgBuf([u8; 64]);

    fn send_close_notify(fd: RawFd) -> Result<()> {
        let (mut alert, mut cbuf) = ([1u8, 0u8], AlignedCmsgBuf([0; 64]));
        let mut iov = libc::iovec { iov_base: alert.as_mut_ptr().cast(), iov_len: 2 };
        // SAFETY: CMSG_SPACE is a pure alignment calculation.
        let space = unsafe { libc::CMSG_SPACE(1) } as usize;
        if space > cbuf.0.len() { return Err(Error::other("kTLS cmsg buffer too small")); }
        // SAFETY: libc::msghdr is a plain C POD struct.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov; msg.msg_iovlen = 1 as _; msg.msg_control = cbuf.0.as_mut_ptr().cast(); msg.msg_controllen = space as _;
        // SAFETY: msg.msg_control points to aligned cbuf with capacity >= CMSG_SPACE(1).
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() { return Err(Error::other("CMSG_FIRSTHDR null")); }
        // SAFETY: cmsg is non-null inside cbuf with room for 1 payload byte.
        unsafe { (*cmsg).cmsg_level = SOL_TLS; (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE; (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _; *libc::CMSG_DATA(cmsg) = REC_ALERT; }
        loop {
            // SAFETY: fd is an open socket; msg references live stack iov/cmsg buffers.
            if unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) } >= 0 { return Ok(()); }
            let e = Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted { continue; }
            if e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EAGAIN) { return Err(ErrorKind::WouldBlock.into()); }
            return Err(e);
        }
    }

    enum Ctrl { Continue, WouldBlock, AppData(Vec<u8>), Eof, Err(Error) }

    fn recv_ktls_record(stream: &TcpStream, data_buf: &mut [u8]) -> Result<(usize, Option<u8>, libc::c_int)> {
        let fd = stream.as_raw_fd();
        stream.try_io(Interest::READABLE, || loop {
            let mut iov = libc::iovec { iov_base: data_buf.as_mut_ptr().cast(), iov_len: data_buf.len() };
            let mut cbuf = AlignedCmsgBuf([0; 64]);
            // SAFETY: libc::msghdr is a plain C POD struct.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov; msg.msg_iovlen = 1 as _; msg.msg_control = cbuf.0.as_mut_ptr().cast(); msg.msg_controllen = cbuf.0.len() as _;
            // SAFETY: fd is open; msg references live mutable data_buf and aligned cbuf.
            let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
            if n < 0 {
                let e = Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted { continue; }
                if e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EAGAIN) { return Err(ErrorKind::WouldBlock.into()); }
                return Err(e);
            }
            let mut rec = None;
            // SAFETY: msg was populated by recvmsg with aligned cbuf.
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            while !cmsg.is_null() {
                // SAFETY: cmsg is inside cbuf; cmsg_len >= CMSG_LEN(1) guarantees 1 payload byte.
                unsafe {
                    if (*cmsg).cmsg_level == SOL_TLS && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE && ((*cmsg).cmsg_len as usize) >= (libc::CMSG_LEN(1) as usize) {
                        rec = Some(*libc::CMSG_DATA(cmsg)); break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            return Ok((n as usize, rec, msg.msg_flags));
        })
    }

    #[inline(never)]
    fn drain_control(stream: &TcpStream, draining_hs: &AtomicBool) -> Ctrl {
        let (mut buf, mut chunks) = ([0u8; 16384], 0usize);
        loop {
            let (len, rec, flags) = match recv_ktls_record(stream, &mut buf) {
                Ok(v) => v,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ctrl::WouldBlock,
                Err(e) => return Ctrl::Err(e),
            };
            if len == 0 { draining_hs.store(false, Ordering::Release); return if rec == Some(REC_APP_DATA) { Ctrl::Continue } else { Ctrl::Eof }; }
            let more = (flags & libc::MSG_EOR) == 0 && (len == buf.len() || (flags & libc::MSG_TRUNC) != 0);
            match rec {
                Some(REC_HANDSHAKE) => {
                    if !draining_hs.load(Ordering::Acquire) && (buf[0] == MSG_KEY_UPDATE || contains_key_update_handshake_msg(&buf[..len])) {
                        draining_hs.store(false, Ordering::Release); return Ctrl::Err(Error::new(ErrorKind::ConnectionReset, "TLS 1.3 KeyUpdate on kTLS"));
                    }
                    if more {
                        chunks += 1;
                        if chunks >= 8 { draining_hs.store(false, Ordering::Release); return Ctrl::Err(Error::new(ErrorKind::InvalidData, "kTLS control chunk limit")); }
                        draining_hs.store(true, Ordering::Release); continue;
                    }
                    draining_hs.store(false, Ordering::Release); return Ctrl::Continue;
                }
                Some(REC_ALERT) => {
                    draining_hs.store(false, Ordering::Release);
                    if len < 2 { return Ctrl::Err(Error::new(ErrorKind::InvalidData, "truncated TLS alert")); }
                    return match (buf[0], buf[1]) {
                        (1, 0) => Ctrl::Eof,
                        (2, d) => Ctrl::Err(Error::new(ErrorKind::ConnectionAborted, format!("fatal TLS alert {d}"))),
                        (1, _) => Ctrl::Continue,
                        (l, d) => Ctrl::Err(Error::new(ErrorKind::InvalidData, format!("invalid TLS alert {l}/{d}"))),
                    };
                }
                Some(REC_APP_DATA) | None => { draining_hs.store(false, Ordering::Release); return Ctrl::AppData(buf[..len].to_vec()); }
                Some(_) => { draining_hs.store(false, Ordering::Release); return Ctrl::Continue; }
            }
        }
    }

    pub struct KtlsStream { inner: TcpStream, read_closed: AtomicBool, write_closed: AtomicBool, draining_handshake: AtomicBool, pending_app_data: Mutex<VecDeque<u8>> }

    impl KtlsStream {
        pub fn new(inner: TcpStream) -> Self { Self { inner, read_closed: AtomicBool::new(false), write_closed: AtomicBool::new(false), draining_handshake: AtomicBool::new(false), pending_app_data: Mutex::new(VecDeque::new()) } }
        fn drain_pending(&self, buf: &mut ReadBuf<'_>) -> usize {
            if buf.remaining() == 0 { return 0; }
            let mut q = self.pending_app_data.lock().unwrap_or_else(|e| e.into_inner());
            let mut copied = 0;
            while buf.remaining() > 0 && !q.is_empty() {
                let take = { let (h, t) = q.as_slices(); let s = if !h.is_empty() { h } else { t }; let n = s.len().min(buf.remaining()); buf.put_slice(&s[..n]); n };
                q.drain(..take); copied += take;
            }
            copied
        }
        fn handle_eio(&self, cx: &mut Context<'_>, iters: &mut usize) -> Option<Poll<Result<bool>>> {
            match drain_control(&self.inner, &self.draining_handshake) {
                Ctrl::Continue => { *iters += 1; if *iters >= 32 { cx.waker().wake_by_ref(); Some(Poll::Pending) } else { None } }
                Ctrl::WouldBlock => None,
                Ctrl::AppData(b) => { if !b.is_empty() { self.pending_app_data.lock().unwrap_or_else(|e| e.into_inner()).extend(b); } Some(Poll::Ready(Ok(true))) }
                Ctrl::Eof => { self.read_closed.store(true, Ordering::Release); Some(Poll::Ready(Ok(false))) }
                Ctrl::Err(e) => Some(Poll::Ready(Err(e))),
            }
        }
    }

    impl AsRawFd for KtlsStream { #[inline] fn as_raw_fd(&self) -> RawFd { self.inner.as_raw_fd() } }

    impl AsyncRawIO for KtlsStream {
        #[inline] fn x_poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<Result<()>> { self.inner.poll_read_ready(cx) }
        #[inline] fn x_poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<Result<()>> { self.inner.poll_write_ready(cx) }
        #[inline] fn x_try_io<R>(&self, interest: Interest, f: impl FnOnce() -> Result<R>) -> Result<R> { self.inner.try_io(interest, f) }
        fn poll_read_raw<S: FnMut() -> isize>(&self, cx: &mut Context<'_>, mut syscall: S) -> Poll<Result<usize>> {
            if !self.pending_app_data.lock().unwrap_or_else(|e| e.into_inner()).is_empty() { return Poll::Ready(Err(Error::new(ErrorKind::InvalidInput, "ktls buffered app data"))); }
            if self.read_closed.load(Ordering::Acquire) { return Poll::Ready(Ok(0)); }
            let mut iters = 0;
            loop {
                ready!(self.x_poll_read_ready(cx))?;
                match self.x_try_io(Interest::READABLE, || match syscall() { x if x >= 0 => Ok(x as usize), _ => Err(Self::check_wouldblock()) }) {
                    Ok(n) => { self.draining_handshake.store(false, Ordering::Release); return Poll::Ready(Ok(n)); }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => continue,
                    Err(ref e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)) => return Poll::Ready(Err(Error::new(ErrorKind::InvalidInput, "ktls splice unsupported"))),
                    Err(ref e) if e.raw_os_error() == Some(libc::EIO) => if let Some(p) = self.handle_eio(cx, &mut iters) {
                        return match p { Poll::Pending => Poll::Pending, Poll::Ready(Ok(true)) => Poll::Ready(Err(Error::new(ErrorKind::InvalidInput, "ktls buffered app data"))), Poll::Ready(Ok(false)) => Poll::Ready(Ok(0)), Poll::Ready(Err(e)) => Poll::Ready(Err(e)) };
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    impl AsyncRead for KtlsStream {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<Result<()>> {
            if self.drain_pending(buf) > 0 || self.read_closed.load(Ordering::Acquire) { return Poll::Ready(Ok(())); }
            let mut iters = 0;
            loop {
                let res = Pin::new(&mut self.inner).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = res { self.draining_handshake.store(false, Ordering::Release); return res; }
                if let Poll::Ready(Err(ref e)) = res {
                    if e.raw_os_error() == Some(libc::EIO) {
                        if let Some(p) = self.handle_eio(cx, &mut iters) {
                            return match p { Poll::Pending => Poll::Pending, Poll::Ready(Ok(true)) => { self.drain_pending(buf); Poll::Ready(Ok(())) } Poll::Ready(Ok(false)) => Poll::Ready(Ok(())), Poll::Ready(Err(e)) => Poll::Ready(Err(e)) };
                        }
                        continue;
                    }
                }
                return res;
            }
        }
    }

    impl AsyncWrite for KtlsStream {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<Result<usize>> { if self.write_closed.load(Ordering::Acquire) { return Poll::Ready(Err(ErrorKind::BrokenPipe.into())); } Pin::new(&mut self.inner).poll_write(cx, b) }
        fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[io::IoSlice<'_>]) -> Poll<Result<usize>> { if self.write_closed.load(Ordering::Acquire) { return Poll::Ready(Err(ErrorKind::BrokenPipe.into())); } Pin::new(&mut self.inner).poll_write_vectored(cx, b) }
        fn is_write_vectored(&self) -> bool { self.inner.is_write_vectored() }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> { Pin::new(&mut self.inner).poll_flush(cx) }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
            if !self.write_closed.load(Ordering::Acquire) {
                loop {
                    ready!(self.inner.poll_write_ready(cx))?;
                    match self.inner.try_io(Interest::WRITABLE, || send_close_notify(self.inner.as_raw_fd())) {
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => continue,
                        Ok(()) | Err(_) => { self.write_closed.store(true, Ordering::Release); break; }
                    }
                }
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    pub enum MaybeKtlsStream { Plain(TcpStream), Ktls { stream: KtlsStream, drained: Vec<u8> }, UserspaceClient(tokio_rustls::client::TlsStream<CorkStream<TcpStream>>), UserspaceServer(tokio_rustls::server::TlsStream<CorkStream<TcpStream>>) }

    async fn drain_rustls<S: AsyncRead + Unpin>(s: &mut S) -> Result<Vec<u8>> {
        let (mut out, mut chunk) = (Vec::new(), [0u8; 16384]);
        loop {
            match s.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => { if out.len().saturating_add(n) > MAX_DRAINED_RUSTLS_BYTES { return Err(Error::new(ErrorKind::InvalidData, "pre-kTLS buffer exceeded 256 KiB")); } out.extend_from_slice(&chunk[..n]); }
                Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn install_ktls(fd: RawFd, conn: Connection) -> Result<()> {
        let v = conn.protocol_version().ok_or_else(|| Error::other("missing TLS version"))?;
        let sec = conn.dangerous_extract_secrets().map_err(Error::other)?;
        let (tx, rx) = (KernelCryptoInfo::from_rustls(v, sec.tx)?, KernelCryptoInfo::from_rustls(v, sec.rx)?);
        setup_ulp(fd)?; setup_tls_dir(fd, TLS_TX, &tx)?; setup_tls_dir(fd, TLS_RX, &rx)
    }

    fn prepare_cork(stream: TcpStream, ktls: bool) -> (CorkStream<TcpStream>, Option<KernelKtlsSupport>) {
        let sup = ktls.then(kernel_ktls_support).filter(KernelKtlsSupport::any_supported);
        let mut cork = CorkStream::new(stream);
        if sup.is_none() { cork.set_passthrough(); }
        (cork, sup)
    }

    macro_rules! finish_tls {
        ($tls:expr, $sup:expr, $fallback:expr, $wrap:expr) => {{
            let ok = $sup.is_some_and(|s| { let (c, conn) = $tls.get_ref(); c.is_clean_boundary() && matches!((conn.protocol_version(), conn.negotiated_cipher_suite()), (Some(v), Some(cs)) if s.is_compatible(v, cs.suite())) });
            if !ok { $tls.get_mut().0.set_passthrough(); return Ok($fallback($tls)); }
            $tls.flush().await?; $tls.get_mut().0.corked = true;
            let drained = drain_rustls(&mut $tls).await?;
            let (cork, conn) = $tls.into_inner();
            install_ktls(cork.io.as_raw_fd(), $wrap(conn))?;
            Ok(MaybeKtlsStream::Ktls { stream: KtlsStream::new(cork.io), drained })
        }};
    }

    pub async fn connect_tls_ktls(stream: TcpStream, cc: &TlsConnect<NopConnect>) -> Result<MaybeKtlsStream> {
        let (cork, sup) = prepare_cork(stream, cc.ktls_enabled());
        let mut tls = cc.connector().connect(cc.sni().clone(), cork).await?;
        finish_tls!(tls, sup, MaybeKtlsStream::UserspaceClient, Connection::Client)
    }

    pub async fn accept_tls_ktls(stream: TcpStream, ac: &TlsAccept<NopAccept>) -> Result<MaybeKtlsStream> {
        let (cork, sup) = prepare_cork(stream, ac.ktls_enabled());
        let mut tls = ac.acceptor().accept(cork).await?;
        finish_tls!(tls, sup, MaybeKtlsStream::UserspaceServer, Connection::Server)
    }
}

#[cfg(all(target_os = "linux", feature = "transport"))]
pub use linux_impl::{KtlsStream, KernelKtlsSupport, MaybeKtlsStream, accept_tls_ktls, connect_tls_ktls, kernel_ktls_support};

#[cfg(all(test, feature = "transport"))]
mod tests {
    use super::{cork::decode_tls_record_header, CorkStream, contains_key_update_handshake_msg};
    use std::{io, mem::MaybeUninit, pin::Pin, task::{Context, Poll}};
    use tokio::io::{AsyncRead, ReadBuf};

    struct Scripted(Vec<Vec<u8>>);
    impl AsyncRead for Scripted {
        fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let Some(d) = self.0.first_mut() else { return Poll::Ready(Ok(())); };
            let n = d.len().min(buf.remaining()); buf.put_slice(&d[..n]); d.drain(..n);
            if d.is_empty() { self.0.remove(0); }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn cork_and_key_update() {
        assert_eq!((decode_tls_record_header([0x16, 3, 3, 1, 0]), decode_tls_record_header([0, 3, 3, 0, 16])), (Some(256), None));
        let mut cork = CorkStream::new(Scripted(vec![vec![0x16, 3, 3, 0, 5], b"HELLO".to_vec()]));
        for exp in [&[0x16, 3, 3, 0, 5][..], b"HELLO"] {
            let mut mem = [MaybeUninit::uninit(); 16];
            let mut rb = ReadBuf::uninit(&mut mem);
            std::future::poll_fn(|cx| Pin::new(&mut cork).poll_read(cx, &mut rb)).await.unwrap();
            assert_eq!(rb.filled(), exp);
        }
        assert!(contains_key_update_handshake_msg(&[24, 0, 0, 1, 0]) && !contains_key_update_handshake_msg(&[4, 0, 0, 2, 1, 2]));
    }
}
