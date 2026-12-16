//! Linux Kernel TLS (kTLS) offload and zero-copy `splice(2)` integration for rustls.

#[cfg(feature = "transport")]
pub use cork::CorkStream;

#[cfg(feature = "transport")]
mod cork {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    enum State {
        ReadHeader { header_buf: [u8; 5], offset: usize },
        ReadPayload { msg_size: usize, offset: usize },
        FlushPending { data: [u8; 5], pos: usize, len: usize },
        Passthrough,
    }

    /// Record-boundary framing wrapper used during TLS handshakes so rustls
    /// stops cleanly on a TLS record boundary when draining decrypted bytes
    /// prior to kTLS offload.
    pub struct CorkStream<IO> {
        pub io: IO,
        pub corked: bool,
        state: State,
    }

    impl<IO> CorkStream<IO> {
        pub fn new(io: IO) -> Self {
            Self {
                io,
                corked: false,
                state: State::ReadHeader {
                    header_buf: [0u8; 5],
                    offset: 0,
                },
            }
        }

        #[allow(dead_code)]
        pub fn is_clean_boundary(&self) -> bool {
            matches!(self.state, State::ReadHeader { offset: 0, .. })
        }

        pub fn set_passthrough(&mut self) {
            self.corked = false;
            self.state = match self.state {
                State::ReadHeader { header_buf, offset } if offset > 0 => State::FlushPending {
                    data: header_buf,
                    pos: 0,
                    len: offset,
                },
                State::FlushPending { data, pos, len } if pos < len => State::FlushPending { data, pos, len },
                _ => State::Passthrough,
            };
        }
    }

    #[inline]
    pub(crate) fn decode_tls_record_header(b: [u8; 5]) -> Option<usize> {
        // ContentType: ChangeCipherSpec(20), Alert(21), Handshake(22), ApplicationData(23), Heartbeat(24)
        if !(20..=24).contains(&b[0]) {
            return None;
        }
        // ProtocolVersion: SSL 3.0 / TLS 1.0..1.3 record layer major == 3, minor <= 4
        if b[1] != 0x03 || b[2] > 0x04 {
            return None;
        }
        let len = u16::from_be_bytes([b[3], b[4]]) as usize;
        // Max TLS 1.2/1.3 ciphertext record size is 16384 + 2048 bytes.
        if len > 18432 {
            return None;
        }
        Some(len)
    }

    impl<IO: AsyncRead + Unpin> AsyncRead for CorkStream<IO> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();

            loop {
                match &mut this.state {
                    State::ReadHeader { header_buf, offset } => {
                        if *offset == 0 && this.corked {
                            return Poll::Ready(Ok(()));
                        }
                        if buf.remaining() < 5 {
                            if *offset > 0 {
                                this.state = State::FlushPending {
                                    data: *header_buf,
                                    pos: 0,
                                    len: *offset,
                                };
                            } else {
                                this.state = State::Passthrough;
                            }
                            continue;
                        }

                        let mut rest = ReadBuf::new(&mut header_buf[*offset..]);
                        ready!(Pin::new(&mut this.io).poll_read(cx, &mut rest))?;
                        let just_read = rest.filled().len();
                        *offset += just_read;

                        if just_read == 0 {
                            buf.put_slice(&header_buf[..*offset]);
                            this.state = State::Passthrough;
                            return Poll::Ready(Ok(()));
                        }

                        if *offset == 5 {
                            buf.put_slice(&header_buf[..]);
                            match decode_tls_record_header(*header_buf) {
                                Some(len) if len > 0 => {
                                    this.state = State::ReadPayload {
                                        msg_size: len,
                                        offset: 0,
                                    };
                                }
                                Some(_) => {
                                    *offset = 0;
                                }
                                None => {
                                    this.state = State::Passthrough;
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                    State::FlushPending { data, pos, len } => {
                        let avail = *len - *pos;
                        if avail == 0 {
                            this.state = State::Passthrough;
                            continue;
                        }
                        let to_copy = avail.min(buf.remaining());
                        if to_copy == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        buf.put_slice(&data[*pos..*pos + to_copy]);
                        *pos += to_copy;
                        if *pos >= *len {
                            this.state = State::Passthrough;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    State::ReadPayload { msg_size, offset } => {
                        if buf.remaining() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        let remaining = *msg_size - *offset;
                        let (just_read, initialized) = {
                            let mut sub = buf.take(remaining);
                            ready!(Pin::new(&mut this.io).poll_read(cx, &mut sub))?;
                            (sub.filled().len(), sub.initialized().len())
                        };
                        // SAFETY: `sub` was created via `buf.take(remaining)` and initialized
                        // `initialized` bytes at the start of `buf`'s unfilled region.
                        unsafe {
                            buf.assume_init(initialized);
                        }
                        buf.advance(just_read);
                        *offset += just_read;

                        if just_read == 0 {
                            this.state = State::Passthrough;
                        } else if *offset >= *msg_size {
                            this.state = State::ReadHeader {
                                header_buf: [0u8; 5],
                                offset: 0,
                            };
                        }
                        return Poll::Ready(Ok(()));
                    }
                    State::Passthrough => {
                        return Pin::new(&mut this.io).poll_read(cx, buf);
                    }
                }
            }
        }
    }

    impl<IO: AsyncWrite + Unpin> AsyncWrite for CorkStream<IO> {
        #[inline]
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, buf)
        }

        #[inline]
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
        }

        #[inline]
        fn is_write_vectored(&self) -> bool {
            self.io.is_write_vectored()
        }

        #[inline]
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        #[inline]
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }
}

#[cfg(feature = "transport")]
const MSG_KEY_UPDATE: u8 = 24;

#[cfg(feature = "transport")]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn contains_key_update_handshake_msg(record: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < record.len() {
        if record[pos] == MSG_KEY_UPDATE {
            return true;
        }
        if pos + 4 > record.len() {
            break;
        }
        let msg_len = ((record[pos + 1] as usize) << 16)
            | ((record[pos + 2] as usize) << 8)
            | (record[pos + 3] as usize);
        pos = match pos.checked_add(4 + msg_len) {
            Some(next) if next > pos => next,
            _ => break,
        };
    }
    false
}

#[cfg(all(target_os = "linux", feature = "transport"))]
mod linux_impl {
    use std::collections::VecDeque;
    use std::io::{self, Error, ErrorKind, Result};
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::pin::Pin;
    use std::sync::{Mutex, OnceLock};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, ready};
    use std::time::Duration;

    use kaminari::tls::rustls::{CipherSuite, Connection, ConnectionTrafficSecrets, ProtocolVersion};
    use kaminari::tls::tokio_rustls;
    use kaminari::tls::{TlsAccept, TlsConnect};
    use kaminari::nop::{NopAccept, NopConnect};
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

    const TLS_1_2_VERSION: u16 = 0x0303;
    const TLS_1_3_VERSION: u16 = 0x0304;
    const TLS_CIPHER_AES_GCM_128: u16 = 51;
    const TLS_CIPHER_AES_GCM_256: u16 = 52;
    const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

    const TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
    const TLS_RECORD_TYPE_ALERT: u8 = 0x15;
    const TLS_RECORD_TYPE_HANDSHAKE: u8 = 0x16;
    const TLS_RECORD_TYPE_APP_DATA: u8 = 0x17;
    const TLS_ALERT_LEVEL_WARNING: u8 = 1;
    const TLS_ALERT_LEVEL_FATAL: u8 = 2;
    const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;
    const MAX_TLS_PLAINTEXT_RECORD: usize = 16384;
    const MAX_HANDSHAKE_CHUNKS: usize = 8;
    const MAX_CONTROL_RECORDS_PER_POLL: usize = 32;
    const MAX_DRAINED_RUSTLS_BYTES: usize = 256 * 1024;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TlsCryptoInfo {
        version: u16,
        cipher_type: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tls12CryptoInfoAesGcm128 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 16],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tls12CryptoInfoAesGcm256 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 32],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tls12CryptoInfoChacha20Poly1305 {
        info: TlsCryptoInfo,
        iv: [u8; 12],
        key: [u8; 32],
        rec_seq: [u8; 8],
    }

    enum KernelCryptoInfo {
        AesGcm128(Tls12CryptoInfoAesGcm128),
        AesGcm256(Tls12CryptoInfoAesGcm256),
        Chacha20Poly1305(Tls12CryptoInfoChacha20Poly1305),
    }

    /// Compute the 8-byte explicit-nonce counter start for AES-GCM kTLS.
    ///
    /// For TLS 1.3, the kernel XORs `(salt || iv_tail)` with `rec_seq` per RFC 8446, so `iv_tail`
    /// MUST be passed verbatim. For TLS 1.2 AES-GCM, rustls has already sent records `0..seq`
    /// using `explicit ^ k` (all sharing bit 63 of `iv_tail`), while Linux kTLS starts TX
    /// explicit nonces at `iv` and increments big-endian by 1. Flipping bit 63 and zeroing the
    /// lower 63 bits guarantees 2^63 disjoint nonces with zero possibility of GCM nonce reuse.
    #[inline]
    pub(super) fn aes_gcm_ktls_iv(version: ProtocolVersion, iv_bytes: &[u8]) -> ([u8; 4], [u8; 8]) {
        let mut salt = [0u8; 4];
        let mut iv_tail = [0u8; 8];
        salt.copy_from_slice(&iv_bytes[..4]);
        iv_tail.copy_from_slice(&iv_bytes[4..12]);
        if version == ProtocolVersion::TLSv1_2 {
            iv_tail = [(iv_tail[0] ^ 0x80) & 0x80, 0, 0, 0, 0, 0, 0, 0];
        }
        (salt, iv_tail)
    }

    impl KernelCryptoInfo {
        fn as_ptr(&self) -> *const libc::c_void {
            match self {
                Self::AesGcm128(v) => v as *const _ as *const libc::c_void,
                Self::AesGcm256(v) => v as *const _ as *const libc::c_void,
                Self::Chacha20Poly1305(v) => v as *const _ as *const libc::c_void,
            }
        }

        fn size(&self) -> libc::socklen_t {
            match self {
                Self::AesGcm128(_) => std::mem::size_of::<Tls12CryptoInfoAesGcm128>() as libc::socklen_t,
                Self::AesGcm256(_) => std::mem::size_of::<Tls12CryptoInfoAesGcm256>() as libc::socklen_t,
                Self::Chacha20Poly1305(_) => std::mem::size_of::<Tls12CryptoInfoChacha20Poly1305>() as libc::socklen_t,
            }
        }

        fn from_rustls(version: ProtocolVersion, (seq, secrets): (u64, ConnectionTrafficSecrets)) -> Result<Self> {
            let kver = match version {
                ProtocolVersion::TLSv1_2 => TLS_1_2_VERSION,
                ProtocolVersion::TLSv1_3 => TLS_1_3_VERSION,
                _ => return Err(Error::new(ErrorKind::Unsupported, "unsupported TLS version for kTLS")),
            };

            match secrets {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                    let key_bytes = key.as_ref();
                    let iv_bytes = iv.as_ref();
                    if iv_bytes.len() != 12 {
                        return Err(Error::new(ErrorKind::InvalidData, "invalid AES-GCM IV length"));
                    }
                    let (salt, iv_tail) = aes_gcm_ktls_iv(version, iv_bytes);
                    match key_bytes.len() {
                        16 => {
                            let mut k = [0u8; 16];
                            k.copy_from_slice(key_bytes);
                            Ok(Self::AesGcm128(Tls12CryptoInfoAesGcm128 {
                                info: TlsCryptoInfo {
                                    version: kver,
                                    cipher_type: TLS_CIPHER_AES_GCM_128,
                                },
                                iv: iv_tail,
                                key: k,
                                salt,
                                rec_seq: seq.to_be_bytes(),
                            }))
                        }
                        32 => {
                            // rustls TLS 1.2 may yield a 32-byte key under Aes128Gcm variant.
                            let mut k = [0u8; 32];
                            k.copy_from_slice(key_bytes);
                            Ok(Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
                                info: TlsCryptoInfo {
                                    version: kver,
                                    cipher_type: TLS_CIPHER_AES_GCM_256,
                                },
                                iv: iv_tail,
                                key: k,
                                salt,
                                rec_seq: seq.to_be_bytes(),
                            }))
                        }
                        _ => Err(Error::new(ErrorKind::InvalidData, "unexpected AES-GCM key length")),
                    }
                }
                ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                    let key_bytes = key.as_ref();
                    let iv_bytes = iv.as_ref();
                    if key_bytes.len() != 32 || iv_bytes.len() != 12 {
                        return Err(Error::new(ErrorKind::InvalidData, "invalid AES-256-GCM key/IV length"));
                    }
                    let (salt, iv_tail) = aes_gcm_ktls_iv(version, iv_bytes);
                    let mut k = [0u8; 32];
                    k.copy_from_slice(key_bytes);
                    Ok(Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
                        info: TlsCryptoInfo {
                            version: kver,
                            cipher_type: TLS_CIPHER_AES_GCM_256,
                        },
                        iv: iv_tail,
                        key: k,
                        salt,
                        rec_seq: seq.to_be_bytes(),
                    }))
                }
                ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                    let key_bytes = key.as_ref();
                    let iv_bytes = iv.as_ref();
                    if key_bytes.len() != 32 || iv_bytes.len() != 12 {
                        return Err(Error::new(ErrorKind::InvalidData, "invalid ChaCha20 key/IV length"));
                    }
                    let mut k = [0u8; 32];
                    let mut iv12 = [0u8; 12];
                    k.copy_from_slice(key_bytes);
                    iv12.copy_from_slice(iv_bytes);
                    Ok(Self::Chacha20Poly1305(Tls12CryptoInfoChacha20Poly1305 {
                        info: TlsCryptoInfo {
                            version: kver,
                            cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                        },
                        iv: iv12,
                        key: k,
                        rec_seq: seq.to_be_bytes(),
                    }))
                }
                _ => Err(Error::new(ErrorKind::Unsupported, "cipher suite not supported by kTLS")),
            }
        }
    }

    fn setup_ulp(fd: RawFd) -> Result<()> {
        // SAFETY: fd is an open TCP socket descriptor and b"tls\0" is a valid 4-byte NUL-terminated buffer.
        let ret = unsafe { libc::setsockopt(fd, SOL_TCP, TCP_ULP, b"tls\0".as_ptr() as *const libc::c_void, 4) };
        if ret < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    fn setup_tls_dir(fd: RawFd, dir: libc::c_int, info: &KernelCryptoInfo) -> Result<()> {
        // SAFETY: fd is an open TCP socket with TLS ULP enabled; info.as_ptr() points to a repr(C) struct of info.size() bytes.
        let ret = unsafe { libc::setsockopt(fd, SOL_TLS, dir, info.as_ptr(), info.size()) };
        if ret < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct KernelKtlsSupport {
        pub tls12_aes128: bool,
        pub tls12_aes256: bool,
        pub tls12_chacha20: bool,
        pub tls13_aes128: bool,
        pub tls13_aes256: bool,
        pub tls13_chacha20: bool,
    }

    impl KernelKtlsSupport {
        pub fn any_supported(&self) -> bool {
            self.tls12_aes128
                || self.tls12_aes256
                || self.tls12_chacha20
                || self.tls13_aes128
                || self.tls13_aes256
                || self.tls13_chacha20
        }

        pub fn is_compatible(&self, version: ProtocolVersion, suite: CipherSuite) -> bool {
            match (version, suite) {
                (ProtocolVersion::TLSv1_3, CipherSuite::TLS13_AES_128_GCM_SHA256) => self.tls13_aes128,
                (ProtocolVersion::TLSv1_3, CipherSuite::TLS13_AES_256_GCM_SHA384) => self.tls13_aes256,
                (ProtocolVersion::TLSv1_3, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => self.tls13_chacha20,
                (
                    ProtocolVersion::TLSv1_2,
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                ) => self.tls12_aes128,
                (
                    ProtocolVersion::TLSv1_2,
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                    | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                ) => self.tls12_aes256,
                (
                    ProtocolVersion::TLSv1_2,
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                    | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                ) => self.tls12_chacha20,
                _ => false,
            }
        }
    }

    fn probe_single_cipher(info: &KernelCryptoInfo) -> bool {
        let Ok(lis) = std::net::TcpListener::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(addr) = lis.local_addr() else {
            return false;
        };
        let Ok(client) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) else {
            return false;
        };
        let Ok((_server, _)) = lis.accept() else {
            return false;
        };
        let fd = client.as_raw_fd();
        setup_ulp(fd).is_ok() && setup_tls_dir(fd, TLS_TX, info).is_ok() && setup_tls_dir(fd, TLS_RX, info).is_ok()
    }

    pub fn kernel_ktls_support() -> KernelKtlsSupport {
        static SUPPORT: OnceLock<KernelKtlsSupport> = OnceLock::new();
        *SUPPORT.get_or_init(|| {
            let dummy128 = |version| {
                KernelCryptoInfo::AesGcm128(Tls12CryptoInfoAesGcm128 {
                    info: TlsCryptoInfo {
                        version,
                        cipher_type: TLS_CIPHER_AES_GCM_128,
                    },
                    iv: [0u8; 8],
                    key: [0u8; 16],
                    salt: [0u8; 4],
                    rec_seq: [0u8; 8],
                })
            };
            let dummy256 = |version| {
                KernelCryptoInfo::AesGcm256(Tls12CryptoInfoAesGcm256 {
                    info: TlsCryptoInfo {
                        version,
                        cipher_type: TLS_CIPHER_AES_GCM_256,
                    },
                    iv: [0u8; 8],
                    key: [0u8; 32],
                    salt: [0u8; 4],
                    rec_seq: [0u8; 8],
                })
            };
            let dummy_cc = |version| {
                KernelCryptoInfo::Chacha20Poly1305(Tls12CryptoInfoChacha20Poly1305 {
                    info: TlsCryptoInfo {
                        version,
                        cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: [0u8; 12],
                    key: [0u8; 32],
                    rec_seq: [0u8; 8],
                })
            };

            let tls13_aes128 = probe_single_cipher(&dummy128(TLS_1_3_VERSION));
            if !tls13_aes128 && !probe_single_cipher(&dummy128(TLS_1_2_VERSION)) {
                log::info!("[ktls] Linux kernel kTLS unavailable; using userspace rustls");
                return KernelKtlsSupport::default();
            }

            let sup = KernelKtlsSupport {
                tls12_aes128: probe_single_cipher(&dummy128(TLS_1_2_VERSION)),
                tls12_aes256: probe_single_cipher(&dummy256(TLS_1_2_VERSION)),
                tls12_chacha20: probe_single_cipher(&dummy_cc(TLS_1_2_VERSION)),
                tls13_aes128,
                tls13_aes256: probe_single_cipher(&dummy256(TLS_1_3_VERSION)),
                tls13_chacha20: probe_single_cipher(&dummy_cc(TLS_1_3_VERSION)),
            };
            log::info!("[ktls] Linux kernel kTLS enabled: {:?}", sup);
            sup
        })
    }

    #[repr(C, align(8))]
    struct AlignedCmsgBuf([u8; 64]);

    fn send_close_notify(fd: RawFd) -> Result<()> {
        let mut alert_payload = [1u8, 0u8]; // Warning(1), CloseNotify(0)
        let mut iov = libc::iovec {
            iov_base: alert_payload.as_mut_ptr() as *mut libc::c_void,
            iov_len: alert_payload.len(),
        };
        let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
        // SAFETY: CMSG_SPACE is a pure alignment calculation with no pointer dereference.
        let cmsg_space = unsafe { libc::CMSG_SPACE(1) } as usize;
        if cmsg_space > cmsg_buf.0.len() {
            return Err(Error::other("kTLS control message buffer too small"));
        }
        // SAFETY: libc::msghdr is a plain C struct for which an all-zero value is valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov as *mut libc::iovec;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_space as _;

        // SAFETY: msg.msg_control points to an 8-byte-aligned buffer of length cmsg_space >= CMSG_SPACE(1).
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            return Err(Error::other("CMSG_FIRSTHDR returned null"));
        }
        // SAFETY: cmsg is non-null and points within cmsg_buf with capacity for CMSG_SPACE(1) bytes.
        unsafe {
            (*cmsg).cmsg_level = SOL_TLS;
            (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
            (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
            *libc::CMSG_DATA(cmsg) = TLS_RECORD_TYPE_ALERT;
        }

        loop {
            // SAFETY: fd is a valid open socket and msg references live stack iov/cmsg buffers for the syscall duration.
            let ret = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
            if ret < 0 {
                let err = Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EAGAIN) {
                    return Err(ErrorKind::WouldBlock.into());
                }
                return Err(err);
            }
            return Ok(());
        }
    }

    enum ControlRecordOutcome {
        Continue,
        WouldBlock,
        AppData(Vec<u8>),
        Eof,
        Err(Error),
    }

    fn recv_ktls_record(stream: &TcpStream, data_buf: &mut [u8]) -> Result<(usize, Option<u8>, libc::c_int)> {
        let fd = stream.as_raw_fd();
        stream.try_io(Interest::READABLE, || loop {
            let mut iov = libc::iovec {
                iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: data_buf.len(),
            };
            let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
            // SAFETY: libc::msghdr is a plain C struct for which an all-zero value is valid.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov as *mut libc::iovec;
            msg.msg_iovlen = 1 as _;
            msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_buf.0.len() as _;

            // SAFETY: fd is an open socket; msg references live mutable data_buf and aligned cmsg_buf for the syscall.
            let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
            if n < 0 {
                let err = Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EAGAIN) {
                    return Err(ErrorKind::WouldBlock.into());
                }
                return Err(err);
            }

            let mut record_type: Option<u8> = None;
            // SAFETY: msg was populated by recvmsg with msg_control pointing to aligned cmsg_buf.
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            while !cmsg.is_null() {
                // SAFETY: cmsg is a valid pointer inside cmsg_buf returned by CMSG_FIRSTHDR/CMSG_NXTHDR;
                // verify cmsg_len covers at least 1 payload byte before dereferencing CMSG_DATA(cmsg).
                unsafe {
                    if (*cmsg).cmsg_level == SOL_TLS
                        && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE
                        && ((*cmsg).cmsg_len as usize) >= (libc::CMSG_LEN(1) as usize)
                    {
                        record_type = Some(*libc::CMSG_DATA(cmsg));
                        break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            return Ok((n as usize, record_type, msg.msg_flags));
        })
    }

    fn handle_alert_record(payload: &[u8]) -> ControlRecordOutcome {
        if payload.len() < 2 {
            return ControlRecordOutcome::Err(Error::new(
                ErrorKind::InvalidData,
                format!("truncated TLS alert record len={}", payload.len()),
            ));
        }
        let level = payload[0];
        let desc = payload[1];
        log::trace!("[ktls] received TLS alert level={} desc={}", level, desc);
        if level == TLS_ALERT_LEVEL_WARNING && desc == TLS_ALERT_CLOSE_NOTIFY {
            // Do not send close_notify here: preserve TLS half-close so reverse
            // response data can finish draining on TLS_TX before poll_shutdown
            // sends close_notify once.
            ControlRecordOutcome::Eof
        } else if level == TLS_ALERT_LEVEL_FATAL {
            ControlRecordOutcome::Err(Error::new(
                ErrorKind::ConnectionAborted,
                format!("received fatal TLS alert desc={}", desc),
            ))
        } else if level == TLS_ALERT_LEVEL_WARNING {
            ControlRecordOutcome::Continue
        } else {
            ControlRecordOutcome::Err(Error::new(
                ErrorKind::InvalidData,
                format!("invalid TLS alert level={} desc={}", level, desc),
            ))
        }
    }

    #[inline(never)]
    fn drain_ktls_control_record(
        stream: &TcpStream,
        draining_handshake: &AtomicBool,
    ) -> ControlRecordOutcome {
        let mut data_buf = [0u8; MAX_TLS_PLAINTEXT_RECORD];
        let mut handshake_chunks = 0usize;
        loop {
            let (chunk_len, record_type, flags) = match recv_ktls_record(stream, &mut data_buf) {
                Ok(v) => v,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    return ControlRecordOutcome::WouldBlock;
                }
                Err(e) => return ControlRecordOutcome::Err(e),
            };
            if chunk_len == 0 {
                draining_handshake.store(false, Ordering::Release);
                if record_type == Some(TLS_RECORD_TYPE_APP_DATA) {
                    return ControlRecordOutcome::Continue;
                }
                return ControlRecordOutcome::Eof;
            }

            let eor = (flags & libc::MSG_EOR) != 0;
            let truncated = (flags & libc::MSG_TRUNC) != 0;
            let more_in_record = !eor && (chunk_len == data_buf.len() || truncated);

            match record_type {
                Some(TLS_RECORD_TYPE_HANDSHAKE) => {
                    let continuing = draining_handshake.load(Ordering::Acquire);
                    if !continuing
                        && (data_buf[0] == MSG_KEY_UPDATE
                            || contains_key_update_handshake_msg(&data_buf[..chunk_len]))
                    {
                        draining_handshake.store(false, Ordering::Release);
                        return ControlRecordOutcome::Err(Error::new(
                            ErrorKind::ConnectionReset,
                            "TLS 1.3 KeyUpdate received on kTLS socket",
                        ));
                    }
                    if more_in_record {
                        handshake_chunks += 1;
                        if handshake_chunks >= MAX_HANDSHAKE_CHUNKS {
                            draining_handshake.store(false, Ordering::Release);
                            return ControlRecordOutcome::Err(Error::new(
                                ErrorKind::InvalidData,
                                "post-handshake kTLS control record exceeded chunk limit",
                            ));
                        }
                        draining_handshake.store(true, Ordering::Release);
                        continue;
                    }
                    draining_handshake.store(false, Ordering::Release);
                    log::trace!("[ktls] discarded post-handshake record len={}", chunk_len);
                    return ControlRecordOutcome::Continue;
                }
                Some(TLS_RECORD_TYPE_ALERT) => {
                    draining_handshake.store(false, Ordering::Release);
                    return handle_alert_record(&data_buf[..chunk_len]);
                }
                Some(TLS_RECORD_TYPE_CHANGE_CIPHER_SPEC) => {
                    draining_handshake.store(false, Ordering::Release);
                    return ControlRecordOutcome::Continue;
                }
                Some(TLS_RECORD_TYPE_APP_DATA) | None => {
                    draining_handshake.store(false, Ordering::Release);
                    return ControlRecordOutcome::AppData(data_buf[..chunk_len].to_vec());
                }
                Some(other) => {
                    draining_handshake.store(false, Ordering::Release);
                    log::trace!(
                        "[ktls] discarded non-app TLS record type={} len={}",
                        other,
                        chunk_len
                    );
                    return ControlRecordOutcome::Continue;
                }
            }
        }
    }

    pub struct KtlsStream {
        inner: TcpStream,
        read_closed: AtomicBool,
        write_closed: AtomicBool,
        draining_handshake: AtomicBool,
        pending_app_data: Mutex<VecDeque<u8>>,
    }

    impl KtlsStream {
        pub fn new(inner: TcpStream) -> Self {
            Self {
                inner,
                read_closed: AtomicBool::new(false),
                write_closed: AtomicBool::new(false),
                draining_handshake: AtomicBool::new(false),
                pending_app_data: Mutex::new(VecDeque::new()),
            }
        }

        fn push_pending(&self, bytes: &[u8]) {
            if bytes.is_empty() {
                return;
            }
            let mut q = self.pending_app_data.lock().unwrap_or_else(|e| e.into_inner());
            q.extend(bytes);
        }

        fn drain_pending_into(&self, buf: &mut ReadBuf<'_>) -> usize {
            if buf.remaining() == 0 {
                return 0;
            }
            let mut q = self.pending_app_data.lock().unwrap_or_else(|e| e.into_inner());
            let mut copied = 0usize;
            while buf.remaining() > 0 && !q.is_empty() {
                let take = {
                    let (head, tail) = q.as_slices();
                    let slice = if !head.is_empty() { head } else { tail };
                    let take = slice.len().min(buf.remaining());
                    buf.put_slice(&slice[..take]);
                    take
                };
                q.drain(..take);
                copied += take;
            }
            copied
        }

        fn has_pending(&self) -> bool {
            let q = self.pending_app_data.lock().unwrap_or_else(|e| e.into_inner());
            !q.is_empty()
        }
    }

    impl AsRawFd for KtlsStream {
        #[inline]
        fn as_raw_fd(&self) -> RawFd {
            self.inner.as_raw_fd()
        }
    }

    impl AsyncRawIO for KtlsStream {
        #[inline]
        fn x_poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<Result<()>> {
            self.inner.poll_read_ready(cx)
        }

        #[inline]
        fn x_poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<Result<()>> {
            self.inner.poll_write_ready(cx)
        }

        #[inline]
        fn x_try_io<R>(&self, interest: Interest, f: impl FnOnce() -> Result<R>) -> Result<R> {
            self.inner.try_io(interest, f)
        }

        fn poll_read_raw<S>(&self, cx: &mut Context<'_>, mut syscall: S) -> Poll<Result<usize>>
        where
            S: FnMut() -> isize,
        {
            if self.has_pending() {
                return Poll::Ready(Err(Error::new(
                    ErrorKind::InvalidInput,
                    "ktls buffered app data requires userspace read",
                )));
            }
            if self.read_closed.load(Ordering::Acquire) {
                return Poll::Ready(Ok(0));
            }
            let mut control_iters = 0usize;
            loop {
                ready!(self.x_poll_read_ready(cx))?;
                match self.x_try_io(Interest::READABLE, || match syscall() {
                    x if x >= 0 => Ok(x as usize),
                    _ => Err(Self::check_wouldblock()),
                }) {
                    Ok(n) => {
                        self.draining_handshake.store(false, Ordering::Release);
                        return Poll::Ready(Ok(n));
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => continue,
                    Err(ref e)
                        if matches!(
                            e.raw_os_error(),
                            Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                        ) =>
                    {
                        return Poll::Ready(Err(Error::new(
                            ErrorKind::InvalidInput,
                            "ktls splice unsupported on this kernel/record",
                        )));
                    }
                    Err(ref e) if e.raw_os_error() == Some(libc::EIO) => {
                        match drain_ktls_control_record(&self.inner, &self.draining_handshake) {
                            ControlRecordOutcome::Continue => {
                                control_iters += 1;
                                if control_iters >= MAX_CONTROL_RECORDS_PER_POLL {
                                    cx.waker().wake_by_ref();
                                    return Poll::Pending;
                                }
                                continue;
                            }
                            ControlRecordOutcome::WouldBlock => continue,
                            ControlRecordOutcome::AppData(bytes) => {
                                self.push_pending(&bytes);
                                return Poll::Ready(Err(Error::new(
                                    ErrorKind::InvalidInput,
                                    "ktls buffered app data requires userspace read",
                                )));
                            }
                            ControlRecordOutcome::Eof => {
                                self.read_closed.store(true, Ordering::Release);
                                return Poll::Ready(Ok(0));
                            }
                            ControlRecordOutcome::Err(err) => return Poll::Ready(Err(err)),
                        }
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    impl AsyncRead for KtlsStream {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<Result<()>> {
            if self.drain_pending_into(buf) > 0 {
                return Poll::Ready(Ok(()));
            }
            if self.read_closed.load(Ordering::Acquire) {
                return Poll::Ready(Ok(()));
            }
            let mut control_iters = 0usize;
            loop {
                let res = Pin::new(&mut self.inner).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = res {
                    self.draining_handshake.store(false, Ordering::Release);
                    return res;
                }
                if let Poll::Ready(Err(ref e)) = res {
                    if e.raw_os_error() == Some(libc::EIO) {
                        match drain_ktls_control_record(&self.inner, &self.draining_handshake) {
                            ControlRecordOutcome::Continue => {
                                control_iters += 1;
                                if control_iters >= MAX_CONTROL_RECORDS_PER_POLL {
                                    cx.waker().wake_by_ref();
                                    return Poll::Pending;
                                }
                                continue;
                            }
                            ControlRecordOutcome::WouldBlock => continue,
                            ControlRecordOutcome::AppData(bytes) => {
                                self.push_pending(&bytes);
                                self.drain_pending_into(buf);
                                return Poll::Ready(Ok(()));
                            }
                            ControlRecordOutcome::Eof => {
                                self.read_closed.store(true, Ordering::Release);
                                return Poll::Ready(Ok(()));
                            }
                            ControlRecordOutcome::Err(err) => return Poll::Ready(Err(err)),
                        }
                    }
                }
                return res;
            }
        }
    }

    impl AsyncWrite for KtlsStream {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
            if self.write_closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<Result<usize>> {
            if self.write_closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            self.inner.is_write_vectored()
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
            if !self.write_closed.load(Ordering::Acquire) {
                loop {
                    ready!(self.inner.poll_write_ready(cx))?;
                    match self
                        .inner
                        .try_io(Interest::WRITABLE, || send_close_notify(self.inner.as_raw_fd()))
                    {
                        Ok(()) => {
                            self.write_closed.store(true, Ordering::Release);
                            break;
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => continue,
                        Err(_) => {
                            self.write_closed.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    pub enum MaybeKtlsStream {
        Plain(TcpStream),
        Ktls {
            stream: KtlsStream,
            drained: Vec<u8>,
        },
        UserspaceClient(tokio_rustls::client::TlsStream<CorkStream<TcpStream>>),
        UserspaceServer(tokio_rustls::server::TlsStream<CorkStream<TcpStream>>),
    }

    async fn drain_rustls_buffer<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if out.len().saturating_add(n) > MAX_DRAINED_RUSTLS_BYTES {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "pre-kTLS rustls buffer exceeded 256 KiB cap",
                        ));
                    }
                    out.extend_from_slice(&chunk[..n]);
                }
                Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn install_kernel_tls(fd: RawFd, conn: Connection) -> Result<()> {
        let version = conn
            .protocol_version()
            .ok_or_else(|| Error::other("missing negotiated TLS version"))?;
        let secrets = conn.dangerous_extract_secrets().map_err(Error::other)?;
        let tx = KernelCryptoInfo::from_rustls(version, secrets.tx)?;
        let rx = KernelCryptoInfo::from_rustls(version, secrets.rx)?;
        setup_ulp(fd)?;
        setup_tls_dir(fd, TLS_TX, &tx)?;
        setup_tls_dir(fd, TLS_RX, &rx)?;
        Ok(())
    }

    pub async fn connect_tls_ktls(stream: TcpStream, cc: &TlsConnect<NopConnect>) -> Result<MaybeKtlsStream> {
        let support = if cc.ktls_enabled() {
            Some(kernel_ktls_support())
        } else {
            None
        };
        let try_ktls = support.map(|s| s.any_supported()).unwrap_or(false);
        let mut cork = CorkStream::new(stream);
        if !try_ktls {
            cork.set_passthrough();
        }
        let mut tls = cc.connector().connect(cc.sni().clone(), cork).await?;
        let Some(support) = support else {
            return Ok(MaybeKtlsStream::UserspaceClient(tls));
        };
        if !try_ktls {
            return Ok(MaybeKtlsStream::UserspaceClient(tls));
        }

        let compatible = {
            let (_, conn) = tls.get_ref();
            match (conn.protocol_version(), conn.negotiated_cipher_suite()) {
                (Some(ver), Some(suite)) => support.is_compatible(ver, suite.suite()),
                _ => false,
            }
        };
        if !compatible || !tls.get_ref().0.is_clean_boundary() {
            tls.get_mut().0.set_passthrough();
            return Ok(MaybeKtlsStream::UserspaceClient(tls));
        }

        tls.flush().await?;
        tls.get_mut().0.corked = true;
        let drained = drain_rustls_buffer(&mut tls).await?;
        let (cork, conn) = tls.into_inner();
        let raw_tcp = cork.io;
        install_kernel_tls(raw_tcp.as_raw_fd(), Connection::Client(conn))?;
        Ok(MaybeKtlsStream::Ktls {
            stream: KtlsStream::new(raw_tcp),
            drained,
        })
    }

    pub async fn accept_tls_ktls(stream: TcpStream, ac: &TlsAccept<NopAccept>) -> Result<MaybeKtlsStream> {
        let support = if ac.ktls_enabled() {
            Some(kernel_ktls_support())
        } else {
            None
        };
        let try_ktls = support.map(|s| s.any_supported()).unwrap_or(false);
        let mut cork = CorkStream::new(stream);
        if !try_ktls {
            cork.set_passthrough();
        }
        let mut tls = ac.acceptor().accept(cork).await?;
        let Some(support) = support else {
            return Ok(MaybeKtlsStream::UserspaceServer(tls));
        };
        if !try_ktls {
            return Ok(MaybeKtlsStream::UserspaceServer(tls));
        }

        let compatible = {
            let (_, conn) = tls.get_ref();
            match (conn.protocol_version(), conn.negotiated_cipher_suite()) {
                (Some(ver), Some(suite)) => support.is_compatible(ver, suite.suite()),
                _ => false,
            }
        };
        if !compatible || !tls.get_ref().0.is_clean_boundary() {
            tls.get_mut().0.set_passthrough();
            return Ok(MaybeKtlsStream::UserspaceServer(tls));
        }

        tls.flush().await?;
        tls.get_mut().0.corked = true;
        let drained = drain_rustls_buffer(&mut tls).await?;
        let (cork, conn) = tls.into_inner();
        let raw_tcp = cork.io;
        install_kernel_tls(raw_tcp.as_raw_fd(), Connection::Server(conn))?;
        Ok(MaybeKtlsStream::Ktls {
            stream: KtlsStream::new(raw_tcp),
            drained,
        })
    }
}

#[cfg(all(target_os = "linux", feature = "transport"))]
pub use linux_impl::{
    KtlsStream, KernelKtlsSupport, MaybeKtlsStream, accept_tls_ktls, connect_tls_ktls, kernel_ktls_support,
};

#[cfg(all(test, feature = "transport"))]
mod tests {
    use super::cork::decode_tls_record_header;
    use super::CorkStream;
    use std::io;
    use std::mem::MaybeUninit;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.chunks.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let next = &mut self.chunks[0];
            let take = next.len().min(buf.remaining());
            buf.put_slice(&next[..take]);
            next.drain(..take);
            if next.is_empty() {
                self.chunks.remove(0);
            }
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn decodes_valid_tls_record_headers_and_rejects_invalid() {
        assert_eq!(decode_tls_record_header([0x16, 0x03, 0x03, 0x01, 0x00]), Some(256));
        assert_eq!(decode_tls_record_header([0x17, 0x03, 0x03, 0x40, 0x00]), Some(16384));
        assert_eq!(decode_tls_record_header([0x15, 0x03, 0x01, 0x00, 0x02]), Some(2));
        assert_eq!(decode_tls_record_header([0x00, 0x03, 0x03, 0x00, 0x10]), None);
        assert_eq!(decode_tls_record_header([0x16, 0x02, 0x00, 0x00, 0x10]), None);
        assert_eq!(decode_tls_record_header([0x17, 0x03, 0x03, 0x60, 0x00]), None);
    }

    #[tokio::test]
    async fn cork_stream_flushes_partial_header_on_small_buf_and_reads_uninit_payload() {
        // Part 1: ReadPayload with uninitialized ReadBuf must assume_init + advance without panicking.
        let mut record = vec![0x16, 0x03, 0x03, 0x00, 0x05];
        record.extend_from_slice(b"HELLO");
        let mut cork = CorkStream::new(ChunkedReader {
            chunks: vec![record[..5].to_vec(), record[5..].to_vec()],
        });

        let mut hdr_mem = [MaybeUninit::<u8>::uninit(); 16];
        let mut hdr_buf = ReadBuf::uninit(&mut hdr_mem);
        std::future::poll_fn(|cx| Pin::new(&mut cork).poll_read(cx, &mut hdr_buf))
            .await
            .unwrap();
        assert_eq!(hdr_buf.filled(), &[0x16, 0x03, 0x03, 0x00, 0x05]);

        let mut payload_mem = [MaybeUninit::<u8>::uninit(); 16];
        let mut payload_buf = ReadBuf::uninit(&mut payload_mem);
        std::future::poll_fn(|cx| Pin::new(&mut cork).poll_read(cx, &mut payload_buf))
            .await
            .unwrap();
        assert_eq!(payload_buf.filled(), b"HELLO");

        // Part 2: Partial header buffered before transitioning to Passthrough due to small buf (<5)
        // must flush all buffered header bytes without losing them.
        struct PendingOnceThenData {
            step: usize,
            tail_pos: usize,
        }
        impl AsyncRead for PendingOnceThenData {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                match self.step {
                    0 => {
                        self.step = 1;
                        buf.put_slice(&[0x16, 0x03]);
                        Poll::Ready(Ok(()))
                    }
                    1 => {
                        self.step = 2;
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    2 => {
                        let tail = b"\x03\x00\x02OK";
                        let rem = &tail[self.tail_pos..];
                        let take = rem.len().min(buf.remaining());
                        buf.put_slice(&rem[..take]);
                        self.tail_pos += take;
                        if self.tail_pos >= tail.len() {
                            self.step = 3;
                        }
                        Poll::Ready(Ok(()))
                    }
                    _ => Poll::Ready(Ok(())),
                }
            }
        }

        let mut cork2 = CorkStream::new(PendingOnceThenData { step: 0, tail_pos: 0 });
        // Drive once so 2 header bytes are buffered, then Pending.
        let mut five = [0u8; 5];
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut rb5 = ReadBuf::new(&mut five);
        assert!(Pin::new(&mut cork2).poll_read(&mut cx, &mut rb5).is_pending());

        // Now read with a 1-byte buffer (triggers Passthrough transition): buffered [0x16, 0x03] must come out first!
        let mut out = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = cork2.read(&mut one).await.unwrap();
            if n == 0 {
                break;
            }
            out.push(one[0]);
        }
        assert_eq!(&out[..2], &[0x16, 0x03]);
        assert_eq!(out, b"\x16\x03\x03\x00\x02OK");
    }

    #[test]
    fn detects_coalesced_and_truncated_key_update_handshake_messages() {
        use super::contains_key_update_handshake_msg;

        // Standalone KeyUpdate(type=24, len=1)
        assert!(contains_key_update_handshake_msg(&[24, 0, 0, 1, 0]));
        // Coalesced NewSessionTicket(type=4, len=2) + KeyUpdate(type=24, len=1)
        assert!(contains_key_update_handshake_msg(&[4, 0, 0, 2, 0xaa, 0xbb, 24, 0, 0, 1, 0]));
        // Coalesced NewSessionTicket + KeyUpdate followed by truncated trailing message (more_in_record case)
        assert!(contains_key_update_handshake_msg(&[4, 0, 0, 2, 0xaa, 0xbb, 24, 0, 0, 1, 0, 4, 0x01]));
        // Ticket only & truncated trailing header must return false without panicking
        assert!(!contains_key_update_handshake_msg(&[4, 0, 0, 2, 0xaa, 0xbb]));
        assert!(!contains_key_update_handshake_msg(&[4, 0, 0, 10, 0xaa]));
        assert!(!contains_key_update_handshake_msg(&[4, 0]));
        assert!(!contains_key_update_handshake_msg(&[]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tls12_gcm_ktls_iv_avoids_nonce_reuse_and_detects_coalesced_key_update() {
        use super::contains_key_update_handshake_msg;
        use super::linux_impl::aes_gcm_ktls_iv;
        use kaminari::tls::rustls::ProtocolVersion;

        let iv_low = [1, 2, 3, 4, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let (salt12, tail12) = aes_gcm_ktls_iv(ProtocolVersion::TLSv1_2, &iv_low);
        assert_eq!(salt12, [1, 2, 3, 4]);
        assert_eq!(tail12, [0x80, 0, 0, 0, 0, 0, 0, 0]);

        let iv_high = [1, 2, 3, 4, 0x92, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let (_, tail12_high) = aes_gcm_ktls_iv(ProtocolVersion::TLSv1_2, &iv_high);
        assert_eq!(tail12_high, [0x00, 0, 0, 0, 0, 0, 0, 0]);

        let (salt13, tail13) = aes_gcm_ktls_iv(ProtocolVersion::TLSv1_3, &iv_low);
        assert_eq!(salt13, [1, 2, 3, 4]);
        assert_eq!(tail13, [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);

        // Coalesced NewSessionTicket(type=4, len=2) + KeyUpdate(type=24, len=1)
        let coalesced = [4, 0, 0, 2, 0xaa, 0xbb, 24, 0, 0, 1, 0];
        assert!(contains_key_update_handshake_msg(&coalesced));
        let ticket_only = [4, 0, 0, 2, 0xaa, 0xbb];
        assert!(!contains_key_update_handshake_msg(&ticket_only));
    }
}
