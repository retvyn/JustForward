use std::ffi::c_void;
use std::io::{self, Read};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[repr(C)]
pub(crate) struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}
pub(crate) const POLLIN: i16 = 0x0001;
#[cfg(not(target_os = "linux"))]
pub(crate) const POLLOUT: i16 = 0x0004;
pub(crate) const POLLERR: i16 = 0x0008;
pub(crate) const POLLHUP: i16 = 0x0010;
pub(crate) const POLLNVAL: i16 = 0x0020;

pub(crate) const EV_IN: u32 = 0x001;
pub(crate) const EV_OUT: u32 = 0x004;
pub(crate) const EV_ERR: u32 = 0x008;
pub(crate) const EV_HUP: u32 = 0x010;
pub(crate) const EV_RDHUP: u32 = 0x2000;
pub(crate) const TOKEN_WAKE: u64 = u64::MAX;
pub(crate) const TOKEN_LISTENER: u64 = u64::MAX - 1;

#[cfg(target_os = "macos")]
pub(crate) type NfdsT = u32;
#[cfg(not(target_os = "macos"))]
pub(crate) type NfdsT = usize;

const AF_INET: i32 = 2;
#[cfg(target_os = "linux")]
const AF_INET6: i32 = 10;
#[cfg(target_os = "macos")]
const AF_INET6: i32 = 30;
#[cfg(target_os = "freebsd")]
const AF_INET6: i32 = 28;
#[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
const AF_INET6: i32 = 24;

const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
pub(crate) const IPPROTO_TCP: i32 = 6;
const IPPROTO_IPV6: i32 = 41;

#[cfg(target_os = "linux")]
const OS: [i32; 8] = [1, 2, 4, 7, 8, 9, 26, 115];
#[cfg(not(target_os = "linux"))]
const OS: [i32; 8] = [0xffff, 0x0004, 0x1007, 0x1001, 0x1002, 0x0008, 27, 36];
pub(crate) const SOL_SOCKET: i32 = OS[0];
const SO_REUSEADDR: i32 = OS[1];
const SO_ERROR: i32 = OS[2];
const SO_SNDBUF: i32 = OS[3];
const SO_RCVBUF: i32 = OS[4];
const SO_KEEPALIVE: i32 = OS[5];
const IPV6_V6ONLY: i32 = OS[6];
const EINPROGRESS: i32 = OS[7];

#[cfg(target_os = "linux")]
const SO_REUSEPORT: i32 = 15;
#[cfg(target_os = "linux")]
const TCP_KEEP: [i32; 3] = [4, 5, 6];
#[cfg(target_os = "macos")]
const TCP_KEEP: [i32; 3] = [0x10, 0x101, 0x102];

#[repr(C)]
struct SockAddrIn {
    #[cfg(not(target_os = "linux"))]
    sin_len: u8,
    #[cfg(not(target_os = "linux"))]
    sin_family: u8,
    #[cfg(target_os = "linux")]
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}
#[repr(C)]
struct SockAddrIn6 {
    #[cfg(not(target_os = "linux"))]
    sin6_len: u8,
    #[cfg(not(target_os = "linux"))]
    sin6_family: u8,
    #[cfg(target_os = "linux")]
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}
const _: () = {
    assert!(std::mem::size_of::<SockAddrIn>() == 16);
    assert!(std::mem::size_of::<SockAddrIn6>() == 28);
};

extern "C" {
    pub(crate) fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut c_void, optlen: *mut u32) -> i32;
    fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
}

#[inline]
fn cvt(rc: i32) -> io::Result<i32> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

pub(crate) struct OwnedFd(pub(crate) RawFd);
impl OwnedFd {
    fn into_raw(self) -> RawFd {
        let fd = self.0;
        std::mem::forget(self);
        fd
    }
}
impl Drop for OwnedFd {
    fn drop(&mut self) {
        // SAFETY: OwnedFd uniquely owns self.0 and closes it once unless transferred via into_raw().
        unsafe {
            let _ = close(self.0);
        }
    }
}

fn with_sockaddr<R>(addr: SocketAddr, f: impl FnOnce(*const c_void, u32) -> R) -> R {
    match addr {
        SocketAddr::V4(v4) => {
            let sa = SockAddrIn {
                #[cfg(not(target_os = "linux"))]
                sin_len: 16,
                #[cfg(not(target_os = "linux"))]
                sin_family: AF_INET as u8,
                #[cfg(target_os = "linux")]
                sin_family: AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0; 8],
            };
            f((&sa as *const SockAddrIn).cast(), 16)
        }
        SocketAddr::V6(v6) => {
            let sa = SockAddrIn6 {
                #[cfg(not(target_os = "linux"))]
                sin6_len: 28,
                #[cfg(not(target_os = "linux"))]
                sin6_family: AF_INET6 as u8,
                #[cfg(target_os = "linux")]
                sin6_family: AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo().to_be(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            f((&sa as *const SockAddrIn6).cast(), 28)
        }
    }
}

pub(crate) fn set_sockopt_int(fd: RawFd, level: i32, optname: i32, val: i32) -> io::Result<()> {
    // SAFETY: &val points to a valid initialized 4-byte i32 for setsockopt(2).
    cvt(unsafe { setsockopt(fd, level, optname, (&val as *const i32).cast(), 4) }).map(|_| ())
}

#[cfg(target_os = "linux")]
pub(crate) fn set_sockopt_bytes(fd: RawFd, level: i32, optname: i32, bytes: &[u8]) -> io::Result<()> {
    // SAFETY: bytes.as_ptr() is valid for bytes.len() readable bytes during setsockopt(2).
    cvt(unsafe { setsockopt(fd, level, optname, bytes.as_ptr().cast(), bytes.len() as u32) }).map(|_| ())
}

fn bind_fd(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    // SAFETY: with_sockaddr passes an initialized SockAddrIn/SockAddrIn6 pointer matching len.
    cvt(with_sockaddr(addr, |p, l| unsafe { bind(fd, p, l) })).map(|_| ())
}

fn create_bound_fd(
    sock_type: i32,
    addr: SocketAddr,
    reuse_addr: bool,
    dual_v6: bool,
    nonblock: bool,
    reuse_port: bool,
    backlog: Option<i32>,
) -> io::Result<OwnedFd> {
    let g = OwnedFd(platform::create_socket(if addr.is_ipv4() { AF_INET } else { AF_INET6 }, sock_type, nonblock)?);
    if reuse_addr {
        set_sockopt_int(g.0, SOL_SOCKET, SO_REUSEADDR, 1)?;
    }
    #[cfg(target_os = "linux")]
    if reuse_port {
        set_sockopt_int(g.0, SOL_SOCKET, SO_REUSEPORT, 1)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse_port;
    if dual_v6 {
        set_sockopt_int(g.0, IPPROTO_IPV6, IPV6_V6ONLY, 0)?;
    }
    bind_fd(g.0, addr)?;
    if let Some(bl) = backlog {
        // SAFETY: g.0 is a valid bound SOCK_STREAM descriptor owned by g.
        cvt(unsafe { listen(g.0, bl) })?;
    }
    Ok(g)
}

pub fn set_tcp_keepalive(stream: &TcpStream) {
    let fd = stream.as_raw_fd();
    let _ = set_sockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    for (opt, val) in [(TCP_KEEP[0], 30), (TCP_KEEP[1], 10), (TCP_KEEP[2], 3)] {
        let _ = set_sockopt_int(fd, IPPROTO_TCP, opt, val);
    }
}

pub fn start_nonblocking_tcp_connect_with<F: FnOnce(RawFd)>(addr: SocketAddr, cfg: F) -> io::Result<(TcpStream, bool)> {
    let guard = OwnedFd(platform::create_socket(if addr.is_ipv4() { AF_INET } else { AF_INET6 }, SOCK_STREAM, true)?);
    cfg(guard.0);
    // SAFETY: guard.0 is an open non-blocking socket fd and with_sockaddr passes an initialized sockaddr.
    let connected = match cvt(with_sockaddr(addr, |p, l| unsafe { connect(guard.0, p, l) })) {
        Ok(_) => true,
        Err(e) if e.raw_os_error() == Some(EINPROGRESS) => false,
        Err(e) => return Err(e),
    };
    // SAFETY: guard.into_raw() transfers unique ownership of the open socket fd to TcpStream.
    Ok((unsafe { TcpStream::from_raw_fd(guard.into_raw()) }, connected))
}

pub fn connect_udp_with<F: FnOnce(RawFd)>(addr: SocketAddr, cfg: F) -> io::Result<UdpSocket> {
    let guard = OwnedFd(platform::create_socket(if addr.is_ipv4() { AF_INET } else { AF_INET6 }, SOCK_DGRAM, false)?);
    cfg(guard.0);
    // SAFETY: guard.0 is an open UDP socket fd and with_sockaddr passes an initialized sockaddr.
    cvt(with_sockaddr(addr, |p, l| unsafe { connect(guard.0, p, l) }))?;
    // SAFETY: guard.into_raw() transfers unique ownership of the connected UDP socket fd to UdpSocket.
    Ok(unsafe { UdpSocket::from_raw_fd(guard.into_raw()) })
}

pub fn take_socket_error(fd: RawFd) -> io::Result<i32> {
    let (mut so_err, mut len) = (0i32, 4u32);
    // SAFETY: fd is open and &mut so_err / &mut len are initialized stack variables for getsockopt(SO_ERROR).
    cvt(unsafe { getsockopt(fd, SOL_SOCKET, SO_ERROR, (&mut so_err as *mut i32).cast(), &mut len) })?;
    Ok(so_err)
}

pub fn socket_bytes_readable(fd: RawFd) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    const FIONREAD: Option<usize> = Some(0x541B);
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    const FIONREAD: Option<usize> = Some(0x4004_667F);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const FIONREAD: Option<usize> = None;
    let Some(req) = FIONREAD else {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "FIONREAD unsupported"));
    };
    extern "C" {
        fn ioctl(fd: i32, request: usize, ...) -> i32;
    }
    let mut avail = 0i32;
    // SAFETY: fd is open and &mut avail points to an initialized 4-byte i32 for ioctl(FIONREAD).
    retry_eintr_timeout(0, |_| unsafe { ioctl(fd, req, &mut avail as *mut i32) })?;
    Ok(avail.max(0) as usize)
}

/// Best-effort enlarge UDP socket receive/send buffers (never call on TCP sockets).
pub fn set_udp_socket_buffers(fd: RawFd) {
    for opt in [SO_RCVBUF, SO_SNDBUF] {
        for sz in [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024] {
            if set_sockopt_int(fd, SOL_SOCKET, opt, sz).is_ok() {
                break;
            }
        }
    }
}

pub fn bind_tcp_dual_stack(port: u16) -> io::Result<TcpListener> {
    let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    let guard = create_bound_fd(SOCK_STREAM, v6, true, true, false, false, Some(1024))?;
    // SAFETY: guard.into_raw() transfers sole ownership of the listening TCP socket fd to TcpListener.
    Ok(unsafe { TcpListener::from_raw_fd(guard.into_raw()) })
}

pub fn bind_udp_dual_stack(port: u16) -> io::Result<UdpSocket> {
    let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    let guard = create_bound_fd(SOCK_DGRAM, v6, false, true, false, false, None)?;
    // SAFETY: guard.into_raw() transfers sole ownership of the bound UDP socket fd to UdpSocket.
    Ok(unsafe { UdpSocket::from_raw_fd(guard.into_raw()) })
}

#[cfg(target_os = "linux")]
fn bind_reuseport_fds(
    sock_type: i32,
    bind_host: &str,
    port: u16,
    count: usize,
    reuse_addr: bool,
    backlog: Option<i32>,
) -> io::Result<Vec<OwnedFd>> {
    use std::net::{Ipv4Addr, SocketAddrV4, ToSocketAddrs};
    if port == 0 || count == 0 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "SO_REUSEPORT requires explicit port"));
    }
    let bind_one = |a: SocketAddr, dual: bool| create_bound_fd(sock_type, a, reuse_addr, dual, true, true, backlog);
    let (first, addr, dual) = if bind_host.is_empty() {
        let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
        match bind_one(v6, true) {
            Ok(fd) => (fd, v6, true),
            Err(e)
                if !matches!(e.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied)
                    && !matches!(e.raw_os_error(), Some(92 | 95)) =>
            {
                let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
                (bind_one(v4, false)?, v4, false)
            }
            Err(e) => return Err(e),
        }
    } else {
        let a = crate::guard::format_host_port(bind_host, port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no bind addr"))?;
        (bind_one(a, false)?, a, false)
    };
    let mut out = Vec::with_capacity(count);
    out.push(first);
    for _ in 1..count {
        let Ok(fd) = bind_one(addr, dual) else { break };
        out.push(fd);
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
pub fn bind_udp_reuseport_sockets(bind_host: &str, port: u16, count: usize) -> io::Result<Vec<UdpSocket>> {
    Ok(bind_reuseport_fds(SOCK_DGRAM, bind_host, port, count, false, None)?
        .into_iter()
        .map(|fd| {
            set_udp_socket_buffers(fd.0);
            // SAFETY: fd.into_raw() transfers sole ownership of the bound non-blocking UDP socket fd to UdpSocket.
            unsafe { UdpSocket::from_raw_fd(fd.into_raw()) }
        })
        .collect())
}

#[cfg(target_os = "linux")]
pub fn bind_tcp_reuseport_listeners(bind_host: &str, port: u16, count: usize) -> io::Result<Vec<TcpListener>> {
    Ok(bind_reuseport_fds(SOCK_STREAM, bind_host, port, count, true, Some(4096))?
        .into_iter()
        // SAFETY: fd.into_raw() transfers sole ownership of the listening non-blocking TCP socket fd to TcpListener.
        .map(|fd| unsafe { TcpListener::from_raw_fd(fd.into_raw()) })
        .collect())
}

fn retry_eintr_timeout(timeout_ms: i32, mut op: impl FnMut(i32) -> i32) -> io::Result<i32> {
    let (mut deadline, mut cur_ms) = (None, timeout_ms);
    loop {
        let rc = op(cur_ms);
        if rc >= 0 {
            return Ok(rc);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
        if timeout_ms > 0 {
            let dl = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_millis(timeout_ms as u64));
            let Some(rem) = dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                return Ok(0);
            };
            cur_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
        }
    }
}

pub(crate) fn poll_retry(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<i32> {
    // SAFETY: fds.as_mut_ptr() points to fds.len() initialized #[repr(C)] PollFd elements.
    retry_eintr_timeout(timeout_ms, |ms| unsafe { poll(fds.as_mut_ptr(), fds.len() as NfdsT, ms) })
}

pub struct WakePipe {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
    woken: AtomicBool,
}

impl WakePipe {
    pub fn new() -> io::Result<Self> {
        let [read_fd, write_fd] = platform::create_nonblocking_cloexec_pipe()?;
        Ok(Self { read_fd: OwnedFd(read_fd), write_fd: OwnedFd(write_fd), woken: AtomicBool::new(false) })
    }
    pub fn read_fd(&self) -> RawFd {
        self.read_fd.0
    }
    pub fn is_woken(&self) -> bool {
        self.woken.load(Ordering::Acquire)
    }
    pub fn wait_timeout(&self, timeout_ms: i32) -> bool {
        if self.is_woken() {
            return true;
        }
        let mut fds = [PollFd { fd: self.read_fd.0, events: POLLIN, revents: 0 }];
        match poll_retry(&mut fds, timeout_ms) {
            Err(_) => true,
            Ok(0) => false,
            Ok(_) => (fds[0].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0,
        }
    }
    pub fn wake(&self) {
        if !self.woken.swap(true, Ordering::AcqRel) {
            let b = [1u8; 1];
            // SAFETY: self.write_fd.0 is an open non-blocking pipe fd and b has length 1.
            while unsafe { write(self.write_fd.0, b.as_ptr().cast(), 1) } < 0
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
        }
    }
}

pub(crate) struct StdioPipeReader {
    stdin_fd: RawFd,
    stdout_fd: RawFd,
    stdout_broken: Arc<AtomicBool>,
    wake: Arc<WakePipe>,
}

impl StdioPipeReader {
    pub(crate) fn new(stdin_fd: RawFd, stdout_fd: RawFd, stdout_broken: Arc<AtomicBool>, wake: Arc<WakePipe>) -> Self {
        Self { stdin_fd, stdout_fd, stdout_broken, wake }
    }
    #[inline]
    fn stopped(&self) -> bool {
        self.stdout_broken.load(Ordering::Acquire) || self.wake.is_woken()
    }
}

impl Read for StdioPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while !buf.is_empty() && !self.stopped() {
            let mut pfds = [
                PollFd { fd: self.stdin_fd, events: POLLIN, revents: 0 },
                PollFd { fd: self.wake.read_fd(), events: POLLIN, revents: 0 },
                PollFd { fd: self.stdout_fd, events: POLLERR | POLLHUP, revents: 0 },
            ];
            if poll_retry(&mut pfds[..if self.stdout_fd >= 0 { 3 } else { 2 }], -1)? == 0 {
                continue;
            }
            if self.stopped()
                || (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0
                || (pfds[0].revents & POLLNVAL) != 0
            {
                return Ok(0);
            }
            if self.stdout_fd >= 0 {
                if (pfds[2].revents & (POLLERR | POLLHUP)) != 0 {
                    self.stdout_broken.store(true, Ordering::Release);
                    return Ok(0);
                }
                if (pfds[2].revents & POLLNVAL) != 0 {
                    self.stdout_fd = -1;
                }
            }
            let in_rev = pfds[0].revents;
            if (in_rev & (POLLIN | POLLERR | POLLHUP)) == 0 {
                continue;
            }
            loop {
                // SAFETY: self.stdin_fd is a valid readable fd and buf has buf.len() writable bytes.
                let n = unsafe { read(self.stdin_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::Interrupted if self.stopped() => return Ok(0),
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock if (in_rev & (POLLERR | POLLHUP)) != 0 => return Ok(0),
                    io::ErrorKind::WouldBlock => break,
                    _ => return Err(err),
                }
            }
        }
        Ok(0)
    }
}

pub(crate) fn init_poller(wake_fd: RawFd, fd: RawFd) -> io::Result<platform::EventPoller> {
    let mut p = platform::EventPoller::new()?;
    p.add(wake_fd, EV_IN | EV_ERR | EV_HUP, TOKEN_WAKE)?;
    p.add(fd, EV_IN | EV_ERR | EV_HUP, TOKEN_LISTENER)?;
    Ok(p)
}

#[cfg(target_os = "linux")]
pub(crate) mod platform {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    const O_NONBLOCK: i32 = 0o4000;
    const O_CLOEXEC: i32 = 0o2000000;
    const EPOLL_CTL_ADD: i32 = 1;
    const EPOLL_CTL_DEL: i32 = 2;
    const EPOLL_CTL_MOD: i32 = 3;
    const MSG_DONTWAIT: i32 = 0x40;
    pub(crate) const UDP_BATCH: usize = 32;
    const UDP_SLOT_LEN: usize = 65536;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoVec {
        iov_base: *mut c_void,
        iov_len: usize,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MsgHdr {
        msg_name: *mut c_void,
        msg_namelen: u32,
        #[cfg(target_pointer_width = "64")]
        _pad0: u32,
        msg_iov: *mut IoVec,
        msg_iovlen: usize,
        msg_control: *mut c_void,
        msg_controllen: usize,
        msg_flags: i32,
        #[cfg(target_pointer_width = "64")]
        _pad1: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MmsgHdr {
        msg_hdr: MsgHdr,
        msg_len: u32,
        #[cfg(target_pointer_width = "64")]
        _pad: u32,
    }
    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    struct SockAddrStorage {
        ss_family: u16,
        data: [u8; 126],
    }
    #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
    #[derive(Clone, Copy)]
    struct EpollEvent {
        events: u32,
        data: u64,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(std::mem::size_of::<IoVec>() == 16);
        assert!(std::mem::size_of::<MsgHdr>() == 56);
        assert!(std::mem::size_of::<MmsgHdr>() == 64);
    };
    const _: () = assert!(std::mem::size_of::<SockAddrStorage>() == 128);
    #[cfg(target_arch = "x86_64")]
    const _: () = assert!(std::mem::size_of::<EpollEvent>() == 12);
    #[cfg(target_arch = "aarch64")]
    const _: () = assert!(std::mem::size_of::<EpollEvent>() == 16);

    extern "C" {
        fn pipe2(fds: *mut i32, flags: i32) -> i32;
        fn epoll_create1(flags: i32) -> i32;
        fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
        fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
        fn recvmmsg(sockfd: i32, msgvec: *mut MmsgHdr, vlen: u32, flags: i32, timeout: *mut c_void) -> i32;
        fn sendmmsg(sockfd: i32, msgvec: *mut MmsgHdr, vlen: u32, flags: i32) -> i32;
    }

    #[inline]
    fn zero_mmsg() -> MmsgHdr {
        // SAFETY: MmsgHdr is a plain repr(C) POD struct where all-zero bits are valid.
        unsafe { std::mem::zeroed() }
    }

    pub(crate) struct UdpRecvIo {
        buf: Vec<u8>,
        addrs: [SockAddrStorage; UDP_BATCH],
        iovs: [IoVec; UDP_BATCH],
        msgs: [MmsgHdr; UDP_BATCH],
    }

    impl UdpRecvIo {
        pub(crate) fn new() -> Self {
            Self {
                buf: vec![0u8; UDP_BATCH * UDP_SLOT_LEN],
                addrs: [SockAddrStorage { ss_family: 0, data: [0; 126] }; UDP_BATCH],
                iovs: [IoVec { iov_base: std::ptr::null_mut(), iov_len: 0 }; UDP_BATCH],
                msgs: [zero_mmsg(); UDP_BATCH],
            }
        }
        pub(crate) fn recv(&mut self, sock: &UdpSocket, capture_addr: bool) -> io::Result<usize> {
            let fd = sock.as_raw_fd();
            for (((slot_buf, iov), msg), addr) in self
                .buf
                .as_chunks_mut::<UDP_SLOT_LEN>()
                .0
                .iter_mut()
                .zip(self.iovs.iter_mut())
                .zip(self.msgs.iter_mut())
                .zip(self.addrs.iter_mut())
            {
                *iov = IoVec { iov_base: slot_buf.as_mut_ptr().cast(), iov_len: UDP_SLOT_LEN };
                *msg = zero_mmsg();
                msg.msg_hdr.msg_iov = iov as *mut IoVec;
                msg.msg_hdr.msg_iovlen = 1;
                if capture_addr {
                    msg.msg_hdr.msg_name = (addr as *mut SockAddrStorage).cast();
                    msg.msg_hdr.msg_namelen = 128;
                }
            }
            // SAFETY: msgs/iovs/addrs/buf uniquely borrowed with disjoint slots and NULL timeout.
            retry_eintr_timeout(0, |_| unsafe {
                recvmmsg(fd, self.msgs.as_mut_ptr(), UDP_BATCH as u32, MSG_DONTWAIT, std::ptr::null_mut())
            })
            .map(|rc| (rc as usize).min(UDP_BATCH))
        }
        #[inline]
        pub(crate) fn packet_data(&self, i: usize) -> &[u8] {
            let base = i * UDP_SLOT_LEN;
            &self.buf[base..base + (self.msgs[i].msg_len as usize).min(UDP_SLOT_LEN)]
        }
        #[inline]
        pub(crate) fn packet_addr(&self, i: usize) -> Option<SocketAddr> {
            let (ss, len) = (&self.addrs[i], self.msgs[i].msg_hdr.msg_namelen);
            let (fam, port) = (ss.ss_family as i32, u16::from_be_bytes([ss.data[0], ss.data[1]]));
            if fam == super::AF_INET && len >= 16 {
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(ss.data[2], ss.data[3], ss.data[4], ss.data[5]),
                    port,
                )))
            } else if fam == super::AF_INET6 && len >= 28 {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&ss.data[6..22]);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(oct),
                    port,
                    u32::from_be_bytes([ss.data[2], ss.data[3], ss.data[4], ss.data[5]]),
                    u32::from_ne_bytes([ss.data[22], ss.data[23], ss.data[24], ss.data[25]]),
                )))
            } else {
                None
            }
        }
    }

    pub(crate) struct UdpSendIo {
        iovs: [IoVec; UDP_BATCH],
        msgs: [MmsgHdr; UDP_BATCH],
    }

    impl UdpSendIo {
        pub(crate) fn new() -> Self {
            Self {
                iovs: [IoVec { iov_base: std::ptr::null_mut(), iov_len: 0 }; UDP_BATCH],
                msgs: [zero_mmsg(); UDP_BATCH],
            }
        }
        pub(crate) fn send_batch(
            &mut self,
            sock: &UdpSocket,
            target: Option<SocketAddr>,
            payloads: &[&[u8]],
        ) -> io::Result<(usize, usize)> {
            if payloads.is_empty() {
                return Ok((0, 0));
            }
            if payloads.len() == 1 {
                let n = match target {
                    Some(a) => sock.send_to(payloads[0], a)?,
                    None => sock.send(payloads[0])?,
                };
                return Ok((1, n));
            }
            let count = payloads.len().min(UDP_BATCH);
            let mut ss = [0u32; 7]; // 28 bytes, 4-byte aligned for SockAddrIn / SockAddrIn6
            let (addr_ptr, addr_len) = match target {
                Some(a) => {
                    let l = super::with_sockaddr(a, |p, l| {
                        // SAFETY: with_sockaddr passes an initialized sockaddr of l <= 28 bytes; ss is 28 bytes.
                        unsafe {
                            std::ptr::copy_nonoverlapping(p.cast::<u8>(), ss.as_mut_ptr().cast::<u8>(), l as usize)
                        };
                        l
                    });
                    (ss.as_mut_ptr().cast(), l)
                }
                None => (std::ptr::null_mut(), 0),
            };
            for ((p, iov), msg) in payloads.iter().take(count).zip(self.iovs.iter_mut()).zip(self.msgs.iter_mut()) {
                *iov = IoVec { iov_base: p.as_ptr().cast_mut().cast(), iov_len: p.len() };
                *msg = zero_mmsg();
                msg.msg_hdr.msg_name = addr_ptr;
                msg.msg_hdr.msg_namelen = addr_len;
                msg.msg_hdr.msg_iov = iov as *mut IoVec;
                msg.msg_hdr.msg_iovlen = 1;
            }
            // SAFETY: msgs/iovs uniquely borrowed; ss and payloads stay alive for sendmmsg(2).
            let sent = (retry_eintr_timeout(0, |_| unsafe {
                sendmmsg(sock.as_raw_fd(), self.msgs.as_mut_ptr(), count as u32, MSG_DONTWAIT)
            })? as usize)
                .min(count);
            Ok((sent, self.msgs[..sent].iter().fold(0usize, |a, m| a.saturating_add(m.msg_len as usize))))
        }
    }

    pub(crate) struct EventPoller(OwnedFd);
    impl EventPoller {
        pub(crate) fn new() -> io::Result<Self> {
            // SAFETY: epoll_create1 with EPOLL_CLOEXEC takes no memory pointers.
            cvt(unsafe { epoll_create1(O_CLOEXEC) }).map(|fd| Self(OwnedFd(fd)))
        }
        fn ctl(&self, op: i32, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
            let mut ev = EpollEvent { events, data: token };
            // SAFETY: self.0.0 is a valid epoll fd, fd is open, and &mut ev is an ABI-matched EpollEvent.
            cvt(unsafe { epoll_ctl(self.0 .0, op, fd, &mut ev) }).map(|_| ())
        }
        pub(crate) fn add(&mut self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
            self.ctl(EPOLL_CTL_ADD, fd, events, token)
        }
        pub(crate) fn sync(&mut self, fd: RawFd, cur: &mut u32, desired: u32, token: u64) -> bool {
            if *cur == desired {
                return true;
            }
            let ok = if desired == 0 {
                self.del(fd);
                true
            } else {
                self.ctl(if *cur == 0 { EPOLL_CTL_ADD } else { EPOLL_CTL_MOD }, fd, desired, token).is_ok()
            };
            if ok {
                *cur = desired;
            }
            ok
        }
        pub(crate) fn del(&mut self, fd: RawFd) {
            // SAFETY: self.0.0 is a valid epoll fd; Linux >= 2.6.9 accepts NULL event for EPOLL_CTL_DEL.
            unsafe {
                let _ = epoll_ctl(self.0 .0, EPOLL_CTL_DEL, fd, std::ptr::null_mut());
            }
        }
        pub(crate) fn wait(&mut self, out: &mut [(u64, u32)], timeout_ms: i32) -> io::Result<usize> {
            let mut raw = [EpollEvent { events: 0, data: 0 }; 256];
            let max = out.len().min(raw.len()) as i32;
            // SAFETY: raw.as_mut_ptr() points to max writable EpollEvent slots.
            let n = retry_eintr_timeout(timeout_ms, |ms| unsafe { epoll_wait(self.0 .0, raw.as_mut_ptr(), max, ms) })?
                as usize;
            for (dst, &ev) in out.iter_mut().zip(&raw[..n]) {
                *dst = (ev.data, ev.events);
            }
            Ok(n)
        }
    }

    pub fn create_socket(domain: i32, sock_type: i32, nonblock: bool) -> io::Result<RawFd> {
        // SAFETY: Standard POSIX socket(2) call with validated domain/type flags.
        cvt(unsafe { super::socket(domain, sock_type | O_CLOEXEC | if nonblock { O_NONBLOCK } else { 0 }, 0) })
    }
    pub fn create_nonblocking_cloexec_pipe() -> io::Result<[RawFd; 2]> {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element i32 array writable by pipe2(2).
        cvt(unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) })?;
        Ok(fds)
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) mod platform {
    use super::*;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    const O_NONBLOCK: i32 = 0o4000;
    pub(crate) const UDP_BATCH: usize = 1;

    extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }

    pub(crate) struct UdpRecvIo(Vec<u8>, usize, Option<SocketAddr>);
    impl UdpRecvIo {
        pub(crate) fn new() -> Self {
            Self(vec![0u8; 65535], 0, None)
        }
        pub(crate) fn recv(&mut self, sock: &UdpSocket, capture_addr: bool) -> io::Result<usize> {
            (self.1, self.2) = if capture_addr {
                let (n, a) = sock.recv_from(&mut self.0)?;
                (n, Some(a))
            } else {
                (sock.recv(&mut self.0)?, None)
            };
            Ok(1)
        }
        #[inline]
        pub(crate) fn packet_data(&self, _: usize) -> &[u8] {
            &self.0[..self.1]
        }
        #[inline]
        pub(crate) fn packet_addr(&self, _: usize) -> Option<SocketAddr> {
            self.2
        }
    }

    pub(crate) struct UdpSendIo;
    impl UdpSendIo {
        pub(crate) fn new() -> Self {
            Self
        }
        pub(crate) fn send_batch(
            &mut self,
            sock: &UdpSocket,
            target: Option<SocketAddr>,
            payloads: &[&[u8]],
        ) -> io::Result<(usize, usize)> {
            let Some(&p) = payloads.first() else {
                return Ok((0, 0));
            };
            Ok((1, target.map_or_else(|| sock.send(p), |a| sock.send_to(p, a))?))
        }
    }

    pub(crate) struct EventPoller(Vec<PollFd>, Vec<u64>);
    impl EventPoller {
        pub(crate) fn new() -> io::Result<Self> {
            Ok(Self(Vec::with_capacity(64), Vec::with_capacity(64)))
        }
        pub(crate) fn add(&mut self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
            let p =
                (if (events & EV_IN) != 0 { POLLIN } else { 0 }) | (if (events & EV_OUT) != 0 { POLLOUT } else { 0 });
            if let Some(pos) = self.0.iter().position(|f| f.fd == fd) {
                (self.0[pos].events, self.1[pos]) = (p, token);
            } else {
                self.0.push(PollFd { fd, events: p, revents: 0 });
                self.1.push(token);
            }
            Ok(())
        }
        pub(crate) fn sync(&mut self, fd: RawFd, cur: &mut u32, desired: u32, token: u64) -> bool {
            if *cur != desired {
                if desired == 0 {
                    self.del(fd);
                } else {
                    let _ = self.add(fd, desired, token);
                }
                *cur = desired;
            }
            true
        }
        pub(crate) fn del(&mut self, fd: RawFd) {
            if let Some(pos) = self.0.iter().position(|f| f.fd == fd) {
                self.0.swap_remove(pos);
                self.1.swap_remove(pos);
            }
            if self.0.len() <= 2 && self.0.capacity() > 256 {
                self.0.shrink_to_fit();
                self.1.shrink_to_fit();
            }
        }
        pub(crate) fn wait(&mut self, out: &mut [(u64, u32)], timeout_ms: i32) -> io::Result<usize> {
            if poll_retry(&mut self.0, timeout_ms)? == 0 {
                return Ok(0);
            }
            let mut n = 0usize;
            for (pfd, &tok) in self.0.iter().zip(self.1.iter()) {
                let r = pfd.revents;
                if r != 0 {
                    out[n] = (
                        tok,
                        (if (r & POLLIN) != 0 { EV_IN } else { 0 })
                            | (if (r & POLLOUT) != 0 { EV_OUT } else { 0 })
                            | (if (r & (POLLERR | POLLNVAL)) != 0 { EV_ERR } else { 0 })
                            | (if (r & (POLLHUP | POLLNVAL)) != 0 { EV_HUP } else { 0 }),
                    );
                    n += 1;
                    if n == out.len() {
                        break;
                    }
                }
            }
            Ok(n)
        }
    }

    fn set_fd_flags(fd: RawFd, nonblock: bool) -> io::Result<()> {
        // SAFETY: fd is a freshly created open descriptor (F_SETFD=2, FD_CLOEXEC=1, F_GETFL=3, F_SETFL=4).
        cvt(unsafe { fcntl(fd, 2, 1) })?;
        if nonblock {
            // SAFETY: fd is valid; F_GETFL takes no extra arguments.
            let flags = cvt(unsafe { fcntl(fd, 3) })?;
            // SAFETY: fd is valid and flags is a non-negative descriptor flag bitmask.
            cvt(unsafe { fcntl(fd, 4, flags | O_NONBLOCK) })?;
        }
        Ok(())
    }
    pub fn create_socket(domain: i32, sock_type: i32, nonblock: bool) -> io::Result<RawFd> {
        // SAFETY: Standard POSIX socket(2) call with validated domain/type constants.
        let guard = OwnedFd(cvt(unsafe { super::socket(domain, sock_type, 0) })?);
        set_fd_flags(guard.0, nonblock)?;
        Ok(guard.into_raw())
    }
    pub fn create_nonblocking_cloexec_pipe() -> io::Result<[RawFd; 2]> {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element i32 array writable by pipe(2).
        cvt(unsafe { pipe(fds.as_mut_ptr()) })?;
        let (r, w) = (OwnedFd(fds[0]), OwnedFd(fds[1]));
        set_fd_flags(r.0, true)?;
        set_fd_flags(w.0, true)?;
        Ok([r.into_raw(), w.into_raw()])
    }
}
