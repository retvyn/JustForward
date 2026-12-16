use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[repr(C)]
pub(crate) struct PollFd { pub fd: i32, pub events: i16, pub revents: i16 }
pub(crate) const POLLIN: i16 = 0x0001;
pub(crate) const POLLOUT: i16 = 0x0004;
pub(crate) const POLLERR: i16 = 0x0008;
pub(crate) const POLLHUP: i16 = 0x0010;
pub(crate) const POLLNVAL: i16 = 0x0020;

#[cfg(target_os = "macos")] pub(crate) type NfdsT = u32;
#[cfg(not(target_os = "macos"))] pub(crate) type NfdsT = usize;
const AF_INET: i32 = 2;
#[cfg(target_os = "linux")] const AF_INET6: i32 = 10;
#[cfg(target_os = "macos")] const AF_INET6: i32 = 30;
#[cfg(target_os = "freebsd")] const AF_INET6: i32 = 28;
#[cfg(any(target_os = "openbsd", target_os = "netbsd"))] const AF_INET6: i32 = 24;

const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
#[cfg(any(target_os = "linux", target_os = "macos"))] const IPPROTO_TCP: i32 = 6;
const IPPROTO_IPV6: i32 = 41;
#[cfg(target_os = "linux")] const SOL_SOCKET: i32 = 1;
#[cfg(target_os = "linux")] const SO_REUSEADDR: i32 = 2;
#[cfg(target_os = "linux")] const SO_ERROR: i32 = 4;
#[cfg(target_os = "linux")] const SO_KEEPALIVE: i32 = 9;
#[cfg(target_os = "linux")] const TCP_KEEPIDLE: i32 = 4;
#[cfg(target_os = "linux")] const TCP_KEEPINTVL: i32 = 5;
#[cfg(target_os = "linux")] const TCP_KEEPCNT: i32 = 6;
#[cfg(target_os = "linux")] const IPV6_V6ONLY: i32 = 26;
#[cfg(target_os = "linux")] const EINPROGRESS: i32 = 115;
#[cfg(not(target_os = "linux"))] const SOL_SOCKET: i32 = 0xffff;
#[cfg(not(target_os = "linux"))] const SO_REUSEADDR: i32 = 0x0004;
#[cfg(not(target_os = "linux"))] const SO_KEEPALIVE: i32 = 0x0008;
#[cfg(not(target_os = "linux"))] const SO_ERROR: i32 = 0x1007;
#[cfg(target_os = "macos")] const TCP_KEEPALIVE: i32 = 0x10;
#[cfg(target_os = "macos")] const TCP_KEEPINTVL: i32 = 0x101;
#[cfg(target_os = "macos")] const TCP_KEEPCNT: i32 = 0x102;
#[cfg(not(target_os = "linux"))] const IPV6_V6ONLY: i32 = 27;
#[cfg(not(target_os = "linux"))] const EINPROGRESS: i32 = 36;
const CONNECT_STOP_POLL_SLICE_MS: i32 = 50;

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrIn { sin_family: u16, sin_port: u16, sin_addr: [u8; 4], sin_zero: [u8; 8] }
#[cfg(not(target_os = "linux"))]
#[repr(C)]
struct SockAddrIn { sin_len: u8, sin_family: u8, sin_port: u16, sin_addr: [u8; 4], sin_zero: [u8; 8] }
const _: () = assert!(std::mem::size_of::<SockAddrIn>() == 16);

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrIn6 { sin6_family: u16, sin6_port: u16, sin6_flowinfo: u32, sin6_addr: [u8; 16], sin6_scope_id: u32 }
#[cfg(not(target_os = "linux"))]
#[repr(C)]
struct SockAddrIn6 { sin6_len: u8, sin6_family: u8, sin6_port: u16, sin6_flowinfo: u32, sin6_addr: [u8; 16], sin6_scope_id: u32 }
const _: () = assert!(std::mem::size_of::<SockAddrIn6>() == 28);

extern "C" {
    pub(crate) fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    pub(crate) fn close(fd: i32) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut c_void, optlen: *mut u32) -> i32;
    fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
}

struct OwnedFd(RawFd);
impl OwnedFd {
    fn into_raw(self) -> RawFd { let fd = self.0; std::mem::forget(self); fd }
}
impl Drop for OwnedFd {
    fn drop(&mut self) {
        // SAFETY: OwnedFd uniquely owns self.0 and closes it once unless transferred via into_raw().
        unsafe { let _ = close(self.0); }
    }
}

fn make_in4(v4: SocketAddrV4) -> SockAddrIn {
    #[cfg(target_os = "linux")]
    { SockAddrIn { sin_family: AF_INET as u16, sin_port: v4.port().to_be(), sin_addr: v4.ip().octets(), sin_zero: [0u8; 8] } }
    #[cfg(not(target_os = "linux"))]
    { SockAddrIn { sin_len: std::mem::size_of::<SockAddrIn>() as u8, sin_family: AF_INET as u8, sin_port: v4.port().to_be(), sin_addr: v4.ip().octets(), sin_zero: [0u8; 8] } }
}

fn make_in6(v6: SocketAddrV6) -> SockAddrIn6 {
    #[cfg(target_os = "linux")]
    { SockAddrIn6 { sin6_family: AF_INET6 as u16, sin6_port: v6.port().to_be(), sin6_flowinfo: v6.flowinfo().to_be(), sin6_addr: v6.ip().octets(), sin6_scope_id: v6.scope_id() } }
    #[cfg(not(target_os = "linux"))]
    { SockAddrIn6 { sin6_len: std::mem::size_of::<SockAddrIn6>() as u8, sin6_family: AF_INET6 as u8, sin6_port: v6.port().to_be(), sin6_flowinfo: v6.flowinfo().to_be(), sin6_addr: v6.ip().octets(), sin6_scope_id: v6.scope_id() } }
}

fn make_in6_any(port: u16) -> SockAddrIn6 {
    #[cfg(target_os = "linux")]
    { SockAddrIn6 { sin6_family: AF_INET6 as u16, sin6_port: port.to_be(), sin6_flowinfo: 0, sin6_addr: [0u8; 16], sin6_scope_id: 0 } }
    #[cfg(not(target_os = "linux"))]
    { SockAddrIn6 { sin6_len: std::mem::size_of::<SockAddrIn6>() as u8, sin6_family: AF_INET6 as u8, sin6_port: port.to_be(), sin6_flowinfo: 0, sin6_addr: [0u8; 16], sin6_scope_id: 0 } }
}

fn set_sockopt_int(fd: RawFd, level: i32, optname: i32, val: i32) -> io::Result<()> {
    // SAFETY: &val points to a valid initialized 4-byte i32 for the duration of the syscall.
    if unsafe { setsockopt(fd, level, optname, (&val as *const i32).cast::<c_void>(), 4) } != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn create_dual_stack_ipv6_socket(sock_type: i32, port: u16, reuse_addr: bool) -> io::Result<OwnedFd> {
    let guard = OwnedFd(platform::create_cloexec_ipv6_socket(sock_type)?);
    if reuse_addr { set_sockopt_int(guard.0, SOL_SOCKET, SO_REUSEADDR, 1)?; }
    set_sockopt_int(guard.0, IPPROTO_IPV6, IPV6_V6ONLY, 0)?;
    let addr = make_in6_any(port);
    // SAFETY: &addr is a valid initialized #[repr(C)] SockAddrIn6 matching size_of::<SockAddrIn6>().
    if unsafe { bind(guard.0, (&addr as *const SockAddrIn6).cast::<c_void>(), std::mem::size_of::<SockAddrIn6>() as u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(guard)
}

pub fn set_tcp_keepalive(stream: &TcpStream) {
    let fd = stream.as_raw_fd();
    let _ = set_sockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
    #[cfg(target_os = "linux")]
    {
        let _ = set_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE, 30);
        let _ = set_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, 10);
        let _ = set_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, 3);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = set_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPALIVE, 30);
        let _ = set_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, 10);
        let _ = set_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, 3);
    }
}

pub fn connect_tcp_with_stop(addr: SocketAddr, timeout: Duration, stop: &AtomicBool) -> io::Result<TcpStream> {
    if stop.load(Ordering::Acquire) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "tcp dial aborted"));
    }
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp dial timeout overflow"));
    };
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    let guard = OwnedFd(platform::create_nonblocking_cloexec_tcp_socket(domain)?);
    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = make_in4(v4);
            // SAFETY: guard.0 is an open socket fd and &sa is a valid initialized #[repr(C)] SockAddrIn.
            unsafe { connect(guard.0, (&sa as *const SockAddrIn).cast::<c_void>(), std::mem::size_of::<SockAddrIn>() as u32) }
        }
        SocketAddr::V6(v6) => {
            let sa = make_in6(v6);
            // SAFETY: guard.0 is an open socket fd and &sa is a valid initialized #[repr(C)] SockAddrIn6.
            unsafe { connect(guard.0, (&sa as *const SockAddrIn6).cast::<c_void>(), std::mem::size_of::<SockAddrIn6>() as u32) }
        }
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EINPROGRESS) && err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
        loop {
            if stop.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "tcp dial aborted"));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "tcp dial timed out"));
            };
            let slice_ms = rem.as_millis().clamp(1, CONNECT_STOP_POLL_SLICE_MS as u128) as i32;
            let mut pfd = [PollFd { fd: guard.0, events: POLLOUT, revents: 0 }];
            let prc = poll_retry(&mut pfd, slice_ms)?;
            if stop.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "tcp dial aborted"));
            }
            if prc == 0 {
                continue;
            }
            if (pfd[0].revents & POLLNVAL) != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp dial fd invalid"));
            }
            if (pfd[0].revents & (POLLOUT | POLLERR | POLLHUP)) == 0 {
                continue;
            }
            let mut so_err: i32 = 0;
            let mut so_len: u32 = std::mem::size_of::<i32>() as u32;
            // SAFETY: guard.0 is an open socket fd; &mut so_err and &mut so_len are valid writable pointers.
            if unsafe { getsockopt(guard.0, SOL_SOCKET, SO_ERROR, (&mut so_err as *mut i32).cast::<c_void>(), &mut so_len as *mut u32) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if so_err != 0 {
                return Err(io::Error::from_raw_os_error(so_err));
            }
            if (pfd[0].revents & POLLOUT) == 0 && (pfd[0].revents & (POLLERR | POLLHUP)) != 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "tcp dial closed before writable"));
            }
            break;
        }
    }
    // SAFETY: guard.into_raw() transfers sole ownership of the connected TCP socket fd to TcpStream.
    let stream = unsafe { TcpStream::from_raw_fd(guard.into_raw()) };
    stream.set_nonblocking(false)?;
    Ok(stream)
}

pub fn bind_tcp_dual_stack(port: u16) -> io::Result<TcpListener> {
    let guard = create_dual_stack_ipv6_socket(SOCK_STREAM, port, true)?;
    // SAFETY: guard.0 is a valid bound SOCK_STREAM descriptor owned by guard.
    if unsafe { listen(guard.0, 1024) } != 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: guard.into_raw() transfers sole ownership of the listening TCP socket fd to TcpListener.
    Ok(unsafe { TcpListener::from_raw_fd(guard.into_raw()) })
}

pub fn bind_udp_dual_stack(port: u16) -> io::Result<UdpSocket> {
    let guard = create_dual_stack_ipv6_socket(SOCK_DGRAM, port, false)?;
    // SAFETY: guard.into_raw() transfers sole ownership of the bound UDP socket fd to UdpSocket.
    Ok(unsafe { UdpSocket::from_raw_fd(guard.into_raw()) })
}

pub(crate) fn poll_retry(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<i32> {
    let mut deadline: Option<Instant> = None;
    let mut cur_ms = timeout_ms;
    loop {
        // SAFETY: fds.as_mut_ptr() points to fds.len() initialized #[repr(C)] PollFd elements.
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as NfdsT, cur_ms) };
        if rc >= 0 { return Ok(rc); }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted { return Err(err); }
        if timeout_ms > 0 {
            let dl = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_millis(timeout_ms as u64));
            let Some(rem) = dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                return Ok(0);
            };
            cur_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
        }
    }
}

pub struct WakePipe { read_fd: RawFd, write_fd: RawFd, woken: AtomicBool }

impl WakePipe {
    pub fn new() -> io::Result<Self> {
        let [read_fd, write_fd] = platform::create_nonblocking_cloexec_pipe()?;
        Ok(Self { read_fd, write_fd, woken: AtomicBool::new(false) })
    }
    pub fn read_fd(&self) -> RawFd { self.read_fd }
    pub fn is_woken(&self) -> bool { self.woken.load(Ordering::Acquire) }
    pub fn wait_timeout(&self, timeout_ms: i32) -> bool {
        if self.is_woken() { return true; }
        let mut fds = [PollFd { fd: self.read_fd, events: POLLIN, revents: 0 }];
        match poll_retry(&mut fds, timeout_ms) {
            Err(_) => true, Ok(0) => false, Ok(_) => (fds[0].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0,
        }
    }
    pub fn wake(&self) {
        if !self.woken.swap(true, Ordering::AcqRel) {
            let b = [1u8; 1];
            loop {
                // SAFETY: self.write_fd is an open non-blocking pipe fd and b has length 1.
                let rc = unsafe { write(self.write_fd, b.as_ptr().cast::<c_void>(), 1) };
                if rc >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    break;
                }
            }
        }
    }
    pub fn wait_readable(&self, target_fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
        if self.is_woken() { return Ok(false); }
        let mut fds = [PollFd { fd: target_fd, events: POLLIN, revents: 0 }, PollFd { fd: self.read_fd, events: POLLIN, revents: 0 }];
        if poll_retry(&mut fds, timeout_ms)? == 0 { return Ok(false); }
        if (fds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 { return Ok(false); }
        if (fds[0].revents & POLLNVAL) != 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "poll target fd invalid (POLLNVAL)")); }
        Ok((fds[0].revents & (POLLIN | POLLERR | POLLHUP)) != 0)
    }
}

impl Drop for WakePipe {
    fn drop(&mut self) {
        // SAFETY: WakePipe uniquely owns both pipe descriptors and closes them once on drop.
        unsafe { let _ = close(self.read_fd); let _ = close(self.write_fd); }
    }
}

pub(crate) struct StdioPipeReader {
    stdin_fd: RawFd,
    stdout_fd: RawFd,
    watch_stdout: bool,
    stdout_broken: Arc<AtomicBool>,
    wake: Arc<WakePipe>,
}

impl StdioPipeReader {
    pub(crate) fn new(
        stdin_fd: RawFd,
        stdout_fd: RawFd,
        stdout_broken: Arc<AtomicBool>,
        wake: Arc<WakePipe>,
    ) -> Self {
        Self {
            stdin_fd,
            stdout_fd,
            watch_stdout: stdout_fd >= 0,
            stdout_broken,
            wake,
        }
    }
}

impl Read for StdioPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.stdout_broken.load(Ordering::Acquire) || self.wake.is_woken() {
                return Ok(0);
            }
            let mut pfds = [
                PollFd { fd: self.stdin_fd, events: POLLIN, revents: 0 },
                PollFd { fd: self.wake.read_fd(), events: POLLIN, revents: 0 },
                PollFd { fd: self.stdout_fd, events: POLLERR | POLLHUP, revents: 0 },
            ];
            let nfds = if self.watch_stdout { 3 } else { 2 };
            let rc = poll_retry(&mut pfds[..nfds], -1)?;
            if rc == 0 {
                continue;
            }
            if self.stdout_broken.load(Ordering::Acquire)
                || (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0
            {
                return Ok(0);
            }
            if self.watch_stdout {
                let srev = pfds[2].revents;
                if (srev & (POLLERR | POLLHUP)) != 0 {
                    self.stdout_broken.store(true, Ordering::Release);
                    return Ok(0);
                }
                if (srev & POLLNVAL) != 0 {
                    // Non-pollable stdout (e.g. macOS /dev/null char device): rely on write EPIPE + wake.
                    self.watch_stdout = false;
                }
            }
            let in_rev = pfds[0].revents;
            if (in_rev & POLLNVAL) != 0 {
                return Ok(0);
            }
            if (in_rev & (POLLIN | POLLERR | POLLHUP)) == 0 {
                continue;
            }
            loop {
                // SAFETY: self.stdin_fd is a valid readable fd and buf has buf.len() writable bytes.
                let n = unsafe { read(self.stdin_fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    if self.stdout_broken.load(Ordering::Acquire) || self.wake.is_woken() {
                        return Ok(0);
                    }
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    if (in_rev & (POLLERR | POLLHUP)) != 0 {
                        return Ok(0);
                    }
                    break;
                }
                return Err(err);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments, clippy::needless_borrows_for_generic_args)]
pub(crate) mod platform {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    const O_NONBLOCK: i32 = 0o4000;
    const O_CLOEXEC: i32 = 0o2000000;
    const SOCK_CLOEXEC: i32 = 0o2000000;
    const SOCK_NONBLOCK: i32 = O_NONBLOCK;
    const F_SETPIPE_SZ: i32 = 1031;
    const F_GETPIPE_SZ: i32 = 1032;
    const SPLICE_F_MOVE: u32 = 1;
    const SPLICE_F_NONBLOCK: u32 = 2;
    const SPLICE_CHUNK: usize = super::SPLICE_MAX_PIPE_CAP;
    const SPLICE_PACED_CHUNK: usize = 64 * 1024;
    const SPLICE_BURST_CHUNKS: usize = 64;
    const SPLICE_BURST_CONTINUE_MIN: usize = 32 * 1024;
    const SPLICE_PIPE_SHARDS: usize = 16;
    const SPLICE_PIPE_SHARD_CAP: usize = 16;
    const SPLICE_PIPE_ACTIVE_CAP: usize = 1024;
    const SPLICE_POLL_SLICE_MS: i32 = 5_000;
    const _: () = assert!(SPLICE_PIPE_SHARDS.is_power_of_two());
    const EPERM: i32 = 1;
    const EINVAL: i32 = 22;
    const ENOSYS: i32 = 38;
    const EOPNOTSUPP: i32 = 95;
    const EPOLL_CLOEXEC: i32 = 0o2000000;
    const EPOLL_CTL_ADD: i32 = 1;
    const EPOLL_CTL_DEL: i32 = 2;
    pub(crate) const EPOLLIN: u32 = 0x001;
    pub(crate) const EPOLLERR: u32 = 0x008;
    pub(crate) const EPOLLHUP: u32 = 0x010;

    #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
    #[derive(Clone, Copy)]
    pub(crate) struct EpollEvent {
        pub events: u32,
        pub data: u64,
    }
    #[cfg(target_arch = "x86_64")]
    const _: () = assert!(std::mem::size_of::<EpollEvent>() == 12);
    #[cfg(target_arch = "aarch64")]
    const _: () = assert!(std::mem::size_of::<EpollEvent>() == 16);

    extern "C" {
        fn pipe2(fds: *mut i32, flags: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn splice(fd_in: i32, off_in: *mut i64, fd_out: i32, off_out: *mut i64, len: usize, flags: u32) -> isize;
        fn epoll_create1(flags: i32) -> i32;
        fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
        fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    }

    pub(crate) struct Epoll(RawFd);
    impl Epoll {
        pub(crate) fn new() -> io::Result<Self> {
            // SAFETY: epoll_create1 with EPOLL_CLOEXEC requires no memory pointers.
            let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
            if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(Self(fd)) }
        }
        pub(crate) fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
            let mut ev = EpollEvent { events, data: token };
            // SAFETY: self.0 is a valid epoll fd, fd is open, and &mut ev points to an initialized ABI-matched EpollEvent.
            if unsafe { epoll_ctl(self.0, EPOLL_CTL_ADD, fd, &mut ev as *mut EpollEvent) } != 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
        pub(crate) fn del(&self, fd: RawFd) {
            // SAFETY: self.0 is a valid epoll fd and Linux >= 2.6.9 accepts a null event pointer for EPOLL_CTL_DEL.
            unsafe { let _ = epoll_ctl(self.0, EPOLL_CTL_DEL, fd, std::ptr::null_mut()); }
        }
        pub(crate) fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
            let mut deadline: Option<Instant> = None;
            let mut cur_ms = timeout_ms;
            loop {
                // SAFETY: events.as_mut_ptr() points to events.len() writable EpollEvent slots for epoll_wait.
                let n = unsafe { epoll_wait(self.0, events.as_mut_ptr(), events.len().min(i32::MAX as usize) as i32, cur_ms) };
                if n >= 0 { return Ok(n as usize); }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted { return Err(err); }
                if timeout_ms > 0 {
                    let dl = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_millis(timeout_ms as u64));
                    let Some(rem) = dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                        return Ok(0);
                    };
                    cur_ms = rem.as_millis().clamp(1, i32::MAX as u128) as i32;
                }
            }
        }
    }
    impl Drop for Epoll {
        fn drop(&mut self) {
            // SAFETY: Epoll uniquely owns self.0 and closes it once on drop.
            unsafe { let _ = close(self.0); }
        }
    }

    pub fn create_cloexec_ipv6_socket(sock_type: i32) -> io::Result<RawFd> {
        // SAFETY: Standard POSIX socket(2) call with validated domain/type constants.
        let fd = unsafe { super::socket(super::AF_INET6, sock_type | SOCK_CLOEXEC, 0) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
    }
    pub fn create_nonblocking_cloexec_tcp_socket(domain: i32) -> io::Result<RawFd> {
        // SAFETY: Standard POSIX socket(2) call with validated domain/type constants.
        let fd = unsafe { super::socket(domain, super::SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
    }
    pub fn create_nonblocking_cloexec_pipe() -> io::Result<[RawFd; 2]> {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element i32 array writable by pipe2(2).
        if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) } != 0 { return Err(io::Error::last_os_error()); }
        Ok(fds)
    }

    #[derive(Clone, Copy)]
    struct PooledPipe {
        fds: [i32; 2],
        cap: usize,
    }

    #[repr(align(64))]
    struct PipePoolShard(Mutex<Vec<PooledPipe>>);

    static ACTIVE_SPLICE_PIPES: AtomicUsize = AtomicUsize::new(0);
    static SPLICE_SHARD_CURSOR: AtomicUsize = AtomicUsize::new(0);
    static SPLICE_PIPE_POOL: OnceLock<[PipePoolShard; SPLICE_PIPE_SHARDS]> = OnceLock::new();

    thread_local! {
        static THREAD_SPLICE_SHARD: usize =
            SPLICE_SHARD_CURSOR.fetch_add(1, Ordering::Relaxed) & (SPLICE_PIPE_SHARDS - 1);
    }

    fn current_splice_shard() -> usize {
        THREAD_SPLICE_SHARD
            .try_with(|&idx| idx)
            .unwrap_or_else(|_| SPLICE_SHARD_CURSOR.fetch_add(1, Ordering::Relaxed) & (SPLICE_PIPE_SHARDS - 1))
    }

    fn splice_pipe_shards() -> &'static [PipePoolShard; SPLICE_PIPE_SHARDS] {
        SPLICE_PIPE_POOL.get_or_init(|| {
            std::array::from_fn(|_| PipePoolShard(Mutex::new(Vec::with_capacity(SPLICE_PIPE_SHARD_CAP))))
        })
    }

    #[cfg(test)]
    pub(crate) fn active_splice_pipes() -> usize {
        ACTIVE_SPLICE_PIPES.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn pooled_splice_pipes() -> usize {
        let Some(shards) = SPLICE_PIPE_POOL.get() else {
            return 0;
        };
        shards
            .iter()
            .map(|shard| crate::ratelimit::lock_unpoison(&shard.0).len())
            .sum()
    }

    pub(crate) fn drain_splice_pipe_pool() {
        let Some(shards) = SPLICE_PIPE_POOL.get() else {
            return;
        };
        for shard in shards {
            let drained: Vec<PooledPipe> = {
                let mut pool = crate::ratelimit::lock_unpoison(&shard.0);
                std::mem::take(&mut *pool)
            };
            for p in drained {
                if p.fds[0] >= 0 && p.fds[1] >= 0 {
                    // SAFETY: Drained pipe descriptors are uniquely owned here and closed once.
                    unsafe {
                        let _ = close(p.fds[0]);
                        let _ = close(p.fds[1]);
                    }
                }
            }
        }
    }

    struct LeasePipe {
        fds: [i32; 2],
        cap: usize,
        shard_idx: usize,
        clean: bool,
    }
    impl LeasePipe {
        fn try_acquire(shard_idx: usize) -> io::Result<Option<Self>> {
            let mut cur = ACTIVE_SPLICE_PIPES.load(Ordering::Acquire);
            loop {
                if cur >= SPLICE_PIPE_ACTIVE_CAP {
                    return Ok(None);
                }
                match ACTIVE_SPLICE_PIPES.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            let shard = &splice_pipe_shards()[shard_idx & (SPLICE_PIPE_SHARDS - 1)];
            let cached = crate::ratelimit::lock_unpoison(&shard.0)
                .pop()
                .filter(|p| p.fds[0] >= 0 && p.fds[1] >= 0);
            if let Some(p) = cached {
                return Ok(Some(Self { fds: p.fds, cap: p.cap, shard_idx, clean: true }));
            }
            let mut fds = [0i32; 2];
            // SAFETY: fds is a valid 2-element i32 array writable by pipe2(2).
            if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) } != 0 {
                ACTIVE_SPLICE_PIPES.fetch_sub(1, Ordering::AcqRel);
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fds[1] is a freshly created open pipe fd and F_SETPIPE_SZ takes a single i32 byte size.
            let set_rc = unsafe { fcntl(fds[1], F_SETPIPE_SZ, SPLICE_CHUNK as i32) };
            let get_rc = if set_rc > 0 {
                set_rc
            } else {
                // SAFETY: fds[1] is an open pipe fd and F_GETPIPE_SZ takes no extra arguments.
                unsafe { fcntl(fds[1], F_GETPIPE_SZ) }
            };
            let cap = super::effective_splice_pipe_cap(set_rc, get_rc);
            Ok(Some(Self { fds, cap, shard_idx, clean: true }))
        }
    }
    impl Drop for LeasePipe {
        fn drop(&mut self) {
            let mut returned = false;
            if self.clean {
                let shard = &splice_pipe_shards()[self.shard_idx & (SPLICE_PIPE_SHARDS - 1)];
                let mut pool = crate::ratelimit::lock_unpoison(&shard.0);
                if pool.len() < SPLICE_PIPE_SHARD_CAP {
                    pool.push(PooledPipe { fds: self.fds, cap: self.cap });
                    returned = true;
                }
            }
            if !returned {
                // SAFETY: Pipe is either dirty or exceeds bounded shard capacity; close both uniquely owned descriptors.
                unsafe {
                    let _ = close(self.fds[0]);
                    let _ = close(self.fds[1]);
                }
            }
            ACTIVE_SPLICE_PIPES.fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[inline]
    fn is_splice_unsupported(err: &io::Error) -> bool {
        matches!(err.raw_os_error(), Some(EPERM | EINVAL | ENOSYS | EOPNOTSUPP))
    }

    fn splice_retry(fd_in: i32, fd_out: i32, len: usize, flags: u32) -> io::Result<usize> {
        loop {
            // SAFETY: fd_in/fd_out are open socket/pipe fds; null offsets are valid for non-seekable streams.
            let n = unsafe { splice(fd_in, std::ptr::null_mut(), fd_out, std::ptr::null_mut(), len, flags) };
            if n >= 0 { return Ok(n as usize); }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted { return Err(err); }
        }
    }

    #[cold]
    #[inline(never)]
    fn drain_pipe_to_stream(
        pipe_read_fd: i32,
        dst: &TcpStream,
        mut rem: usize,
        counter: &AtomicU64,
        is_stopped: impl Fn() -> bool,
        idle_poll_ms: impl Fn() -> Option<i32>,
    ) -> io::Result<usize> {
        let mut pooled = super::PooledCopyBuf::acquire();
        let tmp = pooled.as_mut_slice();
        while rem > 0 {
            let want = rem.min(tmp.len());
            // SAFETY: pipe_read_fd is an open pipe read end owned by caller's LeasePipe, and tmp has at least want bytes.
            let rn = unsafe { super::read(pipe_read_fd, tmp.as_mut_ptr().cast::<c_void>(), want) };
            if rn < 0 {
                let rerr = io::Error::last_os_error();
                if rerr.kind() == io::ErrorKind::Interrupted { continue; }
                if rerr.kind() == io::ErrorKind::WouldBlock { break; }
                return Err(rerr);
            }
            if rn == 0 { break; }
            let rn = rn as usize;
            super::write_all_counted_paced(dst, &tmp[..rn], counter, &is_stopped, &idle_poll_ms)?;
            rem -= rn;
        }
        Ok(rem)
    }

    #[inline(never)]
    fn copy_one_buffered(
        mut src: &TcpStream,
        dst: &TcpStream,
        buf_slot: &mut Option<super::PooledCopyBuf>,
        counter: &AtomicU64,
        is_stopped: impl Fn() -> bool,
        idle_poll_ms: impl Fn() -> Option<i32>,
        revents: i16,
    ) -> io::Result<Option<usize>> {
        let buf = buf_slot.get_or_insert_with(super::PooledCopyBuf::acquire).as_mut_slice();
        loop {
            match src.read(buf) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    if is_stopped() { return Ok(None); }
                    super::write_all_counted_paced(dst, &buf[..n], counter, &is_stopped, &idle_poll_ms)?;
                    return Ok(Some(n));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if is_stopped() { return Ok(None); }
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    if (revents & (POLLERR | POLLHUP)) != 0 {
                        return Err(e);
                    }
                    return Ok(Some(0));
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn copy_fastpath_paced<
        P: Fn() -> bool,
        I: Fn() -> Option<i32>,
        L: Fn() -> bool,
        W: Fn(usize) -> bool,
    >(
        src: &TcpStream,
        dst: &TcpStream,
        counter: &AtomicU64,
        stop: &AtomicBool,
        should_pause: P,
        idle_poll_ms: I,
        is_rate_limited: L,
        wait_rate: W,
    ) -> io::Result<bool> {
        let (src_fd, dst_fd) = (src.as_raw_fd(), dst.as_raw_fd());
        let shard_idx = current_splice_shard();
        let mut fallback_buf: Option<super::PooledCopyBuf> = None;
        'outer: loop {
            if stop.load(Ordering::Acquire) { return Ok(true); }
            if should_pause() { return Ok(false); }
            let Some(poll_ms) = idle_poll_ms() else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "half-close drain timeout"));
            };
            let mut pfd = [PollFd { fd: src_fd, events: POLLIN, revents: 0 }];
            let rc = poll_retry(&mut pfd, poll_ms.clamp(1, SPLICE_POLL_SLICE_MS))?;
            if stop.load(Ordering::Acquire) { return Ok(true); }
            if rc == 0 { continue; }
            let revents = pfd[0].revents;
            if (revents & POLLNVAL) != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp poll fd invalid"));
            }
            if should_pause() { return Ok(false); }
            let paced = is_rate_limited();
            let max_burst = if paced { 1 } else { SPLICE_BURST_CHUNKS };
            let paced_bytes: usize = {
                let is_stopped = || stop.load(Ordering::Acquire) || should_pause();
                let mut pipe = match LeasePipe::try_acquire(shard_idx) {
                    Ok(Some(p)) => p,
                    Ok(None) | Err(_) => {
                        match copy_one_buffered(src, dst, &mut fallback_buf, counter, &is_stopped, &idle_poll_ms, revents)? {
                            None => return Ok(true),
                            Some(n) => {
                                if paced && n > 0 && !wait_rate(n) {
                                    return Err(io::Error::new(io::ErrorKind::Interrupted, "rate wait aborted"));
                                }
                                continue 'outer;
                            }
                        }
                    }
                };
                let fds = pipe.fds;
                let chunk_limit = if paced { SPLICE_PACED_CHUNK.min(pipe.cap) } else { pipe.cap };
                let continue_min = SPLICE_BURST_CONTINUE_MIN.min(pipe.cap / 2);
                let mut made_progress = false;
                let mut last_chunk: usize = 0;
                let mut transferred: usize = 0;
                for burst_idx in 0..max_burst {
                    if stop.load(Ordering::Acquire) { return Ok(true); }
                    if should_pause() { return Ok(false); }
                    if burst_idx > 0 {
                        if is_rate_limited() {
                            break;
                        }
                        if last_chunk < continue_min {
                            break;
                        }
                        let mut check = [PollFd { fd: src_fd, events: POLLIN, revents: 0 }];
                        if poll_retry(&mut check, 0)? == 0 {
                            break;
                        }
                        if (check[0].revents & POLLNVAL) != 0 {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp poll fd invalid"));
                        }
                    }
                    let mut rem = match splice_retry(src_fd, fds[1], chunk_limit, SPLICE_F_MOVE | SPLICE_F_NONBLOCK) {
                        Ok(0) => return Ok(true),
                        Ok(n) => {
                            made_progress = true;
                            last_chunk = n;
                            n
                        }
                        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                            if !made_progress && (revents & (POLLERR | POLLHUP)) != 0 {
                                drop(pipe);
                                match copy_one_buffered(src, dst, &mut fallback_buf, counter, &is_stopped, &idle_poll_ms, revents)? {
                                    None => return Ok(true),
                                    Some(n) => {
                                        if paced && n > 0 && !wait_rate(n) {
                                            return Err(io::Error::new(io::ErrorKind::Interrupted, "rate wait aborted"));
                                        }
                                        continue 'outer;
                                    }
                                }
                            }
                            break;
                        }
                        Err(e) if is_splice_unsupported(&e) => {
                            drop(pipe);
                            return super::copy_buffered_fallback_paced(
                                src,
                                dst,
                                counter,
                                stop,
                                &should_pause,
                                &idle_poll_ms,
                                &is_rate_limited,
                                &wait_rate,
                            );
                        }
                        Err(e) => return Err(e),
                    };
                    pipe.clean = false;
                    let mut wb_spins: u32 = 0;
                    while rem > 0 {
                        if stop.load(Ordering::Acquire) || should_pause() { return Ok(true); }
                        match splice_retry(fds[0], dst_fd, rem, SPLICE_F_MOVE) {
                            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "splice write zero")),
                            Ok(w) => {
                                wb_spins = 0;
                                counter.fetch_add(w as u64, Ordering::Relaxed);
                                transferred += w;
                                rem -= w;
                            }
                            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                                // pipe2(..., O_NONBLOCK) makes Linux promote SPLICE_F_NONBLOCK on fds[0] -> dst_fd;
                                // wait for POLLOUT on receiver backpressure instead of aborting the connection.
                                if stop.load(Ordering::Acquire) || should_pause() { return Ok(true); }
                                let Some(out_poll_ms) = idle_poll_ms() else {
                                    return Err(io::Error::new(io::ErrorKind::TimedOut, "half-close drain timeout"));
                                };
                                let mut out_pfd = [PollFd { fd: dst_fd, events: POLLOUT, revents: 0 }];
                                let rc = poll_retry(&mut out_pfd, out_poll_ms.clamp(1, SPLICE_POLL_SLICE_MS))?;
                                if stop.load(Ordering::Acquire) || should_pause() { return Ok(true); }
                                if rc == 0 {
                                    wb_spins = 0;
                                    continue;
                                }
                                let orev = out_pfd[0].revents;
                                if (orev & POLLNVAL) != 0 {
                                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp poll dst fd invalid"));
                                }
                                if (orev & (POLLERR | POLLHUP)) != 0 && (orev & POLLOUT) == 0 {
                                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "splice dst closed"));
                                }
                                wb_spins = wb_spins.saturating_add(1);
                                if wb_spins > 4 {
                                    std::thread::yield_now();
                                }
                            }
                            Err(e) if is_splice_unsupported(&e) => {
                                let left = drain_pipe_to_stream(fds[0], dst, rem, counter, &is_stopped, &idle_poll_ms)?;
                                transferred += rem.saturating_sub(left);
                                if left == 0 { pipe.clean = true; }
                                drop(pipe);
                                if paced && transferred > 0 && !wait_rate(transferred) {
                                    return Err(io::Error::new(io::ErrorKind::Interrupted, "rate wait aborted"));
                                }
                                return super::copy_buffered_fallback_paced(
                                    src,
                                    dst,
                                    counter,
                                    stop,
                                    &should_pause,
                                    &idle_poll_ms,
                                    &is_rate_limited,
                                    &wait_rate,
                                );
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    pipe.clean = true;
                }
                transferred
            };
            // LeasePipe is released back to its shard above before sleeping in wait_rate.
            if paced && paced_bytes > 0 && !wait_rate(paced_bytes) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "rate wait aborted"));
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) mod platform {
    use super::*;
    const F_SETFD: i32 = 2;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const FD_CLOEXEC: i32 = 1;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    const O_NONBLOCK: i32 = 0o4000;
    extern "C" { fn pipe(fds: *mut i32) -> i32; fn fcntl(fd: i32, cmd: i32, ...) -> i32; }
    pub fn create_cloexec_ipv6_socket(sock_type: i32) -> io::Result<RawFd> {
        // SAFETY: Standard POSIX socket(2) call with validated domain/type constants.
        let fd = unsafe { super::socket(super::AF_INET6, sock_type, 0) };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: fd is a freshly created open descriptor; closed immediately on error.
        if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: fd is uniquely owned and open here.
            unsafe { let _ = close(fd); }
            return Err(err);
        }
        Ok(fd)
    }
    fn set_cloexec_and_nonblock(fd: RawFd) -> io::Result<()> {
        // SAFETY: fd is a freshly created open descriptor.
        if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is valid; F_GETFL takes no extra arguments.
        let flags = unsafe { fcntl(fd, F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is valid and flags is a non-negative descriptor flag bitmask.
        if unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn create_nonblocking_cloexec_tcp_socket(domain: i32) -> io::Result<RawFd> {
        // SAFETY: Standard POSIX socket(2) call with validated domain/type constants.
        let fd = unsafe { super::socket(domain, super::SOCK_STREAM, 0) };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        if let Err(err) = set_cloexec_and_nonblock(fd) {
            // SAFETY: fd is uniquely owned and open here.
            unsafe { let _ = close(fd); }
            return Err(err);
        }
        Ok(fd)
    }
    pub fn create_nonblocking_cloexec_pipe() -> io::Result<[RawFd; 2]> {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element i32 array writable by pipe(2).
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
        for fd in fds {
            if let Err(err) = set_cloexec_and_nonblock(fd) {
                // SAFETY: Both descriptors are uniquely owned and open here.
                unsafe { let _ = close(fds[0]); let _ = close(fds[1]); }
                return Err(err);
            }
        }
        Ok(fds)
    }
    #[cfg(test)]
    pub(crate) fn active_splice_pipes() -> usize { 0 }
    #[cfg(test)]
    pub(crate) fn pooled_splice_pipes() -> usize { 0 }
    pub(crate) fn drain_splice_pipe_pool() {}
    #[allow(clippy::too_many_arguments)]
    pub fn copy_fastpath_paced<
        P: Fn() -> bool,
        I: Fn() -> Option<i32>,
        L: Fn() -> bool,
        W: Fn(usize) -> bool,
    >(
        src: &TcpStream,
        dst: &TcpStream,
        counter: &AtomicU64,
        stop: &AtomicBool,
        should_pause: P,
        idle_poll_ms: I,
        is_rate_limited: L,
        wait_rate: W,
    ) -> io::Result<bool> {
        super::copy_buffered_fallback_paced(
            src,
            dst,
            counter,
            stop,
            should_pause,
            idle_poll_ms,
            is_rate_limited,
            wait_rate,
        )
    }
}

const COPY_FALLBACK_BUF_SIZE: usize = 32 * 1024;
const COPY_FALLBACK_POOL_CAP: usize = 64;
static COPY_FALLBACK_BUF_POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

pub(crate) struct PooledCopyBuf(Vec<u8>);

impl PooledCopyBuf {
    pub(crate) fn acquire() -> Self {
        let pooled = COPY_FALLBACK_BUF_POOL
            .get_or_init(|| Mutex::new(Vec::with_capacity(COPY_FALLBACK_POOL_CAP)))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop();
        Self(pooled.unwrap_or_else(|| vec![0u8; COPY_FALLBACK_BUF_SIZE]))
    }

    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
}

#[cfg(test)]
pub(crate) fn pooled_copy_bufs() -> usize {
    COPY_FALLBACK_BUF_POOL
        .get()
        .map_or(0, |pool| pool.lock().unwrap_or_else(|e| e.into_inner()).len())
}

impl Drop for PooledCopyBuf {
    fn drop(&mut self) {
        if self.0.len() == COPY_FALLBACK_BUF_SIZE {
            let mut pool = COPY_FALLBACK_BUF_POOL
                .get_or_init(|| Mutex::new(Vec::with_capacity(COPY_FALLBACK_POOL_CAP)))
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if pool.len() < COPY_FALLBACK_POOL_CAP {
                pool.push(std::mem::take(&mut self.0));
            }
        }
    }
}

pub(crate) fn drain_copy_fallback_buf_pool() {
    if let Some(pool) = COPY_FALLBACK_BUF_POOL.get() {
        let mut g = pool.lock().unwrap_or_else(|e| e.into_inner());
        g.clear();
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) const SPLICE_MAX_PIPE_CAP: usize = 256 * 1024;
#[cfg(any(target_os = "linux", test))]
pub(crate) const SPLICE_DEFAULT_PIPE_CAP_FALLBACK: usize = 64 * 1024;

#[cfg(any(target_os = "linux", test))]
#[inline]
pub(crate) fn effective_splice_pipe_cap(set_rc: i32, get_rc: i32) -> usize {
    let raw = if set_rc > 0 {
        set_rc as usize
    } else if get_rc > 0 {
        get_rc as usize
    } else {
        SPLICE_DEFAULT_PIPE_CAP_FALLBACK
    };
    raw.clamp(4096, SPLICE_MAX_PIPE_CAP)
}

#[cfg(test)]
pub(crate) fn write_all_counted(dst: &TcpStream, data: &[u8], counter: &AtomicU64) -> io::Result<usize> {
    write_all_counted_paced(dst, data, counter, || false, || Some(5_000))
}

pub(crate) fn write_all_counted_paced(
    mut dst: &TcpStream,
    mut data: &[u8],
    counter: &AtomicU64,
    is_stopped: impl Fn() -> bool,
    idle_poll_ms: impl Fn() -> Option<i32>,
) -> io::Result<usize> {
    let mut written = 0usize;
    let mut wb_spins: u32 = 0;
    while !data.is_empty() {
        if is_stopped() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "write aborted"));
        }
        match dst.write(data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")),
            Ok(w) => {
                wb_spins = 0;
                counter.fetch_add(w as u64, Ordering::Relaxed);
                written += w;
                data = &data[w..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                let dst_fd = dst.as_raw_fd();
                loop {
                    if is_stopped() {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "write aborted"));
                    }
                    let Some(out_ms) = idle_poll_ms() else {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "half-close write drain timeout"));
                    };
                    let mut pfd = [PollFd { fd: dst_fd, events: POLLOUT, revents: 0 }];
                    let rc = poll_retry(&mut pfd, out_ms.clamp(1, 5_000))?;
                    if is_stopped() {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "write aborted"));
                    }
                    if rc == 0 {
                        wb_spins = 0;
                        continue;
                    }
                    let rev = pfd[0].revents;
                    if (rev & POLLNVAL) != 0 {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp poll dst fd invalid"));
                    }
                    if (rev & (POLLERR | POLLHUP)) != 0 && (rev & POLLOUT) == 0 {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "tcp write dst closed"));
                    }
                    wb_spins = wb_spins.saturating_add(1);
                    if wb_spins > 4 {
                        std::thread::yield_now();
                    }
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(written)
}

#[allow(clippy::too_many_arguments)]
pub fn copy_buffered_fallback_paced<
    P: Fn() -> bool,
    I: Fn() -> Option<i32>,
    L: Fn() -> bool,
    W: Fn(usize) -> bool,
>(
    mut src: &TcpStream,
    dst: &TcpStream,
    counter: &AtomicU64,
    stop: &AtomicBool,
    should_pause: P,
    idle_poll_ms: I,
    is_rate_limited: L,
    wait_rate: W,
) -> io::Result<bool> {
    let src_fd = src.as_raw_fd();
    let mut pooled = PooledCopyBuf::acquire();
    let buf = pooled.0.as_mut_slice();
    loop {
        if stop.load(Ordering::Acquire) { return Ok(true); }
        if should_pause() { return Ok(false); }
        let Some(poll_ms) = idle_poll_ms() else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "half-close drain timeout"));
        };
        let mut pfd = [PollFd { fd: src_fd, events: POLLIN, revents: 0 }];
        let rc = poll_retry(&mut pfd, poll_ms.clamp(1, 5_000))?;
        if stop.load(Ordering::Acquire) { return Ok(true); }
        if rc == 0 { continue; }
        let revents = pfd[0].revents;
        if (revents & POLLNVAL) != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp poll fd invalid"));
        }
        if should_pause() { return Ok(false); }
        let n = match src.read(buf) {
            Ok(0) => return Ok(true),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                if stop.load(Ordering::Acquire) { return Ok(true); }
                if (revents & (POLLERR | POLLHUP)) != 0 { return Err(e); }
                if idle_poll_ms().is_none() { return Err(e); }
                continue;
            }
            Err(e) => return Err(e),
        };
        if stop.load(Ordering::Acquire) || should_pause() { return Ok(true); }
        write_all_counted_paced(
            dst,
            &buf[..n],
            counter,
            || stop.load(Ordering::Acquire) || should_pause(),
            &idle_poll_ms,
        )?;
        if is_rate_limited() && !wait_rate(n) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "rate wait aborted"));
        }
    }
}

pub use platform::copy_fastpath_paced;

#[cfg(test)]
pub fn copy_fastpath<P: Fn() -> bool, I: Fn() -> Option<i32>>(
    src: &TcpStream,
    dst: &TcpStream,
    counter: &AtomicU64,
    stop: &AtomicBool,
    should_pause: P,
    idle_poll_ms: I,
) -> io::Result<bool> {
    copy_fastpath_paced(src, dst, counter, stop, should_pause, idle_poll_ms, || false, |_| true)
}

pub(crate) fn drain_splice_pipe_pool() {
    platform::drain_splice_pipe_pool();
    drain_copy_fallback_buf_pool();
}
#[cfg(test)]
pub(crate) use platform::{active_splice_pipes, pooled_splice_pipes};
