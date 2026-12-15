use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[repr(C)]
pub(crate) struct PollFd { pub fd: i32, pub events: i16, pub revents: i16 }
pub(crate) const POLLIN: i16 = 0x0001;
pub(crate) const POLLERR: i16 = 0x0008;
pub(crate) const POLLHUP: i16 = 0x0010;
pub(crate) const POLLNVAL: i16 = 0x0020;

#[cfg(target_os = "macos")] pub(crate) type NfdsT = u32;
#[cfg(not(target_os = "macos"))] pub(crate) type NfdsT = usize;
#[cfg(target_os = "linux")] const AF_INET6: i32 = 10;
#[cfg(target_os = "macos")] const AF_INET6: i32 = 30;
#[cfg(target_os = "freebsd")] const AF_INET6: i32 = 28;
#[cfg(any(target_os = "openbsd", target_os = "netbsd"))] const AF_INET6: i32 = 24;

const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
#[cfg(target_os = "linux")] const IPPROTO_TCP: i32 = 6;
const IPPROTO_IPV6: i32 = 41;
#[cfg(target_os = "linux")] const SOL_SOCKET: i32 = 1;
#[cfg(target_os = "linux")] const SO_REUSEADDR: i32 = 2;
#[cfg(target_os = "linux")] const SO_KEEPALIVE: i32 = 9;
#[cfg(target_os = "linux")] const TCP_KEEPIDLE: i32 = 4;
#[cfg(target_os = "linux")] const TCP_KEEPINTVL: i32 = 5;
#[cfg(target_os = "linux")] const TCP_KEEPCNT: i32 = 6;
#[cfg(target_os = "linux")] const IPV6_V6ONLY: i32 = 26;
#[cfg(not(target_os = "linux"))] const SOL_SOCKET: i32 = 0xffff;
#[cfg(not(target_os = "linux"))] const SO_REUSEADDR: i32 = 0x0004;
#[cfg(not(target_os = "linux"))] const SO_KEEPALIVE: i32 = 0x0008;
#[cfg(not(target_os = "linux"))] const IPV6_V6ONLY: i32 = 27;

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrIn6 { sin6_family: u16, sin6_port: u16, sin6_flowinfo: u32, sin6_addr: [u8; 16], sin6_scope_id: u32 }
#[cfg(not(target_os = "linux"))]
#[repr(C)]
struct SockAddrIn6 { sin6_len: u8, sin6_family: u8, sin6_port: u16, sin6_flowinfo: u32, sin6_addr: [u8; 16], sin6_scope_id: u32 }

extern "C" {
    pub(crate) fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    pub(crate) fn close(fd: i32) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
    fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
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
    loop {
        // SAFETY: fds.as_mut_ptr() points to fds.len() initialized #[repr(C)] PollFd elements.
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as NfdsT, timeout_ms) };
        if rc >= 0 { return Ok(rc); }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted { return Err(err); }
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
            // SAFETY: self.write_fd is an open non-blocking pipe fd and b has length 1.
            unsafe { let _ = write(self.write_fd, b.as_ptr().cast::<c_void>(), 1); }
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

#[cfg(target_os = "linux")]
pub(crate) mod platform {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::io::AsRawFd;
    const O_NONBLOCK: i32 = 0o4000;
    const O_CLOEXEC: i32 = 0o2000000;
    const SOCK_CLOEXEC: i32 = 0o2000000;
    const F_SETPIPE_SZ: i32 = 1031;
    const SPLICE_PIPE_CAPACITY: i32 = 256 * 1024;
    const SPLICE_F_MOVE: u32 = 1;
    const SPLICE_CHUNK: usize = 256 * 1024;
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
            loop {
                // SAFETY: events.as_mut_ptr() points to events.len() writable EpollEvent slots for epoll_wait.
                let n = unsafe { epoll_wait(self.0, events.as_mut_ptr(), events.len().min(i32::MAX as usize) as i32, timeout_ms) };
                if n >= 0 { return Ok(n as usize); }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted { return Err(err); }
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
    pub fn create_nonblocking_cloexec_pipe() -> io::Result<[RawFd; 2]> {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element i32 array writable by pipe2(2).
        if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) } != 0 { return Err(io::Error::last_os_error()); }
        Ok(fds)
    }

    struct CachedSplicePipe { fds: Cell<[i32; 2]> }
    impl Drop for CachedSplicePipe {
        fn drop(&mut self) {
            let fds = self.fds.get();
            if fds[0] >= 0 {
                // SAFETY: CachedSplicePipe uniquely owns both pipe descriptors when fds[0] >= 0.
                unsafe { let _ = close(fds[0]); let _ = close(fds[1]); }
            }
        }
    }
    thread_local! {
        static SPLICE_PIPE: CachedSplicePipe = const { CachedSplicePipe { fds: Cell::new([-1, -1]) } };
    }

    struct LeasePipe { fds: [i32; 2], clean: bool }
    impl LeasePipe {
        fn acquire() -> io::Result<Self> {
            let cached = SPLICE_PIPE.with(|p| p.fds.replace([-1, -1]));
            if cached[0] >= 0 {
                return Ok(Self { fds: cached, clean: true });
            }
            let mut fds = [0i32; 2];
            // SAFETY: fds is a valid 2-element i32 array writable by pipe2(2).
            if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fds[1] is a valid pipe fd; F_SETPIPE_SZ takes a single c_int capacity hint (errors are safely ignored).
            unsafe { let _ = fcntl(fds[1], F_SETPIPE_SZ, SPLICE_PIPE_CAPACITY); }
            Ok(Self { fds, clean: true })
        }
    }
    impl Drop for LeasePipe {
        fn drop(&mut self) {
            if self.clean {
                let prev = SPLICE_PIPE.with(|p| {
                    if p.fds.get()[0] < 0 {
                        p.fds.set(self.fds);
                        [-1, -1]
                    } else {
                        self.fds
                    }
                });
                if prev[0] >= 0 {
                    // SAFETY: Thread-local slot was already occupied; close excess pipe fds uniquely owned here.
                    unsafe { let _ = close(prev[0]); let _ = close(prev[1]); }
                }
            } else {
                // SAFETY: Pipe is dirty (unread bytes may remain); close both descriptors uniquely owned by self.
                unsafe { let _ = close(self.fds[0]); let _ = close(self.fds[1]); }
            }
        }
    }

    fn splice_retry(fd_in: i32, fd_out: i32, len: usize) -> io::Result<usize> {
        loop {
            // SAFETY: fd_in/fd_out are open socket/pipe fds; null offsets are valid for non-seekable streams.
            let n = unsafe { splice(fd_in, std::ptr::null_mut(), fd_out, std::ptr::null_mut(), len, SPLICE_F_MOVE) };
            if n >= 0 { return Ok(n as usize); }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted { return Err(err); }
        }
    }
    pub fn copy_fastpath<F: Fn() -> bool>(src: &mut TcpStream, dst: &mut TcpStream, counter: &AtomicU64, stop: &AtomicBool, should_pause: F) -> io::Result<bool> {
        let mut pipe = match LeasePipe::acquire() {
            Ok(p) => p,
            Err(_) => return super::copy_buffered_fallback(src, dst, counter, stop, should_pause),
        };
        let fds = pipe.fds;
        let (src_fd, dst_fd) = (src.as_raw_fd(), dst.as_raw_fd());
        loop {
            if stop.load(Ordering::Acquire) { return Ok(true); }
            if should_pause() { return Ok(false); }
            let mut rem = match splice_retry(src_fd, fds[1], SPLICE_CHUNK) {
                Ok(0) => return Ok(true),
                Ok(n) => n,
                Err(e) if matches!(e.raw_os_error(), Some(22 | 38 | 95)) => return super::copy_buffered_fallback(src, dst, counter, stop, should_pause),
                Err(e) => return Err(e),
            };
            pipe.clean = false;
            while rem > 0 {
                match splice_retry(fds[0], dst_fd, rem) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "splice write zero")),
                    Ok(w) => {
                        counter.fetch_add(w as u64, Ordering::Relaxed);
                        rem -= w;
                    }
                    Err(e) if matches!(e.raw_os_error(), Some(22 | 38 | 95)) => {
                        let mut tmp = [0u8; 16 * 1024];
                        while rem > 0 {
                            let want = rem.min(tmp.len());
                            // SAFETY: fds[0] is an open pipe read end owned by pipe, and tmp has at least want bytes.
                            let rn = unsafe { super::read(fds[0], tmp.as_mut_ptr().cast::<c_void>(), want) };
                            if rn < 0 {
                                let rerr = io::Error::last_os_error();
                                if rerr.kind() == io::ErrorKind::Interrupted { continue; }
                                return Err(rerr);
                            }
                            if rn == 0 { break; }
                            let rn = rn as usize;
                            dst.write_all(&tmp[..rn])?;
                            counter.fetch_add(rn as u64, Ordering::Relaxed);
                            rem -= rn;
                        }
                        if rem == 0 { pipe.clean = true; }
                        return super::copy_buffered_fallback(src, dst, counter, stop, should_pause);
                    }
                    Err(e) => return Err(e),
                }
            }
            pipe.clean = true;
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
    pub fn create_nonblocking_cloexec_pipe() -> io::Result<[RawFd; 2]> {
        let mut fds = [0i32; 2];
        // SAFETY: fds is a valid 2-element i32 array writable by pipe(2).
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
        for fd in fds {
            // SAFETY: fd is one of the two valid descriptors returned by pipe(2).
            let c_rc = unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
            // SAFETY: fd is valid; F_GETFL takes no extra arguments.
            let flags = unsafe { fcntl(fd, F_GETFL) };
            // SAFETY: fd is valid and flags is a non-negative descriptor flag bitmask.
            let nb_rc = if flags >= 0 { unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } } else { -1 };
            if c_rc < 0 || nb_rc < 0 {
                let err = io::Error::last_os_error();
                // SAFETY: Both descriptors are uniquely owned and open here.
                unsafe { let _ = close(fds[0]); let _ = close(fds[1]); }
                return Err(err);
            }
        }
        Ok(fds)
    }
    pub fn copy_fastpath<F: Fn() -> bool>(src: &mut TcpStream, dst: &mut TcpStream, counter: &AtomicU64, stop: &AtomicBool, should_pause: F) -> io::Result<bool> {
        super::copy_buffered_fallback(src, dst, counter, stop, should_pause)
    }
}

pub fn copy_buffered_fallback<F: Fn() -> bool>(src: &mut TcpStream, dst: &mut TcpStream, counter: &AtomicU64, stop: &AtomicBool, should_pause: F) -> io::Result<bool> {
    let mut buf = [0u8; 32 * 1024];
    loop {
        if stop.load(Ordering::Acquire) { return Ok(true); }
        if should_pause() { return Ok(false); }
        let n = match src.read(&mut buf) { Ok(0) => return Ok(true), Ok(n) => n, Err(e) if e.kind() == io::ErrorKind::Interrupted => continue, Err(e) => return Err(e) };
        dst.write_all(&buf[..n])?;
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }
}

pub use platform::copy_fastpath;
