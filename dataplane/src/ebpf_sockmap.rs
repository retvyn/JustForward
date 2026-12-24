use std::io;
use std::os::unix::io::RawFd;

/// Direction tags matching `bpf/justforward_common.h`.
#[cfg(target_os = "linux")]
pub(crate) const JF_DIR_CLIENT_TO_BACKEND: u32 = 0;
#[cfg(target_os = "linux")]
pub(crate) const JF_DIR_BACKEND_TO_CLIENT: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct JfSockMeta {
    pub peer_key: u64,
    pub rule_id: u32,
    pub direction: u32,
}
const _: () = assert!(std::mem::size_of::<JfSockMeta>() == 16);

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::{c_void, CString};

    #[cfg(target_arch = "x86_64")]
    const SYS_BPF: i64 = 321;
    #[cfg(target_arch = "aarch64")]
    const SYS_BPF: i64 = 280;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const SYS_BPF: i64 = -1;

    const BPF_MAP_UPDATE_ELEM: i32 = 2;
    const BPF_MAP_DELETE_ELEM: i32 = 3;
    const BPF_OBJ_GET: i32 = 7;
    const BPF_ANY: u64 = 0;

    const SOL_SOCKET: i32 = 1;
    const SO_BINDTODEVICE: i32 = 25;
    const SO_MARK: i32 = 36;
    const SO_COOKIE: i32 = 57;
    const IPPROTO_IP: i32 = 0;
    const IP_BIND_ADDRESS_NO_PORT: i32 = 24;
    const IPPROTO_TCP: i32 = 6;
    const TCP_NODELAY: i32 = 1;

    #[repr(C)]
    struct BpfObjAttr {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
        path_fd: i32,
    }

    #[repr(C)]
    struct BpfMapElemAttr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    extern "C" {
        fn syscall(num: i64, ...) -> i64;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut c_void, optlen: *mut u32) -> i32;
    }

    fn bpf_obj_get(path: &str) -> io::Result<RawFd> {
        if SYS_BPF < 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported linux arch for bpf(2)"));
        }
        let cpath = CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid bpf map path"))?;
        let attr = BpfObjAttr {
            pathname: cpath.as_ptr() as u64,
            bpf_fd: 0,
            file_flags: 0,
            path_fd: 0,
        };
        // SAFETY: &attr is an initialized repr(C) bpf_attr prefix whose pathname pointer stays alive for the syscall.
        let rc = unsafe {
            syscall(
                SYS_BPF,
                BPF_OBJ_GET,
                (&attr as *const BpfObjAttr).cast::<c_void>(),
                std::mem::size_of::<BpfObjAttr>(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as RawFd)
        }
    }

    fn bpf_map_update_raw(map_fd: RawFd, key: *const c_void, value: *const c_void) -> io::Result<()> {
        if SYS_BPF < 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported linux arch for bpf(2)"));
        }
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: key as u64,
            value: value as u64,
            flags: BPF_ANY,
        };
        // SAFETY: map_fd is an open BPF map fd and key/value point to initialized buffers sized to match the BPF map ABI.
        let rc = unsafe {
            syscall(
                SYS_BPF,
                BPF_MAP_UPDATE_ELEM,
                (&attr as *const BpfMapElemAttr).cast::<c_void>(),
                std::mem::size_of::<BpfMapElemAttr>(),
            )
        };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn bpf_map_delete_raw(map_fd: RawFd, key: *const c_void) {
        if SYS_BPF < 0 {
            return;
        }
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: key as u64,
            value: 0,
            flags: 0,
        };
        // SAFETY: map_fd is an open BPF map fd and key points to an initialized 8-byte u64 cookie key.
        unsafe {
            let _ = syscall(
                SYS_BPF,
                BPF_MAP_DELETE_ELEM,
                (&attr as *const BpfMapElemAttr).cast::<c_void>(),
                std::mem::size_of::<BpfMapElemAttr>(),
            );
        }
    }

    fn get_socket_cookie(fd: RawFd) -> io::Result<u64> {
        let mut cookie: u64 = 0;
        let mut len: u32 = std::mem::size_of::<u64>() as u32;
        // SAFETY: fd is an open socket and &mut cookie / &mut len are initialized writable stack variables.
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_COOKIE,
                (&mut cookie as *mut u64).cast::<c_void>(),
                &mut len as *mut u32,
            )
        };
        if rc != 0 || cookie == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(cookie)
        }
    }

    pub(crate) struct SockmapHandle {
        sockhash_fd: RawFd,
        sock_meta_fd: RawFd,
    }

    impl SockmapHandle {
        pub(crate) fn open(sockhash_path: &str, sock_meta_path: &str) -> io::Result<Self> {
            if sockhash_path.trim().is_empty() || sock_meta_path.trim().is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "sockmap pin path not configured"));
            }
            let sockhash_fd = bpf_obj_get(sockhash_path.trim())?;
            let sock_meta_fd = match bpf_obj_get(sock_meta_path.trim()) {
                Ok(fd) => fd,
                Err(e) => {
                    // SAFETY: sockhash_fd was just returned by bpf_obj_get and is uniquely owned here.
                    unsafe { let _ = crate::sys::close(sockhash_fd); }
                    return Err(e);
                }
            };
            Ok(Self { sockhash_fd, sock_meta_fd })
        }

        pub(crate) fn register_pair(
            &self,
            client_fd: RawFd,
            upstream_fd: RawFd,
            rule_id: u32,
        ) -> io::Result<(u64, u64)> {
            let c_cookie = get_socket_cookie(client_fd)?;
            let u_cookie = get_socket_cookie(upstream_fd)?;
            let c_meta = JfSockMeta { peer_key: u_cookie, rule_id, direction: JF_DIR_CLIENT_TO_BACKEND };
            let u_meta = JfSockMeta { peer_key: c_cookie, rule_id, direction: JF_DIR_BACKEND_TO_CLIENT };
            let c_val = client_fd as u32;
            let u_val = upstream_fd as u32;

            bpf_map_update_raw(
                self.sock_meta_fd,
                (&c_cookie as *const u64).cast::<c_void>(),
                (&c_meta as *const JfSockMeta).cast::<c_void>(),
            )?;
            if let Err(e) = bpf_map_update_raw(
                self.sock_meta_fd,
                (&u_cookie as *const u64).cast::<c_void>(),
                (&u_meta as *const JfSockMeta).cast::<c_void>(),
            ) {
                bpf_map_delete_raw(self.sock_meta_fd, (&c_cookie as *const u64).cast::<c_void>());
                return Err(e);
            }
            if let Err(e) = bpf_map_update_raw(
                self.sockhash_fd,
                (&c_cookie as *const u64).cast::<c_void>(),
                (&c_val as *const u32).cast::<c_void>(),
            ) {
                bpf_map_delete_raw(self.sock_meta_fd, (&c_cookie as *const u64).cast::<c_void>());
                bpf_map_delete_raw(self.sock_meta_fd, (&u_cookie as *const u64).cast::<c_void>());
                return Err(e);
            }
            if let Err(e) = bpf_map_update_raw(
                self.sockhash_fd,
                (&u_cookie as *const u64).cast::<c_void>(),
                (&u_val as *const u32).cast::<c_void>(),
            ) {
                bpf_map_delete_raw(self.sockhash_fd, (&c_cookie as *const u64).cast::<c_void>());
                bpf_map_delete_raw(self.sock_meta_fd, (&c_cookie as *const u64).cast::<c_void>());
                bpf_map_delete_raw(self.sock_meta_fd, (&u_cookie as *const u64).cast::<c_void>());
                return Err(e);
            }
            Ok((c_cookie, u_cookie))
        }

        pub(crate) fn unregister_pair(&self, c_cookie: u64, u_cookie: u64) {
            bpf_map_delete_raw(self.sockhash_fd, (&c_cookie as *const u64).cast::<c_void>());
            bpf_map_delete_raw(self.sockhash_fd, (&u_cookie as *const u64).cast::<c_void>());
            bpf_map_delete_raw(self.sock_meta_fd, (&c_cookie as *const u64).cast::<c_void>());
            bpf_map_delete_raw(self.sock_meta_fd, (&u_cookie as *const u64).cast::<c_void>());
        }
    }

    impl Drop for SockmapHandle {
        fn drop(&mut self) {
            // SAFETY: sockhash_fd and sock_meta_fd are uniquely owned by SockmapHandle and closed once on drop.
            unsafe {
                let _ = crate::sys::close(self.sockhash_fd);
                let _ = crate::sys::close(self.sock_meta_fd);
            }
        }
    }

    const JF_MARK_DIR_IN: u32 = 0x0080_0000;

    pub(crate) fn configure_justforward_socket(fd: RawFd, mark: u32, iface: &str, outbound: bool) {
        let one: i32 = 1;
        // SAFETY: &one points to a valid 4-byte i32 for setsockopt(TCP_NODELAY).
        unsafe { let _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (&one as *const i32).cast::<c_void>(), 4); }
        if mark != 0 {
            let eff_mark = if outbound { mark } else { mark | JF_MARK_DIR_IN };
            // SAFETY: &eff_mark points to a valid 4-byte u32 for setsockopt(SO_MARK) used by bidirectional tc egress EDT.
            unsafe { let _ = setsockopt(fd, SOL_SOCKET, SO_MARK, (&eff_mark as *const u32).cast::<c_void>(), 4); }
        }
        if outbound {
            // SAFETY: &one points to a valid 4-byte i32 enabling native 5-tuple source port reuse.
            unsafe { let _ = setsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, (&one as *const i32).cast::<c_void>(), 4); }
            let trimmed = iface.trim();
            if !trimmed.is_empty() && trimmed.len() <= 15 {
                if let Ok(cname) = CString::new(trimmed) {
                    let bytes = cname.as_bytes_with_nul();
                    // SAFETY: bytes is a valid NUL-terminated interface name buffer <= 16 bytes for SO_BINDTODEVICE.
                    unsafe {
                        let _ = setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, bytes.as_ptr().cast::<c_void>(), bytes.len() as u32);
                    }
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    use std::ffi::c_void;

    const IPPROTO_TCP: i32 = 6;
    const TCP_NODELAY: i32 = 1;

    extern "C" {
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
    }

    pub(crate) struct SockmapHandle;

    impl SockmapHandle {
        pub(crate) fn open(_sockhash_path: &str, _sock_meta_path: &str) -> io::Result<Self> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "sockmap requires Linux"))
        }

        pub(crate) fn register_pair(
            &self,
            _client_fd: RawFd,
            _upstream_fd: RawFd,
            _rule_id: u32,
        ) -> io::Result<(u64, u64)> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "sockmap requires Linux"))
        }

        pub(crate) fn unregister_pair(&self, _c_cookie: u64, _u_cookie: u64) {}
    }

    pub(crate) fn configure_justforward_socket(fd: RawFd, _mark: u32, _iface: &str, _outbound: bool) {
        let one: i32 = 1;
        // SAFETY: &one points to a valid 4-byte i32 for setsockopt(TCP_NODELAY).
        unsafe { let _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (&one as *const i32).cast::<c_void>(), 4); }
    }
}

pub(crate) use imp::{configure_justforward_socket, SockmapHandle};
