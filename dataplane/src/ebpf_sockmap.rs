use std::io;
use std::os::unix::io::RawFd;

use crate::sys::{set_sockopt_int, IPPROTO_TCP};

const TCP_NODELAY: i32 = 1;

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

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct BpfObjAttr {
    pub(crate) pathname: u64,
    pub(crate) bpf_fd: u32,
    pub(crate) file_flags: u32,
    pub(crate) path_fd: i32,
    pub(crate) _pad: u32,
}
const _: () = assert!(std::mem::size_of::<BpfObjAttr>() == 24);

#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct BpfMapElemAttr {
    pub(crate) map_fd: u32,
    pub(crate) _pad: u32,
    pub(crate) key: u64,
    pub(crate) value: u64,
    pub(crate) flags: u64,
}
const _: () = assert!(std::mem::size_of::<BpfMapElemAttr>() == 32);

pub(crate) fn configure_justforward_socket(fd: RawFd, mark: u32, iface: &str, outbound: bool) {
    let _ = set_sockopt_int(fd, IPPROTO_TCP, TCP_NODELAY, 1);
    #[cfg(target_os = "linux")]
    imp::configure_linux_socket(fd, mark, iface, outbound, true);
    #[cfg(not(target_os = "linux"))]
    let _ = (mark, iface, outbound);
}

pub(crate) fn configure_justforward_udp_socket(fd: RawFd, mark: u32, iface: &str, outbound: bool) {
    #[cfg(target_os = "linux")]
    imp::configure_linux_socket(fd, mark, iface, outbound, false);
    #[cfg(not(target_os = "linux"))]
    let _ = (fd, mark, iface, outbound);
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::sys::{set_sockopt_bytes, OwnedFd, SOL_SOCKET};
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
    const SO_BINDTODEVICE: i32 = 25;
    const SO_MARK: i32 = 36;
    const SO_COOKIE: i32 = 57;
    const IPPROTO_IP: i32 = 0;
    const IP_BIND_ADDRESS_NO_PORT: i32 = 24;
    pub(crate) const JF_MARK_DIR_IN: u32 = 0x0080_0000;

    extern "C" {
        fn syscall(num: i64, ...) -> i64;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut c_void, optlen: *mut u32) -> i32;
    }

    fn bpf_call<T>(cmd: i32, attr: &T) -> io::Result<i64> {
        if SYS_BPF < 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported linux arch for bpf(2)"));
        }
        // SAFETY: attr is an initialized repr(C) bpf_attr prefix whose referenced buffers stay alive for the syscall.
        let rc = unsafe { syscall(SYS_BPF, cmd, (attr as *const T).cast::<c_void>(), std::mem::size_of::<T>()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    }

    fn bpf_obj_get(path: &str) -> io::Result<RawFd> {
        let cpath =
            CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid bpf map path"))?;
        let attr = BpfObjAttr { pathname: cpath.as_ptr() as u64, bpf_fd: 0, file_flags: 0, path_fd: 0, _pad: 0 };
        bpf_call(BPF_OBJ_GET, &attr).map(|fd| fd as RawFd)
    }

    fn bpf_map_update<K, V>(map_fd: RawFd, key: &K, value: &V) -> io::Result<()> {
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (key as *const K) as u64,
            value: (value as *const V) as u64,
            flags: 0,
        };
        bpf_call(BPF_MAP_UPDATE_ELEM, &attr).map(|_| ())
    }

    fn bpf_map_delete(map_fd: RawFd, key: &u64) {
        let attr =
            BpfMapElemAttr { map_fd: map_fd as u32, _pad: 0, key: (key as *const u64) as u64, value: 0, flags: 0 };
        let _ = bpf_call(BPF_MAP_DELETE_ELEM, &attr);
    }

    fn get_socket_cookie(fd: RawFd) -> io::Result<u64> {
        let (mut cookie, mut len) = (0u64, 8u32);
        // SAFETY: fd is an open socket and &mut cookie / &mut len are initialized writable stack variables.
        let rc = unsafe { getsockopt(fd, SOL_SOCKET, SO_COOKIE, (&mut cookie as *mut u64).cast(), &mut len) };
        if rc != 0 || cookie == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(cookie)
        }
    }

    pub(crate) struct SockmapHandle {
        sockhash_fd: OwnedFd,
        sock_meta_fd: OwnedFd,
    }

    impl SockmapHandle {
        pub(crate) fn open(sockhash_path: &str, sock_meta_path: &str) -> io::Result<Self> {
            let (hp, mp) = (sockhash_path.trim(), sock_meta_path.trim());
            if hp.is_empty() || mp.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "sockmap pin path not configured"));
            }
            let sockhash_fd = OwnedFd(bpf_obj_get(hp)?);
            let sock_meta_fd = OwnedFd(bpf_obj_get(mp)?);
            Ok(Self { sockhash_fd, sock_meta_fd })
        }

        pub(crate) fn register_pair(
            &self,
            client_fd: RawFd,
            upstream_fd: RawFd,
            rule_id: u32,
        ) -> io::Result<(u64, u64)> {
            let (cc, uc) = (get_socket_cookie(client_fd)?, get_socket_cookie(upstream_fd)?);
            let c_meta = JfSockMeta { peer_key: uc, rule_id, direction: JF_DIR_CLIENT_TO_BACKEND };
            let u_meta = JfSockMeta { peer_key: cc, rule_id, direction: JF_DIR_BACKEND_TO_CLIENT };
            let (cv, uv) = (client_fd as u32, upstream_fd as u32);
            // Populate jf_sock_meta_map BEFORE attaching sockets to jf_sockhash_map so
            // jf_sockmap_verdict never misses metadata on an arriving client burst, and attach
            // upstream BEFORE client so client->upstream redirect succeeds immediately.
            // Any packet that still falls back to SK_PASS (queued in psock->ingress_msg) wakes
            // EV_IN and drains cleanly via tcp_bpf_recvmsg without calling sk_psock_drop.
            let res = bpf_map_update(self.sock_meta_fd.0, &cc, &c_meta)
                .and_then(|()| bpf_map_update(self.sock_meta_fd.0, &uc, &u_meta))
                .and_then(|()| bpf_map_update(self.sockhash_fd.0, &uc, &uv))
                .and_then(|()| bpf_map_update(self.sockhash_fd.0, &cc, &cv));
            if let Err(e) = res {
                self.unregister_pair(cc, uc);
                return Err(e);
            }
            Ok((cc, uc))
        }

        /// Stops kernel-side BPF redirection by removing metadata ONLY while keeping both
        /// sockets attached to `jf_sockhash_map` until `teardown_conn` closes the fds.
        /// Deleting live sockets from `SOCKHASH` triggers Linux `sk_psock_drop()`, which
        /// discards pending `psock->ingress_msg` SK_PASS bytes without advancing `copied_seq`
        /// and leaves `EPOLLIN` permanently firing while `tcp_recvmsg` returns `EAGAIN`.
        pub(crate) fn disable_redirect(&self, c_cookie: u64, u_cookie: u64) {
            bpf_map_delete(self.sock_meta_fd.0, &c_cookie);
            bpf_map_delete(self.sock_meta_fd.0, &u_cookie);
        }

        pub(crate) fn unregister_pair(&self, c_cookie: u64, u_cookie: u64) {
            // Delete metadata FIRST so any concurrent packet falls back to SK_PASS cleanly
            // before sockets are removed from jf_sockhash_map on connection teardown.
            self.disable_redirect(c_cookie, u_cookie);
            bpf_map_delete(self.sockhash_fd.0, &c_cookie);
            bpf_map_delete(self.sockhash_fd.0, &u_cookie);
        }
    }

    pub(super) fn configure_linux_socket(fd: RawFd, mark: u32, iface: &str, outbound: bool, is_tcp: bool) {
        if mark != 0 {
            let eff_mark = if outbound { mark } else { mark | JF_MARK_DIR_IN };
            let _ = set_sockopt_int(fd, SOL_SOCKET, SO_MARK, eff_mark as i32);
        }
        if outbound {
            if is_tcp {
                let _ = set_sockopt_int(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1);
            }
            let trimmed = iface.trim();
            if !trimmed.is_empty() && trimmed.len() <= 15 {
                if let Ok(cname) = CString::new(trimmed) {
                    let _ = set_sockopt_bytes(fd, SOL_SOCKET, SO_BINDTODEVICE, cname.as_bytes_with_nul());
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn get_socket_mark(fd: RawFd) -> io::Result<u32> {
        let (mut mark, mut len) = (0i32, 4u32);
        // SAFETY: fd is an open socket and &mut mark / &mut len are initialized writable stack variables.
        let rc = unsafe { getsockopt(fd, SOL_SOCKET, SO_MARK, (&mut mark as *mut i32).cast(), &mut len) };
        if rc != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(mark as u32)
        }
    }

    #[cfg(test)]
    pub(crate) fn get_socket_bindtodevice(fd: RawFd) -> io::Result<String> {
        let mut buf = [0u8; 32];
        let mut len = buf.len() as u32;
        // SAFETY: fd is an open socket and buf / len are valid writable stack variables for getsockopt(SO_BINDTODEVICE).
        let rc = unsafe { getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, buf.as_mut_ptr().cast(), &mut len) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let n = (len as usize).min(buf.len());
        let nul = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
        Ok(String::from_utf8_lossy(&buf[..nul]).into_owned())
    }

    #[cfg(test)]
    pub(crate) fn can_set_so_mark(fd: RawFd) -> bool {
        set_sockopt_int(fd, SOL_SOCKET, SO_MARK, 1).is_ok()
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub(crate) struct SockmapHandle;

    impl SockmapHandle {
        pub(crate) fn open(_sockhash_path: &str, _sock_meta_path: &str) -> io::Result<Self> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "sockmap requires Linux"))
        }
        pub(crate) fn register_pair(&self, _: RawFd, _: RawFd, _: u32) -> io::Result<(u64, u64)> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "sockmap requires Linux"))
        }
        pub(crate) fn disable_redirect(&self, _: u64, _: u64) {}
        pub(crate) fn unregister_pair(&self, _: u64, _: u64) {}
    }
}

pub(crate) use imp::SockmapHandle;
#[cfg(all(target_os = "linux", test))]
pub(crate) use imp::{can_set_so_mark, get_socket_bindtodevice, get_socket_mark, JF_MARK_DIR_IN};
