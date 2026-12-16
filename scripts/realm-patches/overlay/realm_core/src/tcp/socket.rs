use std::io::{Error, ErrorKind, Result};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use realm_syscall::socket2::Socket;
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::dns::resolve_addr;
use crate::endpoint::{BindOpts, ConnectOpts, RemoteAddr};
use crate::time::timeoutfut;

fn new_socket(addr: &SocketAddr, mptcp: bool) -> Result<Socket> {
    #[cfg(target_os = "linux")]
    {
        let call = if mptcp {
            realm_syscall::new_mptcp_socket
        } else {
            realm_syscall::new_tcp_socket
        };
        call(addr)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = mptcp;
        realm_syscall::new_tcp_socket(addr)
    }
}

pub(crate) fn is_ipv6_unavailable_error(err: &Error) -> bool {
    if matches!(err.kind(), ErrorKind::AddrNotAvailable | ErrorKind::Unsupported) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if let Some(code) = err.raw_os_error() {
        return matches!(
            code,
            libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL
        );
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if let Some(code) = err.raw_os_error() {
        // EPROTONOSUPPORT(43), EAFNOSUPPORT(47), EADDRNOTAVAIL(49)
        return matches!(code, 43 | 47 | 49);
    }
    false
}

pub(crate) fn dual_stack_wildcard_fallback(
    laddr: &SocketAddr,
    ipv6_only: bool,
    err: &Error,
) -> Option<SocketAddr> {
    if ipv6_only {
        return None;
    }
    match laddr {
        SocketAddr::V6(v6) if v6.ip().is_unspecified() && is_ipv6_unavailable_error(err) => {
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, v6.port())))
        }
        _ => None,
    }
}

fn bind_once(laddr: &SocketAddr, bind_opts: &BindOpts) -> Result<TcpListener> {
    let BindOpts {
        accept_mptcp,
        ipv6_only,
        bind_interface,
    } = bind_opts;
    let socket = new_socket(laddr, *accept_mptcp)?;

    // ipv6_only
    if let SocketAddr::V6(_) = laddr {
        socket.set_only_v6(*ipv6_only)?;
    }

    // bind interface
    #[cfg(target_os = "linux")]
    if let Some(iface) = bind_interface {
        realm_syscall::bind_to_device(&socket, iface)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bind_interface;

    // ignore error
    let _ = socket.set_reuse_address(true);

    socket.bind(&(*laddr).into())?;
    socket.listen(1024)?;

    TcpListener::from_std(socket.into())
}

pub fn bind(laddr: &SocketAddr, bind_opts: BindOpts) -> Result<TcpListener> {
    match bind_once(laddr, &bind_opts) {
        Ok(lis) => Ok(lis),
        Err(err) => {
            if let Some(fallback) = dual_stack_wildcard_fallback(laddr, bind_opts.ipv6_only, &err) {
                log::warn!(
                    "[tcp]IPv6 wildcard bind {} unavailable ({}); falling back to {}",
                    laddr,
                    err,
                    fallback
                );
                return bind_once(&fallback, &bind_opts);
            }
            Err(err)
        }
    }
}

pub async fn connect(raddr: &RemoteAddr, conn_opts: &ConnectOpts) -> Result<TcpStream> {
    let ConnectOpts {
        send_mptcp,
        connect_timeout,
        bind_address,

        #[cfg(target_os = "linux")]
        bind_interface,
        ..
    } = conn_opts;

    let mut last_err = None;
    let keepalive = keepalive::build(conn_opts);

    let addrs = timeoutfut(resolve_addr(raddr), *connect_timeout)
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "dns resolve timeout"))??;
    for addr in addrs.iter() {
        log::debug!("[tcp]{} resolved as {}", raddr, addr);

        let socket = match new_socket(&addr, *send_mptcp) {
            Ok(s) => s,
            Err(e) => {
                log::warn!("[tcp]create socket for {} ({}): {}, try next ip", raddr, addr, e);
                last_err = Some(e);
                continue;
            }
        };

        // ignore error
        let _ = socket.set_tcp_nodelay(true);
        let _ = socket.set_reuse_address(true);

        if let Some(bind_addr) = *bind_address {
            if let Err(e) = socket.bind(&bind_addr.into()) {
                log::warn!("[tcp]bind {} for {} ({}): {}, try next ip", bind_addr, raddr, addr, e);
                last_err = Some(e);
                continue;
            }
        }

        #[cfg(target_os = "linux")]
        if let Some(iface) = bind_interface {
            if let Err(e) = realm_syscall::bind_to_device(&socket, iface) {
                log::warn!("[tcp]bind device {} for {} ({}): {}, try next ip", iface, raddr, addr, e);
                last_err = Some(e);
                continue;
            }
        }

        if let Some(kpa) = &keepalive {
            if let Err(e) = socket.set_tcp_keepalive(kpa) {
                log::debug!("[tcp]set_tcp_keepalive ignored: {}", e);
            }
        }

        let socket = TcpSocket::from_std_stream(socket.into());

        match timeoutfut(socket.connect(addr), *connect_timeout).await {
            Ok(Ok(stream)) => {
                log::debug!("[tcp]connect to {} as {}", raddr, addr);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                log::warn!("[tcp]connect to {} as {}: {}, try next ip", raddr, addr, e);
                last_err = Some(e);
            }
            Err(_) => {
                log::warn!("[tcp]connect to {} as {} timeout, try next ip", raddr, addr);
                last_err = Some(Error::new(ErrorKind::TimedOut, "tcp connect timeout"));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| Error::new(ErrorKind::InvalidInput, "could not connect to any address")))
}

pub(super) mod keepalive {
    use super::*;
    pub use realm_syscall::socket2::{SockRef, TcpKeepalive};
    pub fn build(conn_opts: &ConnectOpts) -> Option<TcpKeepalive> {
        let ConnectOpts {
            tcp_keepalive,
            tcp_keepalive_probe,
            ..
        } = conn_opts;
        if *tcp_keepalive == 0 {
            return None;
        };
        let secs = Duration::from_secs(*tcp_keepalive as u64);
        let mut kpa = TcpKeepalive::new().with_time(secs);
        #[cfg(not(target_os = "openbsd"))]
        {
            kpa = TcpKeepalive::with_interval(kpa, secs);
        }
        #[cfg(not(target_os = "openbsd"))]
        if *tcp_keepalive_probe > 0 {
            let probe = (*tcp_keepalive_probe).min(u32::MAX as usize) as u32;
            kpa = TcpKeepalive::with_retries(kpa, probe);
        }

        Some(kpa)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn dual_stack_wildcard_fallback_matrix() {
        let v6_any = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 443, 0, 0));
        let v6_lo = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
        let v4_any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 443));

        #[cfg(target_os = "linux")]
        let eafnosupport = Error::from_raw_os_error(libc::EAFNOSUPPORT);
        #[cfg(not(target_os = "linux"))]
        let eafnosupport = Error::from_raw_os_error(47);

        let eaddrnotavail = Error::new(ErrorKind::AddrNotAvailable, "ipv6 disabled");
        let eaddrinuse = Error::new(ErrorKind::AddrInUse, "port busy");

        // Wildcard [::]:443 with ipv6_only=false falls back to 0.0.0.0:443 on EAFNOSUPPORT & EADDRNOTAVAIL.
        assert_eq!(dual_stack_wildcard_fallback(&v6_any, false, &eafnosupport), Some(v4_any));
        assert_eq!(dual_stack_wildcard_fallback(&v6_any, false, &eaddrnotavail), Some(v4_any));

        // Must NOT fall back when ipv6_only=true, non-wildcard [::1], IPv4, or EADDRINUSE.
        assert_eq!(dual_stack_wildcard_fallback(&v6_any, true, &eafnosupport), None);
        assert_eq!(dual_stack_wildcard_fallback(&v6_lo, false, &eafnosupport), None);
        assert_eq!(dual_stack_wildcard_fallback(&v4_any, false, &eafnosupport), None);
        assert_eq!(dual_stack_wildcard_fallback(&v6_any, false, &eaddrinuse), None);
    }

    #[tokio::test]
    async fn connect_handles_bind_address_and_zero_or_bounded_timeout() {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = lis.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = lis.accept().await;
            let _ = lis.accept().await;
        });

        let mut opts = ConnectOpts::default();
        opts.connect_timeout = 0;
        opts.bind_address = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)));
        let s1 = connect(&RemoteAddr::SocketAddr(live_addr), &opts).await.unwrap();
        assert_eq!(s1.peer_addr().unwrap(), live_addr);
        drop(s1);

        opts.connect_timeout = 2;
        let s2 = connect(&RemoteAddr::SocketAddr(live_addr), &opts).await.unwrap();
        assert_eq!(s2.peer_addr().unwrap(), live_addr);
        drop(s2);

        // IPv4 bind_address against IPv6 target fails cleanly with an error instead of panicking.
        let v6_target = RemoteAddr::SocketAddr(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            9,
            0,
            0,
        )));
        let err = connect(&v6_target, &opts).await.unwrap_err();
        assert_ne!(err.kind(), ErrorKind::TimedOut);

        accept_task.abort();
    }

    #[test]
    fn keepalive_build_skips_zero_probe_retries_so_setsockopt_succeeds() {
        let mut opts = ConnectOpts::default();
        assert!(keepalive::build(&opts).is_none());

        opts.tcp_keepalive = 15;
        opts.tcp_keepalive_probe = 0;
        let kpa = keepalive::build(&opts).expect("keepalive should be built");

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sock = new_socket(&addr, false).unwrap();
        sock.set_tcp_keepalive(&kpa)
            .expect("setsockopt keepalive must succeed when tcp_keepalive_probe == 0");

        opts.tcp_keepalive_probe = 3;
        let kpa_with_probe = keepalive::build(&opts).expect("keepalive with probe should be built");
        sock.set_tcp_keepalive(&kpa_with_probe)
            .expect("setsockopt keepalive must succeed when tcp_keepalive_probe > 0");
    }
}
