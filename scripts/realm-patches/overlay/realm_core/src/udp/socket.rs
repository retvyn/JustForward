use std::io::Result;
use std::net::SocketAddr;

use realm_syscall::new_udp_socket;
use tokio::net::UdpSocket;

use crate::endpoint::{BindOpts, ConnectOpts};
use crate::tcp::dual_stack_wildcard_fallback;

fn bind_once(laddr: &SocketAddr, bind_opts: &BindOpts) -> Result<UdpSocket> {
    let BindOpts {
        ipv6_only,
        bind_interface,
        ..
    } = bind_opts;
    let socket = new_udp_socket(laddr)?;

    // ipv6_only
    if let SocketAddr::V6(_) = laddr {
        socket.set_only_v6(*ipv6_only)?;
    }

    #[cfg(target_os = "linux")]
    if let Some(iface) = bind_interface {
        realm_syscall::bind_to_device(&socket, iface)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bind_interface;

    // Only enable SO_REUSEADDR for explicit non-zero listen ports; setting it on
    // ephemeral port 0 allows BSD/macOS to collide with a specific-IP socket on the same port.
    if laddr.port() != 0 {
        let _ = socket.set_reuse_address(true);
    }

    socket.bind(&(*laddr).into())?;

    UdpSocket::from_std(socket.into())
}

pub fn bind(laddr: &SocketAddr, bind_opts: BindOpts) -> Result<UdpSocket> {
    match bind_once(laddr, &bind_opts) {
        Ok(sock) => Ok(sock),
        Err(err) => {
            if let Some(fallback) = dual_stack_wildcard_fallback(laddr, bind_opts.ipv6_only, &err) {
                log::warn!(
                    "[udp]IPv6 wildcard bind {} unavailable ({}); falling back to {}",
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

pub fn associate(raddr: &SocketAddr, conn_opts: &ConnectOpts) -> Result<UdpSocket> {
    let ConnectOpts {
        bind_address,

        #[cfg(target_os = "linux")]
        bind_interface,
        ..
    } = conn_opts;

    let socket = new_udp_socket(raddr)?;

    if let Some(addr) = *bind_address {
        // Never set SO_REUSEADDR on ephemeral outbound UDP sockets: unconnected UDP sockets
        // demux on a 2-tuple, so SO_REUSEADDR lets BSD/macOS bind 0.0.0.0:P over an existing
        // 127.0.0.1:P socket, causing backend replies to be hijacked by the other socket.
        if addr.port() != 0 {
            let _ = socket.set_reuse_address(true);
        }
        socket.bind(&addr.into())?;
    } else {
        // Explicitly bind an ephemeral local port so `send_back` can immediately call
        // `recv_from`/`recvmmsg` without hitting `EINVAL` on an unbound socket.
        let unspecified: SocketAddr = match raddr {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        socket.bind(&unspecified.into())?;
    }

    #[cfg(target_os = "linux")]
    if let Some(iface) = bind_interface {
        realm_syscall::bind_to_device(&socket, iface)?;
    }

    UdpSocket::from_std(socket.into())
}
