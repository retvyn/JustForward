use std::io::Result;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// Sized for standard MTU, EDNS0/DNSSEC (4096B), WireGuard/QUIC, and VPC jumbo frames (9000B)
/// so oversized UDP datagrams are never silently truncated.
pub const PACKET_SIZE: usize = 9216;
pub const MAX_PACKETS: usize = 128;

#[repr(transparent)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SockAddrStore {
    #[cfg(all(target_os = "linux", feature = "batched-udp"))]
    inner: realm_io::mmsg::SockAddrStore,

    #[cfg(not(all(target_os = "linux", feature = "batched-udp")))]
    inner: std::net::SocketAddr,
}

impl SockAddrStore {
    pub fn new() -> Self {
        Self {
            #[cfg(all(target_os = "linux", feature = "batched-udp"))]
            inner: realm_io::mmsg::SockAddrStore::new(),

            #[cfg(not(all(target_os = "linux", feature = "batched-udp")))]
            inner: {
                use std::net::{IpAddr, Ipv4Addr};
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0)
            },
        }
    }
}

impl Default for SockAddrStore {
    fn default() -> Self {
        Self::new()
    }
}

impl From<SocketAddr> for SockAddrStore {
    fn from(value: SocketAddr) -> Self {
        SockAddrStore { inner: value.into() }
    }
}

impl From<SockAddrStore> for SocketAddr {
    fn from(value: SockAddrStore) -> Self {
        value.inner.into()
    }
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub(super) buf: [u8; PACKET_SIZE],
    pub(super) addr: SockAddrStore,
    pub(super) cursor: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct PacketRef<'buf, 'addr> {
    buf: &'buf [u8],
    addr: &'addr SockAddrStore,
}

impl Packet {
    pub fn new() -> Self {
        Self {
            buf: [0u8; PACKET_SIZE],
            addr: SockAddrStore::new(),
            cursor: 0u16,
        }
    }

    pub fn ref_with_addr<'a>(&self, addr: &'a SockAddrStore) -> PacketRef<'_, 'a> {
        let end = (self.cursor as usize).min(PACKET_SIZE);
        PacketRef {
            buf: &self.buf[..end],
            addr,
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "batched-udp")))]
pub use common::{recv_some, send_all, try_recv_some};
#[cfg(not(all(target_os = "linux", feature = "batched-udp")))]
mod common {
    use super::*;
    pub async fn recv_some(sock: &UdpSocket, pkts: &mut [Packet]) -> Result<usize> {
        if pkts.is_empty() {
            return Ok(0);
        }
        let pkt = &mut pkts[0];
        let (bytes, addr) = sock.recv_from(&mut pkt.buf).await?;
        pkt.addr.inner = addr;
        pkt.cursor = bytes.min(PACKET_SIZE) as u16;
        Ok(1)
    }

    pub fn try_recv_some(sock: &UdpSocket, pkts: &mut [Packet]) -> Result<usize> {
        if pkts.is_empty() {
            return Ok(0);
        }
        let pkt = &mut pkts[0];
        let (bytes, addr) = sock.try_recv_from(&mut pkt.buf)?;
        pkt.addr.inner = addr;
        pkt.cursor = bytes.min(PACKET_SIZE) as u16;
        Ok(1)
    }

    pub async fn send_all<'a, 'b, I>(sock: &UdpSocket, pkts: I) -> Result<()>
    where
        I: ExactSizeIterator<Item = PacketRef<'a, 'b>>,
    {
        for pkt in pkts {
            let _ = sock.send_to(pkt.buf, &pkt.addr.inner).await?;
        }
        Ok(())
    }
}

#[cfg(all(target_os = "linux", feature = "batched-udp"))]
pub use linux::{recv_some, send_all, try_recv_some};
#[cfg(all(target_os = "linux", feature = "batched-udp"))]
mod linux {
    use super::*;
    use std::io::{ErrorKind, IoSlice, IoSliceMut};
    use std::mem::MaybeUninit;
    use realm_io::mmsg::{MmsgHdr, MmsgHdrMut};
    use realm_io::mmsg::{recv_mul_pkts, send_mul_pkts, try_recv_mul_pkts};

    pub fn try_recv_some(sock: &UdpSocket, pkts: &mut [Packet]) -> Result<usize> {
        const MAX_PKTS: usize = MAX_PACKETS;
        debug_assert!(pkts.len() <= MAX_PKTS);

        let pkt_amt = pkts.len().min(MAX_PKTS);
        if pkt_amt == 0 {
            return Ok(0);
        }

        let mut bytes = [0u16; MAX_PKTS];
        let received = {
            // SAFETY: An array of `MaybeUninit<T>` requires no initialization.
            let mut iovs: [MaybeUninit<IoSliceMut<'_>>; MAX_PKTS] =
                unsafe { MaybeUninit::uninit().assume_init() };
            // SAFETY: An array of `MaybeUninit<T>` requires no initialization.
            let mut msgs: [MaybeUninit<MmsgHdrMut<'_, '_, '_, '_>>; MAX_PKTS] =
                unsafe { MaybeUninit::uninit().assume_init() };

            for ((pkt, iov_slot), msg_slot) in pkts[..pkt_amt]
                .iter_mut()
                .zip(iovs[..pkt_amt].iter_mut())
                .zip(msgs[..pkt_amt].iter_mut())
            {
                let iov = iov_slot.write(IoSliceMut::new(&mut pkt.buf));
                msg_slot.write(
                    MmsgHdrMut::new()
                        .with_addr(&mut pkt.addr.inner)
                        .with_iovec(std::slice::from_mut(iov)),
                );
            }

            // SAFETY: Elements `0..pkt_amt` of `msgs` were just initialized above.
            let msgs_init = unsafe {
                std::slice::from_raw_parts_mut(
                    msgs.as_mut_ptr().cast::<MmsgHdrMut<'_, '_, '_, '_>>(),
                    pkt_amt,
                )
            };

            let received = try_recv_mul_pkts(sock, msgs_init)?;
            for (msg, byte) in msgs_init.iter().zip(bytes.iter_mut()).take(received) {
                *byte = (msg.get_ref().nbytes() as usize).min(PACKET_SIZE) as u16;
            }
            received
        };
        for (pkt, byte) in pkts.iter_mut().zip(bytes).take(received) {
            pkt.cursor = byte;
        }
        Ok(received)
    }

    pub async fn recv_some(sock: &UdpSocket, pkts: &mut [Packet]) -> Result<usize> {
        const MAX_PKTS: usize = MAX_PACKETS;
        debug_assert!(pkts.len() <= MAX_PKTS);

        let pkt_amt = pkts.len().min(MAX_PKTS);
        if pkt_amt == 0 {
            return Ok(0);
        }

        let mut bytes = [0u16; MAX_PKTS];
        let received = {
            // SAFETY: An array of `MaybeUninit<T>` requires no initialization.
            let mut iovs: [MaybeUninit<IoSliceMut<'_>>; MAX_PKTS] =
                unsafe { MaybeUninit::uninit().assume_init() };
            // SAFETY: An array of `MaybeUninit<T>` requires no initialization.
            let mut msgs: [MaybeUninit<MmsgHdrMut<'_, '_, '_, '_>>; MAX_PKTS] =
                unsafe { MaybeUninit::uninit().assume_init() };

            for ((pkt, iov_slot), msg_slot) in pkts[..pkt_amt]
                .iter_mut()
                .zip(iovs[..pkt_amt].iter_mut())
                .zip(msgs[..pkt_amt].iter_mut())
            {
                let iov = iov_slot.write(IoSliceMut::new(&mut pkt.buf));
                msg_slot.write(
                    MmsgHdrMut::new()
                        .with_addr(&mut pkt.addr.inner)
                        .with_iovec(std::slice::from_mut(iov)),
                );
            }

            // SAFETY: Elements `0..pkt_amt` of `msgs` were just initialized above.
            let msgs_init = unsafe {
                std::slice::from_raw_parts_mut(
                    msgs.as_mut_ptr().cast::<MmsgHdrMut<'_, '_, '_, '_>>(),
                    pkt_amt,
                )
            };

            let received = recv_mul_pkts(sock, msgs_init).await?;
            for (msg, byte) in msgs_init.iter().zip(bytes.iter_mut()).take(received) {
                *byte = (msg.get_ref().nbytes() as usize).min(PACKET_SIZE) as u16;
            }
            received
        };
        for (pkt, byte) in pkts.iter_mut().zip(bytes).take(received) {
            pkt.cursor = byte;
        }
        Ok(received)
    }

    pub async fn send_all<'a, 'b, I>(sock: &UdpSocket, mut pkts: I) -> Result<()>
    where
        I: ExactSizeIterator<Item = PacketRef<'a, 'b>>,
    {
        const MAX_PKTS: usize = MAX_PACKETS;

        while pkts.len() > 0 {
            let pkt_amt = pkts.len().min(MAX_PKTS);

            // SAFETY: An array of `MaybeUninit<T>` requires no initialization.
            let mut iovs: [MaybeUninit<IoSlice<'a>>; MAX_PKTS] =
                unsafe { MaybeUninit::uninit().assume_init() };
            // SAFETY: An array of `MaybeUninit<T>` requires no initialization.
            let mut msgs: [MaybeUninit<MmsgHdr<'_, '_, '_, '_>>; MAX_PKTS] =
                unsafe { MaybeUninit::uninit().assume_init() };

            let mut filled = 0usize;
            for (iov_slot, msg_slot) in iovs[..pkt_amt].iter_mut().zip(msgs[..pkt_amt].iter_mut()) {
                let Some(pkt) = pkts.next() else {
                    break;
                };
                let iov = iov_slot.write(IoSlice::new(pkt.buf));
                msg_slot.write(
                    MmsgHdr::new()
                        .with_addr(&pkt.addr.inner)
                        .with_iovec(std::slice::from_ref(iov)),
                );
                filled += 1;
            }
            if filled == 0 {
                break;
            }

            // SAFETY: Elements `0..filled` of `msgs` were just initialized above.
            let msgs_init = unsafe {
                std::slice::from_raw_parts_mut(
                    msgs.as_mut_ptr().cast::<MmsgHdr<'_, '_, '_, '_>>(),
                    filled,
                )
            };

            let mut cursor = 0;
            while cursor < filled {
                let n = send_mul_pkts(sock, &mut msgs_init[cursor..filled]).await?;
                if n == 0 {
                    return Err(ErrorKind::WriteZero.into());
                }
                cursor += n;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_ref_clamps_out_of_range_cursor() {
        let mut pkt = Packet::new();
        pkt.cursor = u16::MAX;
        let addr = SockAddrStore::new();
        let pref = pkt.ref_with_addr(&addr);
        assert_eq!(pref.buf.len(), PACKET_SIZE);
    }

    #[tokio::test]
    async fn empty_slice_recv_returns_zero_and_send_all_handles_over_max_packets() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_addr = SockAddrStore::from(rx.local_addr().unwrap());

        let mut empty: [Packet; 0] = [];
        assert_eq!(try_recv_some(&rx, &mut empty).unwrap(), 0);
        assert_eq!(recv_some(&rx, &mut empty).await.unwrap(), 0);

        let total = MAX_PACKETS + 7;
        let payload = b"ping";
        let mut batch = Vec::with_capacity(total);
        for _ in 0..total {
            let mut pkt = Packet::new();
            pkt.buf[..payload.len()].copy_from_slice(payload);
            pkt.cursor = payload.len() as u16;
            batch.push(pkt);
        }

        send_all(&tx, batch.iter().map(|p| p.ref_with_addr(&rx_addr)))
            .await
            .unwrap();

        let mut recv_buf = vec![Packet::new()];
        let n = recv_some(&rx, &mut recv_buf).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(&recv_buf[0].buf[..recv_buf[0].cursor as usize], payload);
    }
}
