package udp

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const maxDestCacheEntries = 256

var oobPool = sync.Pool{New: func() any { return new([128]byte) }}

type destCacheKey struct {
	dst     [16]byte
	specDst [4]byte
	ifIndex int
	isV4    bool
}

type cachedLocalDest struct {
	key     destCacheKey
	local   *net.UDPAddr
	control []byte
}

func PreserveDestination(c *net.UDPConn) (net.PacketConn, error) {
	local := c.LocalAddr().(*net.UDPAddr)
	if !local.IP.IsUnspecified() {
		return c, nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var sockErr error
	if err = raw.Control(func(fd uintptr) {
		if local.IP.To4() != nil {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
			return
		}
		if sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); sockErr != nil {
			return
		}
		if onlyV6, e := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY); e != nil {
			sockErr = e
		} else if onlyV6 == 0 {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		}
	}); err != nil {
		return nil, err
	}
	if sockErr != nil {
		return nil, sockErr
	}
	return &destinationConn{UDPConn: c, localPort: local.Port}, nil
}

type destinationConn struct {
	*net.UDPConn
	localPort int
	lastDest  atomic.Pointer[cachedLocalDest]
	destMu    sync.RWMutex
	destCache map[destCacheKey]*cachedLocalDest
}

func parseLinuxPktInfo(oob []byte, wantV4 bool) (destCacheKey, bool) {
	for len(oob) >= unix.CmsgLen(0) {
		hdr, data, rem, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return destCacheKey{}, false
		}
		oob = rem
		if wantV4 && hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo {
			k := destCacheKey{isV4: true, ifIndex: int(int32(binary.NativeEndian.Uint32(data[0:4])))}
			copy(k.specDst[:4], data[4:8])
			copy(k.dst[:4], data[8:12])
			return k, k.dst[0]|k.dst[1]|k.dst[2]|k.dst[3] != 0
		}
		if !wantV4 && hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_PKTINFO && len(data) >= unix.SizeofInet6Pktinfo {
			k := destCacheKey{ifIndex: int(binary.NativeEndian.Uint32(data[16:20]))}
			copy(k.dst[:], data[0:16])
			return k, k.dst != ([16]byte{})
		}
	}
	return destCacheKey{}, false
}

func buildLocalDest(key destCacheKey, localPort int) *cachedLocalDest {
	if key.isV4 {
		ip := make(net.IP, net.IPv4len)
		copy(ip, key.dst[:4])
		// Pin source IP only (Ifindex: 0) so Linux honors asymmetric/multi-NIC routing.
		return &cachedLocalDest{
			key: key, local: &net.UDPAddr{IP: ip, Port: localPort},
			control: unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: key.specDst}),
		}
	}
	ip := make(net.IP, net.IPv6len)
	copy(ip, key.dst[:])
	src := ip
	if ip.IsMulticast() {
		src = nil
	}
	cm, local := &ipv6.ControlMessage{Src: src}, &net.UDPAddr{IP: ip, Port: localPort}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		cm.IfIndex = key.ifIndex
		if iface, err := net.InterfaceByIndex(key.ifIndex); err == nil {
			local.Zone = iface.Name
		}
	}
	return &cachedLocalDest{key: key, local: local, control: cm.Marshal()}
}

func (c *destinationConn) lookupOrBuildDest(key destCacheKey) *cachedLocalDest {
	if entry := c.lastDest.Load(); entry != nil && entry.key == key {
		return entry
	}
	c.destMu.RLock()
	entry := c.destCache[key]
	c.destMu.RUnlock()
	if entry != nil {
		c.lastDest.Store(entry)
		return entry
	}
	port := c.localPort
	if port == 0 && c.UDPConn != nil {
		if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
			port = la.Port
		}
	}
	entry = buildLocalDest(key, port)
	c.destMu.Lock()
	if c.destCache == nil {
		c.destCache = make(map[destCacheKey]*cachedLocalDest, 4)
	}
	if ex := c.destCache[key]; ex != nil {
		entry = ex
	} else if len(c.destCache) < maxDestCacheEntries {
		c.destCache[key] = entry
	}
	c.destMu.Unlock()
	c.lastDest.Store(entry)
	return entry
}

func (c *destinationConn) ReadFrom(b []byte) (int, net.Addr, error) {
	oob := oobPool.Get().(*[128]byte)
	n, oobn, flags, remote, err := c.ReadMsgUDP(b, oob[:])
	if err != nil {
		oobPool.Put(oob)
		return 0, remote, err
	}
	if flags&unix.MSG_CTRUNC != 0 || oobn == 0 {
		oobPool.Put(oob)
		return n, remote, nil
	}
	key, ok := parseLinuxPktInfo(oob[:oobn], remote.IP.To4() != nil)
	oobPool.Put(oob)
	if !ok {
		return n, remote, nil
	}
	d := c.lookupOrBuildDest(key)
	return n, &packetAddr{Addr: remote, local: d.local, control: d.control, ifIndex: key.ifIndex}, nil
}

func (c *destinationConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p, ok := addr.(*packetAddr); ok {
		remote, ok := p.Addr.(*net.UDPAddr)
		if !ok {
			return 0, errors.New("invalid UDP peer address")
		}
		n, _, err := c.WriteMsgUDP(b, p.control, remote)
		return max(n, 0), err
	}
	return c.UDPConn.WriteTo(b, addr)
}
