//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func configureSpeedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

type udpReplyPacketConn struct {
	*net.UDPConn
	oob []byte
}

func listenUDPReplyConn(network, address string) (net.PacketConn, error) {
	conn, err := (&net.ListenConfig{Control: configureUDPReplySocket}).ListenPacket(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("UDP packet info requires a UDP socket")
	}
	return &udpReplyPacketConn{
		UDPConn: udp,
		oob:     make([]byte, unix.CmsgSpace(unix.SizeofInet4Pktinfo)+unix.CmsgSpace(unix.SizeofInet6Pktinfo)),
	}, nil
}

func configureUDPReplySocket(network, _ string, raw syscall.RawConn) error {
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		if network == "udp6" {
			optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
			if optErr == nil {
				if v6only, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY); err == nil && v6only == 0 {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
				}
			}
			return
		}
		optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	}); err != nil {
		return err
	}
	if optErr != nil {
		return fmt.Errorf("enable UDP reply packet info: %w", optErr)
	}
	return nil
}

func (c *udpReplyPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, oobn, flags, peer, err := c.ReadMsgUDP(buf, c.oob)
	if err != nil {
		return n, peer, err
	}
	if flags&unix.MSG_CTRUNC != 0 || oobn == 0 {
		return n, peer, nil
	}
	addr, err := parseUDPReplyAddr(peer, c.oob[:oobn])
	if err != nil {
		return n, peer, nil
	}
	return n, addr, nil
}

func parseUDPReplyAddr(peer *net.UDPAddr, oob []byte) (*udpReplyAddr, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	addr := &udpReplyAddr{Addr: peer}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= unix.SizeofInet4Pktinfo:
			addr.localIP = netip.AddrFrom4([4]byte(m.Data[4:8]))
			addr.ifIndex = 0
			return addr, nil
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= unix.SizeofInet6Pktinfo:
			addr.localIP = netip.AddrFrom16([16]byte(m.Data[:16])).Unmap()
			if addr.localIP.Is6() && (addr.localIP.IsLinkLocalUnicast() || addr.localIP.IsMulticast()) {
				addr.ifIndex = int(binary.NativeEndian.Uint32(m.Data[16:20]))
			}
		}
	}
	if !addr.localIP.IsValid() {
		return nil, fmt.Errorf("UDP destination packet info missing")
	}
	return addr, nil
}

func (c *udpReplyPacketConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	reply, ok := addr.(*udpReplyAddr)
	if !ok {
		return c.UDPConn.WriteTo(buf, addr)
	}
	peer, ok := reply.Addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("invalid UDP reply peer %T", reply.Addr)
	}
	var oob []byte
	switch {
	case reply.localIP.Is4():
		oob = unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: reply.localIP.As4()})
	case reply.localIP.Is6():
		info := unix.Inet6Pktinfo{Ifindex: uint32(reply.ifIndex)}
		if !reply.localIP.IsMulticast() {
			info.Addr = reply.localIP.As16()
		}
		oob = unix.PktInfo6(&info)
	default:
		return 0, fmt.Errorf("invalid UDP reply source")
	}
	n, _, err := c.WriteMsgUDP(buf, oob, peer)
	return n, err
}
