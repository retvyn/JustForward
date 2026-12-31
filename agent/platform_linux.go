//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

func configureSpeedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

func applySocketMarkControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var optErr error
		if err := raw.Control(func(fd uintptr) {
			optErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		if optErr != nil {
			return fmt.Errorf("set SO_MARK=%#x: %w", mark, optErr)
		}
		return nil
	}
}

func effectiveGuardEgressIface(address, iface string) string {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" {
		return ""
	}
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	if err != nil {
		if strings.EqualFold(trimmed, "lo") {
			return ""
		}
		return trimmed
	}
	u := addr.Unmap()
	isLoTarget := u.IsLoopback() || u.IsUnspecified()
	isLoIface := strings.EqualFold(trimmed, "lo")
	if isLoTarget {
		if isLoIface {
			return "lo"
		}
		return ""
	}
	if isLoIface {
		return ""
	}
	return trimmed
}

func applySocketOutboundControl(mark uint32, iface string) func(network, address string, c syscall.RawConn) error {
	trimmedIface := strings.TrimSpace(iface)
	if mark == 0 && trimmedIface == "" {
		return nil
	}
	return func(_, address string, raw syscall.RawConn) error {
		var markErr error
		effIface := effectiveGuardEgressIface(address, trimmedIface)
		if err := raw.Control(func(fd uintptr) {
			if mark != 0 {
				markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}
			if markErr == nil && effIface != "" {
				_ = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, effIface)
			}
		}); err != nil {
			return err
		}
		if markErr != nil {
			return fmt.Errorf("set SO_MARK=%#x: %w", mark, markErr)
		}
		return nil
	}
}

func processExeMatchesBinaryOnDisk(exeTarget, expectedBin string) bool {
	trimmed := strings.TrimSpace(exeTarget)
	if trimmed == "" {
		return true
	}
	if strings.HasSuffix(trimmed, " (deleted)") {
		return false
	}
	expected := strings.TrimSpace(expectedBin)
	if expected == "" {
		return true
	}
	fiExe, err1 := os.Stat(trimmed)
	fiBin, err2 := os.Stat(expected)
	if err1 == nil && err2 == nil {
		return os.SameFile(fiExe, fiBin)
	}
	return true
}

func processMatchesBinaryOnDisk(pid int, expectedBin string) bool {
	if pid <= 1 {
		return false
	}
	exeTarget, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return true
	}
	return processExeMatchesBinaryOnDisk(exeTarget, expectedBin)
}

type udpReplyPacketConn struct {
	*net.UDPConn
	oob []byte
}

func listenUDPReplyConn(network, address string) (net.PacketConn, error) {
	return listenUDPReplyConnWithMark(network, address, 0)
}

func listenUDPReplyConnWithMark(network, address string, mark uint32) (net.PacketConn, error) {
	ctrl := configureUDPReplySocket
	if mark != 0 {
		markCtrl := applySocketMarkControl(mark)
		ctrl = func(netName, addr string, raw syscall.RawConn) error {
			if err := configureUDPReplySocket(netName, addr, raw); err != nil {
				return err
			}
			return markCtrl(netName, addr, raw)
		}
	}
	conn, err := (&net.ListenConfig{Control: ctrl}).ListenPacket(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("UDP packet info requires a UDP socket")
	}
	return &udpReplyPacketConn{UDPConn: udp, oob: make([]byte, unix.CmsgSpace(unix.SizeofInet4Pktinfo)+unix.CmsgSpace(unix.SizeofInet6Pktinfo))}, nil
}

func configureUDPReplySocket(network, _ string, raw syscall.RawConn) error {
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		if network == "udp6" {
			if optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); optErr == nil {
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
	if err != nil || flags&unix.MSG_CTRUNC != 0 || oobn == 0 {
		return n, peer, err
	}
	if addr, err := parseUDPReplyAddr(peer, c.oob[:oobn]); err == nil {
		return n, addr, nil
	}
	return n, peer, nil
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
			addr.localIP, addr.ifIndex = netip.AddrFrom4([4]byte(m.Data[4:8])), 0
			return addr, nil
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= unix.SizeofInet6Pktinfo:
			addr.localIP = netip.AddrFrom16([16]byte(m.Data[:16])).Unmap()
			if addr.localIP.Is6() && (addr.localIP.IsLinkLocalUnicast() || addr.localIP.IsMulticast()) {
				addr.ifIndex = int(binary.NativeEndian.Uint32(m.Data[16:20]))
			}
		}
	}
	if !addr.localIP.IsValid() {
		return nil, errors.New("UDP destination packet info missing")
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
		return 0, errors.New("invalid UDP reply source")
	}
	n, _, err := c.WriteMsgUDP(buf, oob, peer)
	return n, err
}

const (
	agentSpliceChunkSize      = 256 * 1024
	agentSplicePacedChunkSize = 64 * 1024
	agentSpliceDefaultPipeCap = 64 * 1024
	agentSpliceGreedyStopSize = 32 * 1024
	agentSplicePipeShards     = 16
	agentSplicePipeShardCap   = 16
	agentSplicePipePoolCap    = agentSplicePipeShards * agentSplicePipeShardCap
	agentSpliceMaxActivePipes = 2048
)

type agentSpliceOptions struct {
	onBytes  func(int64)
	hasPace  func() bool
	waitPace func(int64) error
}

type agentSplicePipe struct{ r, w, cap int }

type agentSplicePipeShard struct {
	ch chan *agentSplicePipe
	_  [56]byte
}

func newAgentSplicePipePool() [agentSplicePipeShards]agentSplicePipeShard {
	var pool [agentSplicePipeShards]agentSplicePipeShard
	for i := range pool {
		pool[i].ch = make(chan *agentSplicePipe, agentSplicePipeShardCap)
	}
	return pool
}

func (p *agentSplicePipe) close() {
	if p == nil {
		return
	}
	if p.r >= 0 {
		_ = unix.Close(p.r)
		p.r = -1
	}
	if p.w >= 0 {
		_ = unix.Close(p.w)
		p.w = -1
	}
}

var (
	agentSplicePipePool    = newAgentSplicePipePool()
	agentSpliceShardCursor atomic.Uint64
	agentSpliceActivePipes atomic.Int32
)

func acquireAgentSplicePipe(shard int) (*agentSplicePipe, error) {
	for {
		cur := agentSpliceActivePipes.Load()
		if cur >= agentSpliceMaxActivePipes {
			return nil, unix.EAGAIN
		}
		if agentSpliceActivePipes.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	select {
	case p := <-agentSplicePipePool[shard&(agentSplicePipeShards-1)].ch:
		if p != nil && p.r >= 0 && p.w >= 0 {
			return p, nil
		}
		p.close()
	default:
	}
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		agentSpliceActivePipes.Add(-1)
		return nil, err
	}
	pipeCap := agentSpliceDefaultPipeCap
	if sz, err := unix.FcntlInt(uintptr(fds[1]), unix.F_SETPIPE_SZ, agentSpliceChunkSize); err == nil && sz > 0 {
		pipeCap = sz
	} else if gsz, err := unix.FcntlInt(uintptr(fds[1]), unix.F_GETPIPE_SZ, 0); err == nil && gsz > 0 {
		pipeCap = gsz
	}
	return &agentSplicePipe{r: fds[0], w: fds[1], cap: min(pipeCap, agentSpliceChunkSize)}, nil
}

func releaseAgentSplicePipe(shard int, p *agentSplicePipe, clean bool) {
	if p == nil {
		return
	}
	defer agentSpliceActivePipes.Add(-1)
	if !clean || p.r < 0 || p.w < 0 {
		p.close()
		return
	}
	select {
	case agentSplicePipePool[shard&(agentSplicePipeShards-1)].ch <- p:
	default:
		p.close()
	}
}

func isAgentSpliceUnsupported(err error) bool {
	return err == unix.EINVAL || err == unix.ENOSYS || err == unix.EOPNOTSUPP || err == unix.EPERM
}

func spliceTCPConnHalf(dst, src *net.TCPConn, done <-chan struct{}, lastActive *atomic.Int64) (bool, error) {
	return spliceTCPConnHalfWithOptions(dst, src, done, lastActive, agentSpliceOptions{})
}

func spliceTCPConnHalfWithOptions(dst, src *net.TCPConn, done <-chan struct{}, lastActive *atomic.Int64, opts agentSpliceOptions) (bool, error) {
	if dst == nil || src == nil {
		return false, nil
	}
	srcRaw, err1 := src.SyscallConn()
	dstRaw, err2 := dst.SyscallConn()
	if err1 != nil || err2 != nil {
		return false, nil
	}
	shardIdx := int(agentSpliceShardCursor.Add(1) & (agentSplicePipeShards - 1))
	var pipe *agentSplicePipe
	pipeClean := true
	var lastActiveUpdateNs int64
	dropPipe := func(clean bool) {
		if pipe != nil {
			releaseAgentSplicePipe(shardIdx, pipe, clean)
			pipe = nil
		}
	}
	defer func() { dropPipe(pipeClean) }()
	reportBytes := func(n int64) {
		if n > 0 && opts.onBytes != nil {
			opts.onBytes(n)
		}
	}
	for {
		if isChannelClosed(done) {
			return true, nil
		}
		paced, inPipe, sawEOF, acquireFailed, spliceErr := opts.hasPace != nil && opts.hasPace(), int64(0), false, false, error(nil)
		rawErr := srcRaw.Read(func(fd uintptr) bool {
			if pipe == nil {
				p, aerr := acquireAgentSplicePipe(shardIdx)
				if aerr != nil {
					acquireFailed = true
					return true
				}
				pipe, pipeClean = p, true
			}
			pipeLimit := int64(pipe.cap)
			if pipeLimit <= 0 || pipeLimit > agentSpliceChunkSize {
				pipeLimit = agentSpliceDefaultPipeCap
			}
			if paced && pipeLimit > agentSplicePacedChunkSize {
				pipeLimit = agentSplicePacedChunkSize
			}
			for inPipe < pipeLimit {
				n, e := unix.Splice(int(fd), nil, pipe.w, nil, int(pipeLimit-inPipe), unix.SPLICE_F_NONBLOCK|unix.SPLICE_F_MOVE)
				if e == unix.EINTR {
					continue
				}
				if e == unix.EAGAIN {
					if inPipe > 0 {
						return true
					}
					dropPipe(true)
					return false
				}
				if e != nil || n <= 0 {
					spliceErr, sawEOF = e, e == nil
					if inPipe == 0 {
						dropPipe(pipeClean)
					}
					return true
				}
				inPipe += int64(n)
				pipeClean = false
				if int64(n) < agentSpliceGreedyStopSize || inPipe >= pipeLimit {
					return true
				}
			}
			return true
		})
		if acquireFailed {
			return false, nil
		}
		if rawErr != nil {
			if errors.Is(rawErr, io.EOF) {
				return true, nil
			}
			return true, rawErr
		}
		if inPipe > 0 {
			pipeClean = false
			for rem := inPipe; rem > 0; {
				if isChannelClosed(done) {
					reportBytes(inPipe - rem)
					return true, nil
				}
				var written int64
				var werr error
				wRawErr := dstRaw.Write(func(fd uintptr) bool {
					for {
						n, e := unix.Splice(pipe.r, nil, int(fd), nil, int(rem), unix.SPLICE_F_NONBLOCK|unix.SPLICE_F_MOVE)
						if e == unix.EINTR {
							continue
						}
						if e == unix.EAGAIN {
							return false
						}
						written, werr = int64(n), e
						return true
					}
				})
				if written > 0 {
					rem -= written
				}
				if err := errors.Join(wRawErr, werr); err != nil || written == 0 {
					reportBytes(inPipe - rem)
					dropPipe(false)
					if wRawErr != nil {
						return true, wRawErr
					}
					if werr != nil {
						return true, werr
					}
					return true, io.ErrShortWrite
				}
			}
			pipeClean = true
			reportBytes(inPipe)
			touchLastActiveCoalesced(lastActive, &lastActiveUpdateNs)
			if (paced || (opts.hasPace != nil && opts.hasPace())) && opts.waitPace != nil {
				dropPipe(true)
				if perr := opts.waitPace(inPipe); perr != nil {
					return true, perr
				}
				touchLastActiveCoalesced(lastActive, &lastActiveUpdateNs)
			}
		}
		if spliceErr != nil {
			if isAgentSpliceUnsupported(spliceErr) {
				return false, nil
			}
			return true, spliceErr
		}
		if sawEOF || inPipe <= 0 {
			return true, nil
		}
	}
}
