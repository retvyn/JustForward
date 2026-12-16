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
	"os/exec"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

func configureSpeedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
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

type agentSplicePipe struct {
	r, w int
	cap  int
}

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
	ch := agentSplicePipePool[shard&(agentSplicePipeShards-1)].ch
	select {
	case p := <-ch:
		if p != nil && p.r >= 0 && p.w >= 0 {
			return p, nil
		}
		if p != nil {
			p.close()
		}
	default:
	}
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		agentSpliceActivePipes.Add(-1)
		return nil, err
	}
	pipeCap := agentSpliceDefaultPipeCap
	if sz, serr := unix.FcntlInt(uintptr(fds[1]), unix.F_SETPIPE_SZ, agentSpliceChunkSize); serr == nil && sz > 0 {
		pipeCap = sz
	} else if gsz, gerr := unix.FcntlInt(uintptr(fds[1]), unix.F_GETPIPE_SZ, 0); gerr == nil && gsz > 0 {
		pipeCap = gsz
	}
	if pipeCap > agentSpliceChunkSize {
		pipeCap = agentSpliceChunkSize
	}
	return &agentSplicePipe{r: fds[0], w: fds[1], cap: pipeCap}, nil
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
	ch := agentSplicePipePool[shard&(agentSplicePipeShards-1)].ch
	select {
	case ch <- p:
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
	srcRaw, err := src.SyscallConn()
	if err != nil {
		return false, nil
	}
	dstRaw, err := dst.SyscallConn()
	if err != nil {
		return false, nil
	}

	shardIdx := int(agentSpliceShardCursor.Add(1) & (agentSplicePipeShards - 1))
	var pipe *agentSplicePipe
	pipeClean := true
	var lastActiveUpdateNs int64
	defer func() {
		if pipe != nil {
			releaseAgentSplicePipe(shardIdx, pipe, pipeClean)
			pipe = nil
		}
	}()

	for {
		select {
		case <-done:
			return true, nil
		default:
		}
		paced := opts.hasPace != nil && opts.hasPace()
		var inPipe int64
		var spliceErr error
		sawEOF := false
		acquireFailed := false
		rawErr := srcRaw.Read(func(fd uintptr) bool {
			if pipe == nil {
				p, aerr := acquireAgentSplicePipe(shardIdx)
				if aerr != nil {
					acquireFailed = true
					return true
				}
				pipe = p
				pipeClean = true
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
					releaseAgentSplicePipe(shardIdx, pipe, true)
					pipe = nil
					return false
				}
				if e != nil {
					spliceErr = e
					if inPipe > 0 {
						return true
					}
					releaseAgentSplicePipe(shardIdx, pipe, pipeClean)
					pipe = nil
					return true
				}
				if n <= 0 {
					sawEOF = true
					if inPipe > 0 {
						return true
					}
					releaseAgentSplicePipe(shardIdx, pipe, pipeClean)
					pipe = nil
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
			if pipe != nil {
				releaseAgentSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			return false, nil
		}
		if rawErr != nil {
			if pipe != nil {
				releaseAgentSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			if errors.Is(rawErr, io.EOF) {
				return true, nil
			}
			return true, rawErr
		}
		if inPipe > 0 {
			pipeClean = false
			rem := inPipe
			for rem > 0 {
				select {
				case <-done:
					if delivered := inPipe - rem; delivered > 0 && opts.onBytes != nil {
						opts.onBytes(delivered)
					}
					return true, nil
				default:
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
				if wRawErr != nil {
					if delivered := inPipe - rem; delivered > 0 && opts.onBytes != nil {
						opts.onBytes(delivered)
					}
					releaseAgentSplicePipe(shardIdx, pipe, false)
					pipe = nil
					return true, wRawErr
				}
				if written > 0 {
					rem -= written
				}
				if werr != nil {
					if delivered := inPipe - rem; delivered > 0 && opts.onBytes != nil {
						opts.onBytes(delivered)
					}
					releaseAgentSplicePipe(shardIdx, pipe, false)
					pipe = nil
					return true, werr
				}
				if written == 0 {
					if delivered := inPipe - rem; delivered > 0 && opts.onBytes != nil {
						opts.onBytes(delivered)
					}
					releaseAgentSplicePipe(shardIdx, pipe, false)
					pipe = nil
					return true, io.ErrShortWrite
				}
			}
			pipeClean = true
			if opts.onBytes != nil {
				opts.onBytes(inPipe)
			}
			touchLastActiveCoalesced(lastActive, &lastActiveUpdateNs)
			if (paced || (opts.hasPace != nil && opts.hasPace())) && opts.waitPace != nil {
				if pipe != nil {
					releaseAgentSplicePipe(shardIdx, pipe, true)
					pipe = nil
				}
				if perr := opts.waitPace(inPipe); perr != nil {
					return true, perr
				}
				touchLastActiveCoalesced(lastActive, &lastActiveUpdateNs)
			}
		}
		if spliceErr != nil {
			if pipe != nil {
				releaseAgentSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			if isAgentSpliceUnsupported(spliceErr) {
				return false, nil
			}
			return true, spliceErr
		}
		if sawEOF || inPipe <= 0 {
			if pipe != nil {
				releaseAgentSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			return true, nil
		}
	}
}
