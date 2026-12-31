//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func requireLiveEBPF(t *testing.T, reason string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skipf("requires root/CAP_BPF/CAP_NET_ADMIN for %s", reason)
	}
	if capRes := probeJustForwardCapability(); !capRes.Supported {
		t.Skipf("host kernel/environment unsupported: %s", capRes.Reason)
	}
}

func setupIsolatedPinDir(t *testing.T, name string) string {
	t.Helper()
	pinDir := filepath.Join("/sys/fs/bpf", name)
	t.Setenv("JUSTFORWARD_BPF_PIN_PATH", pinDir)
	t.Cleanup(func() { stopJustForwardEBPFManager(false); _ = removeBPFPinnedMaps(pinDir) })
	return pinDir
}

func newTestEBPFMgr(pinDir string) *justforwardEBPFManager {
	return &justforwardEBPFManager{pinRoot: pinDir, attachedIfaces: map[int]string{}, xdpAttachedIfaces: map[int]string{}, explicitIfaces: map[string]bool{}, rules: map[int]*justforwardActiveRule{}}
}

func stopTestEBPFMgr(mgr *justforwardEBPFManager) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mgr.stopping.Store(true)
	if mgr.bgCancel != nil {
		mgr.bgCancel()
	}
	if mgr.stopCh != nil {
		close(mgr.stopCh)
		mgr.stopCh = nil
	}
	if mgr.coll != nil {
		mgr.coll.Close()
		mgr.coll = nil
	}
	mgr.loaded = false
	_ = removeBPFPinnedMaps(mgr.pinDir())
}

func applySpecInTestMgr(t *testing.T, mgr *justforwardEBPFManager, spec PortForwardSpec) error {
	var (
		backends    []jfBPFBackendVal
		addrs       []string
		routeIfaces []int
		err         error
	)
	if !isPureTCPSockmapSpec(spec) {
		backends, addrs, routeIfaces, err = mgr.resolveEndpointsForSpec(t.Context(), spec)
		if err != nil {
			return err
		}
	}
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if err := mgr.ensureLoadedLocked(); err != nil {
		return err
	}
	active := mgr.rules[spec.RuleID]
	if active == nil {
		active = &justforwardActiveRule{}
		mgr.rules[spec.RuleID] = active
	}
	active.spec = spec
	if err := mgr.writeRuleMapsLocked(active, backends, addrs, routeIfaces, false); err != nil {
		return err
	}
	mgr.syncLocalPortsBitmapLocked()
	mgr.syncActivePortsBitmapLocked()
	return nil
}

func bringUpLo() {
	if lo, err := netlink.LinkByName("lo"); err == nil {
		_ = netlink.LinkSetUp(lo)
	}
}

func configureNetNSIface(name string, cidrs, gateways []string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	for _, c := range cidrs {
		addr, err := netlink.ParseAddr(c)
		if err != nil {
			return err
		}
		if addr.IP.To4() == nil {
			addr.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrAdd(l, addr); err != nil {
			return err
		}
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return err
	}
	for _, gw := range gateways {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.ParseIP(gw)}); err != nil {
			return err
		}
	}
	return nil
}

func addVethAndMovePeer(localName, peerName string, peerNsFd int, localCIDRs []string) error {
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: localName}, PeerName: peerName}); err != nil {
		return err
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetNsFd(peer, peerNsFd); err != nil {
		return err
	}
	return configureNetNSIface(localName, localCIDRs, nil)
}

func startEchoServers(udpAddrs, tcpAddrs [][2]string) (func(), error) {
	var closers []io.Closer
	closeAll := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}
	for _, pair := range udpAddrs {
		pc, err := net.ListenPacket(pair[0], pair[1])
		if err != nil {
			closeAll()
			return nil, err
		}
		closers = append(closers, pc)
		go func(p net.PacketConn) {
			for buf := make([]byte, 65535); ; {
				n, ra, rerr := p.ReadFrom(buf)
				if rerr != nil {
					return
				}
				_, _ = p.WriteTo(buf[:n], ra)
			}
		}(pc)
	}
	for _, pair := range tcpAddrs {
		ln, err := net.Listen(pair[0], pair[1])
		if err != nil {
			closeAll()
			return nil, err
		}
		closers = append(closers, ln)
		go func(l net.Listener) {
			for {
				c, aerr := l.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(conn, conn) }(c)
			}
		}(ln)
	}
	return closeAll, nil
}

func pumpUDPEcho(network, addr string, packets [][]byte) error {
	uconn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer uconn.Close()
	rbuf := make([]byte, 2048)
	for i, pkt := range packets {
		_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := uconn.Write(pkt); err != nil {
			return err
		}
		if n, err := uconn.Read(rbuf); err != nil || !bytes.Equal(rbuf[:n], pkt) {
			return fmt.Errorf("%s echo %d mismatch: n=%d err=%v", network, i, n, err)
		}
	}
	return nil
}

func pumpTCPEchoStreams(nsFd int, network, addr string, streams int, payload []byte, timeout time.Duration) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	rec := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	for s := range streams {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if nsFd >= 0 {
				runtime.LockOSThread()
				if err := unix.Setns(nsFd, unix.CLONE_NEWNET); err != nil {
					rec(err)
					return
				}
			}
			conn, err := net.DialTimeout(network, addr, 3*time.Second)
			if err != nil {
				rec(err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(timeout))
			tc, wCh := conn.(*net.TCPConn), make(chan error, 1)
			go func() { _, we := tc.Write(payload); _ = tc.CloseWrite(); wCh <- we }()
			got, re := io.ReadAll(tc)
			if we := <-wCh; we != nil || re != nil || !bytes.Equal(got, payload) {
				rec(fmt.Errorf("TCP stream %d failed: wErr=%v rErr=%v len=%d", idx, we, re, len(got)))
			}
		}(s)
	}
	wg.Wait()
	return firstErr
}

func runInIsolatedNetNS(ready chan<- int, fn func() error, errCh chan<- error) {
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			ready <- -1
			errCh <- err
			return
		}
		f, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
		if err != nil {
			ready <- -1
			errCh <- err
			return
		}
		defer f.Close()
		ready <- int(f.Fd())
		errCh <- fn()
	}()
}

func testInternetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func testUDPv4Checksum(src, dst [4]byte, udp []byte) uint16 {
	buf := make([]byte, 12+len(udp))
	copy(buf[0:4], src[:])
	copy(buf[4:8], dst[:])
	buf[9] = 17
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(udp)))
	copy(buf[12:], udp)
	buf[18], buf[19] = 0, 0
	if c := testInternetChecksum(buf); c != 0 {
		return c
	}
	return 0xFFFF
}

func testUDPv6Checksum(src, dst [16]byte, udp []byte) uint16 {
	buf := make([]byte, 40+len(udp))
	copy(buf[0:16], src[:])
	copy(buf[16:32], dst[:])
	binary.BigEndian.PutUint32(buf[32:36], uint32(len(udp)))
	buf[39] = 17
	copy(buf[40:], udp)
	buf[46], buf[47] = 0, 0
	if c := testInternetChecksum(buf); c != 0 {
		return c
	}
	return 0xFFFF
}

func testEBPFMonotonicNowNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

func packMacsToU32(dmac, smac [6]byte) [3]uint32 {
	var raw [12]byte
	copy(raw[0:6], dmac[:])
	copy(raw[6:12], smac[:])
	return [3]uint32{binary.LittleEndian.Uint32(raw[0:4]), binary.LittleEndian.Uint32(raw[4:8]), binary.LittleEndian.Uint32(raw[8:12])}
}

func TestLinuxKernelJustForwardEBPFLiveLoadAndMultiBackend(t *testing.T) {
	requireLiveEBPF(t, "live kernel eBPF verification")
	setupIsolatedPinDir(t, "justforward_test_live")

	spec := PortForwardSpec{RuleID: 9001, Tool: "justforward", Protocol: "both", ListenPort: 29001, TargetHost: "10.200.0.10", TargetPort: 443, ExtraRemotes: []string{"10.200.0.11:443", "10.200.0.12:443"}, Balance: "round_robin", JustForwardTCPMode: "tc_l4"}
	tMust(t, applyJustForwardForward(spec))

	var rateState jfBPFRateState
	var ruleVal jfBPFRuleVal
	var portWord uint64
	rid, keyTCP, portWordIdx := uint32(9001), jfBPFRuleKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, ListenPort: htonsU16(29001)}, uint32(29001>>6)
	jfEBPFManager.mu.Lock()
	active := jfEBPFManager.rules[9001]
	rateLookupErr := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid, &rateState)
	ruleLookupErr := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&keyTCP, &ruleVal)
	portLookupErr := jfEBPFManager.coll.Maps["jf_active_ports_map"].Lookup(&portWordIdx, &portWord)
	hasXDP, epoch1 := jfEBPFManager.coll.Programs["jf_xdp_udp_ingress"] != nil, jfEBPFManager.statsEpoch
	var gen1, beCount uint32
	if active != nil {
		gen1, beCount = active.generation, active.backendCount
	}
	jfEBPFManager.mu.Unlock()
	tAssert(t, active != nil && beCount == 3 && rateLookupErr != nil && ruleLookupErr == nil && ruleVal.LBStrategy == jfBPFLBRoundRobin && ruleVal.BackendCount == 3 && ruleVal.Flags&jfBPFRuleFlagRateLimited == 0 && portLookupErr == nil && portWord&(1<<(29001&63)) != 0 && hasXDP, "initial 3-backend load")

	tMust(t, applyJustForwardForward(spec))
	jfEBPFManager.mu.Lock()
	gen2 := jfEBPFManager.rules[9001].generation
	jfEBPFManager.mu.Unlock()
	tAssert(t, gen2 == gen1, "idempotent re-apply bumped generation %d -> %d", gen1, gen2)

	specLimited := spec
	specLimited.RateLimitMbps = 200
	tMust(t, applyJustForwardForward(specLimited))
	jfEBPFManager.mu.Lock()
	rateErr := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid, &rateState)
	ruleErr := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&keyTCP, &ruleVal)
	jfEBPFManager.mu.Unlock()
	tAssert(t, rateErr == nil && ruleErr == nil && ruleVal.Flags&jfBPFRuleFlagRateLimited != 0 && rateState.BpsOut == 25_000_000 && rateState.BpsIn == 25_000_000, "200Mbps rate-limit")

	shPath, smPath, ready := justforwardSockmapPaths()
	_, statErr := os.Stat(shPath)
	tAssert(t, ready && shPath != "" && smPath != "" && statErr == nil, "sockmap pins")
	stopJustForwardEBPFManager(true)
	jfEBPFManager.mu.Lock()
	jfEBPFManager.stopping.Store(false)
	jfEBPFManager.mu.Unlock()
	tMust(t, applyJustForwardForward(specLimited))
	jfEBPFManager.mu.Lock()
	epoch2, shType := jfEBPFManager.statsEpoch, jfEBPFManager.coll.Maps["jf_sockhash_map"].Type()
	jfEBPFManager.mu.Unlock()
	tAssert(t, shType == ebpf.SockHash && epoch1 != "" && epoch1 == epoch2, "exec-upgrade reload")

	tAssert(t, justforwardNativeTrafficSnapshot([]localRuleState{{RuleID: 9001, Port: "29001", ForwardType: "justforward"}})["29001"].epoch != "", "traffic snapshot")
	removeJustForwardForwardForPort(9001, 29001, "both")
	jfEBPFManager.mu.Lock()
	_ = jfEBPFManager.coll.Maps["jf_active_ports_map"].Lookup(&portWordIdx, &portWord)
	jfEBPFManager.mu.Unlock()
	tAssert(t, portWord&(1<<(29001&63)) == 0, "port bit not cleared")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer ln.Close()
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	liveHost, livePortStr, _ := net.SplitHostPort(ln.Addr().String())
	livePort, _ := strconv.Atoi(livePortStr)
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9002, Tool: "justforward", Protocol: "tcp", ListenPort: 29002, TargetHost: liveHost, TargetPort: livePort, ExtraRemotes: []string{deadAddr}, Balance: "latency", JustForwardTCPMode: "tc_l4"}))
	jfEBPFManager.mu.Lock()
	gen9002Before := jfEBPFManager.rules[9002].generation
	jfEBPFManager.mu.Unlock()
	jfEBPFManager.probeMultiBackendHealth()
	jfEBPFManager.probeMultiBackendHealth()
	jfEBPFManager.mu.Lock()
	r9002 := jfEBPFManager.rules[9002]
	h0, h1, gen9002After, ewma0 := r9002.backends[0].Healthy, r9002.backends[1].Healthy, r9002.generation, r9002.ewmaRttUs[0]
	var rv9002 jfBPFRuleVal
	rk9002 := jfBPFRuleKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, ListenPort: htonsU16(29002)}
	rv9002Err := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&rk9002, &rv9002)
	jfEBPFManager.mu.Unlock()
	tAssert(t, h0 == 1 && h1 == 0 && gen9002After == gen9002Before && ewma0 > 0 && rv9002Err == nil && rv9002.LBStrategy == jfBPFLBLatency && rv9002.TotalWeight == 100, "health+latency probe h0=%d h1=%d gen %d->%d ewma0=%d tw=%d", h0, h1, gen9002Before, gen9002After, ewma0, rv9002.TotalWeight)
	removeJustForwardForwardForPort(9002, 29002, "tcp")

	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9003, Tool: "justforward", Protocol: "both", ListenPort: 29003, TargetHost: "198.51.100.30", TargetPort: 8388, JustForwardTCPMode: "sockmap", RateLimitMbps: 100}))
	prepareProtocolGuardPort(guardRule{RuleID: 9003, ListenPort: 29003, TargetIP: "198.51.100.30", TargetPort: 8388, BackendForwardType: "justforward", Protocol: "tcp", EngineMode: "justforward_sockmap", Policy: protocolPolicy{BlockHTTP: true}})
	udpKey, rid9003 := jfBPFRuleKey{Proto: jfBPFProtoUDP, Family: jfBPFAfInet, ListenPort: htonsU16(29003)}, uint32(9003)
	var udpVal jfBPFRuleVal
	var rateVal9003 jfBPFRateState
	jfEBPFManager.mu.Lock()
	r9003 := jfEBPFManager.rules[9003]
	udpErr := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&udpKey, &udpVal)
	rateErr9003 := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9003, &rateVal9003)
	jfEBPFManager.mu.Unlock()
	tAssert(t, r9003 != nil && udpErr == nil && udpVal.RuleID == 9003 && rateErr9003 == nil && rateVal9003.BpsOut != 0, "sockmap UDP/EDT preserved")
	removeJustForwardForwardForPort(9003, 29003, "tcp")
	jfEBPFManager.mu.Lock()
	udpErrAfter := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&udpKey, &udpVal)
	jfEBPFManager.mu.Unlock()
	tMust(t, udpErrAfter)
	removeJustForwardForwardForPort(9003, 29003, "both")
}

func TestLinuxKernelJustForwardXDPUdpFastPathAndTCNonMutation(t *testing.T) {
	requireLiveEBPF(t, "live kernel BPF_PROG_TEST_RUN verification")
	setupIsolatedPinDir(t, "justforward_test_xdp_run")
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9200, Tool: "justforward", Protocol: "udp", ListenPort: 29200, TargetHost: "10.200.9.20", TargetPort: 5300, JustForwardTCPMode: "tc_l4"}))

	jfEBPFManager.mu.Lock()
	xdpProg, tcIngress, tcEgress := jfEBPFManager.coll.Programs["jf_xdp_udp_ingress"], jfEBPFManager.coll.Programs["jf_tc_ingress"], jfEBPFManager.coll.Programs["jf_tc_egress"]
	fwdMap, revMap, devMap := jfEBPFManager.coll.Maps["jf_nat_fwd_map"], jfEBPFManager.coll.Maps["jf_nat_rev_map"], jfEBPFManager.coll.Maps["jf_tx_devmap"]
	jfEBPFManager.mu.Unlock()

	type testXDPMd struct {
		Data, DataEnd, DataMeta, IngressIfindex, RxQueueIndex, EgressIfindex uint32
	}
	nowNs, wantDmac, wantSmac := testEBPFMonotonicNowNs(), [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}, [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}
	clientV4, origDstV4, snatV4, backendV4 := netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("10.200.9.1"), netip.MustParseAddr("10.200.9.20")
	cIP, _, _ := addrToJFIP(clientV4)
	odIP, _, _ := addrToJFIP(origDstV4)
	sIP, _, _ := addrToJFIP(snatV4)
	bIP, _, _ := addrToJFIP(backendV4)

	fwdKey := jfBPFNatFwdKey{Proto: jfBPFProtoUDP, Family: jfBPFAfInet, SrcPort: htonsU16(41234), DstPort: htonsU16(29200), SrcIP: cIP, DstIP: odIP}
	fwdVal := jfBPFNatFwdVal{RuleID: 9200, Generation: 1, FibOutIfindex: 1, BackendPort: htonsU16(5300), SnatPort: htonsU16(56123), FibValid: 1, LastSeenNs: nowNs, FibTsNs: nowNs, RevTouchNs: nowNs, BackendIP: bIP, SnatIP: sIP, FibMacs: packMacsToU32(wantDmac, wantSmac)}
	tMust(t, fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny))

	payload := []byte("justforward-xdp-udp-v4-checksum-verify!")
	udpLen := 8 + len(payload)
	pktV4 := make([]byte, 14+20+udpLen)
	copy(pktV4[0:12], []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0xca, 0xfe, 0xba, 0xbe, 0x00, 0x02})
	binary.BigEndian.PutUint16(pktV4[12:14], 0x0800)
	pktV4[14], pktV4[22], pktV4[23] = 0x45, 64, 17
	binary.BigEndian.PutUint16(pktV4[16:18], uint16(20+udpLen))
	copy(pktV4[26:30], clientV4.AsSlice())
	copy(pktV4[30:34], origDstV4.AsSlice())
	binary.BigEndian.PutUint16(pktV4[24:26], testInternetChecksum(pktV4[14:34]))
	binary.BigEndian.PutUint16(pktV4[34:36], 41234)
	binary.BigEndian.PutUint16(pktV4[36:38], 29200)
	binary.BigEndian.PutUint16(pktV4[38:40], uint16(udpLen))
	copy(pktV4[42:], payload)
	binary.BigEndian.PutUint16(pktV4[40:42], testUDPv4Checksum(clientV4.As4(), origDstV4.As4(), pktV4[34:]))

	outV4, ctxIn := make([]byte, len(pktV4)+64), testXDPMd{DataEnd: uint32(len(pktV4)), IngressIfindex: 1}
	var ctxOut testXDPMd
	ret, err := xdpProg.Run(&ebpf.RunOptions{Data: pktV4, DataOut: outV4, Context: &ctxIn, ContextOut: &ctxOut})
	tAssert(t, err == nil && ret == 3, "XDP_TX ret=%d err=%v", ret, err)
	gotV4 := outV4[:len(pktV4)]
	tAssert(t, bytes.Equal(gotV4[0:6], wantDmac[:]) && bytes.Equal(gotV4[6:12], wantSmac[:]) && gotV4[22] == 63 && bytes.Equal(gotV4[26:30], snatV4.AsSlice()) && bytes.Equal(gotV4[30:34], backendV4.AsSlice()) && binary.BigEndian.Uint16(gotV4[34:36]) == 56123 && binary.BigEndian.Uint16(gotV4[36:38]) == 5300 && testInternetChecksum(gotV4[14:34]) == 0 && binary.BigEndian.Uint16(gotV4[40:42]) == testUDPv4Checksum(snatV4.As4(), backendV4.As4(), gotV4[34:]), "XDP IPv4 rewrite (ttl=%d)", gotV4[22])

	// Verify IPv4 TTL <= 1 returns XDP_PASS unmutated (loop freedom Theorem 3).
	pktV4TTL1 := append([]byte(nil), pktV4...)
	pktV4TTL1[22] = 1
	pktV4TTL1[24], pktV4TTL1[25] = 0, 0
	binary.BigEndian.PutUint16(pktV4TTL1[24:26], testInternetChecksum(pktV4TTL1[14:34]))
	outTTL1 := make([]byte, len(pktV4TTL1)+64)
	ret, err = xdpProg.Run(&ebpf.RunOptions{Data: pktV4TTL1, DataOut: outTTL1, Context: &ctxIn})
	tAssert(t, err == nil && ret == 2 && bytes.Equal(outTTL1[:len(pktV4TTL1)], pktV4TTL1), "XDP TTL=1 must XDP_PASS unmutated: ret=%d err=%v", ret, err)

	for _, tc := range [2]struct {
		rl       uint8
		outIfIdx uint32
	}{{1, 1}, {0, 9999}} {
		fwdVal.RateLimited, fwdVal.FibOutIfindex = tc.rl, tc.outIfIdx
		_ = fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny)
		out := make([]byte, len(pktV4)+64)
		ret, err = xdpProg.Run(&ebpf.RunOptions{Data: pktV4, DataOut: out, Context: &ctxIn})
		tAssert(t, err == nil && ret == 2 && bytes.Equal(out[:len(pktV4)], pktV4), "expected unmutated XDP_PASS: ret=%d err=%v", ret, err)
	}
	if devMap != nil {
		if ifaces, ifErr := net.Interfaces(); ifErr == nil {
			for _, ifc := range ifaces {
				if ifc.Index > 1 {
					targetIdx := uint32(ifc.Index)
					if err := devMap.Update(&targetIdx, &targetIdx, ebpf.UpdateAny); err == nil {
						fwdVal.RateLimited, fwdVal.FibOutIfindex = 0, targetIdx
						_ = fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny)
						ret, err = xdpProg.Run(&ebpf.RunOptions{Data: pktV4, DataOut: make([]byte, len(pktV4)+64), Context: &ctxIn})
						_ = devMap.Delete(&targetIdx)
						tAssert(t, err == nil && ret == 4, "XDP_REDIRECT ret=%d err=%v", ret, err)
						break
					}
				}
			}
		}
	}

	clientV6, origDstV6, snatV6, backendV6 := netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:2::1"), netip.MustParseAddr("fd00:10::1"), netip.MustParseAddr("fd00:10::20")
	c6, _, _ := addrToJFIP(clientV6)
	od6, _, _ := addrToJFIP(origDstV6)
	s6, _, _ := addrToJFIP(snatV6)
	b6, _, _ := addrToJFIP(backendV6)
	revKey6 := jfBPFNatRevKey{Proto: jfBPFProtoUDP, Family: jfBPFAfInet6, BackendPort: htonsU16(5300), SnatPort: htonsU16(56123), BackendIP: b6, SnatIP: s6}
	revVal6 := jfBPFNatRevVal{RuleID: 9200, IngressIfindex: 1, FibOutIfindex: 1, ClientPort: htonsU16(41234), OrigDstPort: htonsU16(29200), FibValid: 1, Generation: 1, LastSeenNs: nowNs, FibTsNs: nowNs, ClientIP: c6, OrigDstIP: od6, FibMacs: packMacsToU32(wantDmac, wantSmac)}
	tMust(t, revMap.Update(&revKey6, &revVal6, ebpf.UpdateAny))
	payload6 := []byte("justforward-xdp-udp-v6-reverse-fast-path!")
	udpLen6 := 8 + len(payload6)
	pktV6 := make([]byte, 14+40+udpLen6)
	binary.BigEndian.PutUint16(pktV6[12:14], 0x86DD)
	pktV6[14], pktV6[20], pktV6[21] = 0x60, 17, 64
	binary.BigEndian.PutUint16(pktV6[18:20], uint16(udpLen6))
	copy(pktV6[22:38], backendV6.AsSlice())
	copy(pktV6[38:54], snatV6.AsSlice())
	binary.BigEndian.PutUint16(pktV6[54:56], 5300)
	binary.BigEndian.PutUint16(pktV6[56:58], 56123)
	binary.BigEndian.PutUint16(pktV6[58:60], uint16(udpLen6))
	copy(pktV6[62:], payload6)
	binary.BigEndian.PutUint16(pktV6[60:62], testUDPv6Checksum(backendV6.As16(), snatV6.As16(), pktV6[54:]))

	outV6, ctxIn6 := make([]byte, len(pktV6)+64), testXDPMd{DataEnd: uint32(len(pktV6)), IngressIfindex: 1}
	ret, err = xdpProg.Run(&ebpf.RunOptions{Data: pktV6, DataOut: outV6, Context: &ctxIn6})
	tAssert(t, err == nil && ret == 3, "XDP_TX v6 ret=%d err=%v", ret, err)
	gotV6 := outV6[:len(pktV6)]
	tAssert(t, gotV6[21] == 63 && bytes.Equal(gotV6[22:38], origDstV6.AsSlice()) && bytes.Equal(gotV6[38:54], clientV6.AsSlice()) && binary.BigEndian.Uint16(gotV6[54:56]) == 29200 && binary.BigEndian.Uint16(gotV6[56:58]) == 41234 && binary.BigEndian.Uint16(gotV6[60:62]) == testUDPv6Checksum(origDstV6.As16(), clientV6.As16(), gotV6[54:]), "XDP IPv6 rewrite (hl=%d)", gotV6[21])

	fwdVal.FibValid, fwdVal.RateLimited = 0, 0
	fwdVal.BackendIP, _, _ = addrToJFIP(netip.MustParseAddr("240.0.0.99"))
	_ = fwdMap.Update(&fwdKey, &fwdVal, ebpf.UpdateAny)
	outTC := make([]byte, len(pktV4)+64)
	ret, err = tcIngress.Run(&ebpf.RunOptions{Data: pktV4, DataOut: outTC})
	tAssert(t, err == nil && ret == 0 && bytes.Equal(outTC[:len(pktV4)], pktV4), "TC ingress mutated on FIB fallback")
	// Verify SYN-only TCP admission guard: stray TCP ACK (no SYN) to an active tc_l4 rule
	// returns TC_ACT_OK and MUST NOT allocate a zombie entry in jf_nat_fwd_map.
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9201, Tool: "justforward", Protocol: "tcp", ListenPort: 29201, TargetHost: "10.200.9.20", TargetPort: 5301, JustForwardTCPMode: "tc_l4"}))
	pktAck := make([]byte, 14+20+20)
	binary.BigEndian.PutUint16(pktAck[12:14], 0x0800)
	pktAck[14], pktAck[22], pktAck[23] = 0x45, 64, 6
	binary.BigEndian.PutUint16(pktAck[16:18], 40)
	copy(pktAck[26:30], clientV4.AsSlice())
	copy(pktAck[30:34], origDstV4.AsSlice())
	binary.BigEndian.PutUint16(pktAck[24:26], testInternetChecksum(pktAck[14:34]))
	binary.BigEndian.PutUint16(pktAck[34:36], 45555)
	binary.BigEndian.PutUint16(pktAck[36:38], 29201)
	pktAck[46], pktAck[47] = 0x50, 0x10 // data offset=5, ACK only (SYN=0)
	ret, err = tcIngress.Run(&ebpf.RunOptions{Data: pktAck})
	var zombieFwd jfBPFNatFwdVal
	zombieKey := jfBPFNatFwdKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, SrcPort: htonsU16(45555), DstPort: htonsU16(29201), SrcIP: cIP, DstIP: odIP}
	zombieErr := fwdMap.Lookup(&zombieKey, &zombieFwd)
	tAssert(t, err == nil && ret == 0 && zombieErr != nil, "stray TCP ACK must not pollute jf_nat_fwd_map (ret=%d err=%v lookupErr=%v)", ret, err, zombieErr)
	removeJustForwardForwardForPort(9201, 29201, "tcp")

	ret, err = tcEgress.Run(&ebpf.RunOptions{Data: pktV4})
	tAssert(t, err == nil && ret == 0, "TC egress unmarked ret=%d err=%v", ret, err)
}

func TestLinuxKernelJustForwardTCFullNATLivePacketPlane(t *testing.T) {
	requireLiveEBPF(t, "live netns packet-plane verification")
	clientNSReady, clientStart, clientErrCh := make(chan int, 1), make(chan int, 1), make(chan error, 1)
	backendNSReady, backendStart, backendReady, backendStop, backendErrCh := make(chan int, 1), make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan error, 1)
	frontNSReady, frontDone := make(chan int, 1), make(chan error, 1)

	runInIsolatedNetNS(clientNSReady, func() error {
		myNsFd := <-clientStart
		bringUpLo()
		if err := configureNetNSIface("c_eth0", []string{"10.211.0.2/24", "fd00:211::2/64"}, []string{"10.211.0.1", "fd00:211::1"}); err != nil {
			return err
		}
		udpPkts := make([][]byte, 50)
		for i := range udpPkts {
			udpPkts[i] = fmt.Appendf(nil, "jf-live-udp-%03d-payload", i)
		}
		if err := pumpUDPEcho("udp4", "10.211.0.1:29300", udpPkts); err != nil {
			return err
		}
		payload128K := make([]byte, 128*1024)
		for i := range payload128K {
			payload128K[i] = byte((i*31 + 7) & 0xFF)
		}
		if err := pumpTCPEchoStreams(myNsFd, "tcp4", "10.211.0.1:29300", 4, payload128K, 8*time.Second); err != nil {
			return err
		}
		udp6Pkts := make([][]byte, 10)
		for i := range udp6Pkts {
			udp6Pkts[i] = fmt.Appendf(nil, "jf-live-udpv6-%02d", i)
		}
		if err := pumpUDPEcho("udp6", "[fd00:211::1]:29301", udp6Pkts); err != nil {
			return err
		}
		return pumpTCPEchoStreams(myNsFd, "tcp6", "[fd00:211::1]:29301", 1, payload128K[:64*1024], 8*time.Second)
	}, clientErrCh)

	runInIsolatedNetNS(backendNSReady, func() error {
		<-backendStart
		bringUpLo()
		if err := configureNetNSIface("b_eth0", []string{"10.212.0.2/24", "fd00:212::2/64"}, []string{"10.212.0.1", "fd00:212::1"}); err != nil {
			return err
		}
		closeSrv, err := startEchoServers([][2]string{{"udp4", "10.212.0.2:9300"}, {"udp6", "[fd00:212::2]:9301"}}, [][2]string{{"tcp4", "10.212.0.2:9300"}, {"tcp6", "[fd00:212::2]:9301"}})
		if err != nil {
			return err
		}
		defer closeSrv()
		close(backendReady)
		<-backendStop
		return nil
	}, backendErrCh)

	clientNsFd, backendNsFd := <-clientNSReady, <-backendNSReady
	tAssert(t, clientNsFd >= 0 && backendNsFd >= 0, "create netns failed")
	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_live_pkt")
	t.Setenv("JUSTFORWARD_BPF_PIN_PATH", pinDir)

	runInIsolatedNetNS(frontNSReady, func() error {
		defer func() { stopJustForwardEBPFManager(false); _ = removeBPFPinnedMaps(pinDir) }()
		bringUpLo()
		if err := addVethAndMovePeer("eth_in", "c_eth0", clientNsFd, []string{"10.211.0.1/24", "fd00:211::1/64"}); err != nil {
			return err
		}
		if err := addVethAndMovePeer("eth_ix", "b_eth0", backendNsFd, []string{"10.212.0.1/24", "fd00:212::1/64"}); err != nil {
			return err
		}
		close(backendStart)
		<-backendReady
		if err := applyJustForwardForward(PortForwardSpec{RuleID: 9300, Tool: "justforward", Protocol: "both", ListenPort: 29300, TargetHost: "10.212.0.2", TargetPort: 9300, JustForwardTCPMode: "tc_l4"}); err != nil {
			return err
		}
		if err := applyJustForwardForward(PortForwardSpec{RuleID: 9301, Tool: "justforward", Protocol: "both", ListenPort: 29301, TargetHost: "fd00:212::2", TargetPort: 9301, JustForwardTCPMode: "tc_l4", RateLimitMbps: 100}); err != nil {
			return err
		}
		clientStart <- clientNsFd
		err := <-clientErrCh
		close(backendStop)
		if err != nil {
			return err
		}
		jfEBPFManager.mu.Lock()
		var fwdC, revC int
		var fk jfBPFNatFwdKey
		var fv jfBPFNatFwdVal
		for it := jfEBPFManager.coll.Maps["jf_nat_fwd_map"].Iterate(); it.Next(&fk, &fv); {
			if fv.RuleID == 9300 && fv.FibValid == 1 && fv.FibOutIfindex != 0 && (fv.FibMacs[0]|fv.FibMacs[1]|fv.FibMacs[2]) != 0 {
				fwdC++
			}
		}
		var rk jfBPFNatRevKey
		var rv jfBPFNatRevVal
		for it := jfEBPFManager.coll.Maps["jf_nat_rev_map"].Iterate(); it.Next(&rk, &rv); {
			if rv.RuleID == 9300 && rv.FibValid == 1 && rv.FibOutIfindex != 0 && (rv.FibMacs[0]|rv.FibMacs[1]|rv.FibMacs[2]) != 0 {
				revC++
			}
		}
		jfEBPFManager.mu.Unlock()
		if fwdC == 0 || revC == 0 {
			return fmt.Errorf("expected FIB+MAC hits: fwd=%d rev=%d", fwdC, revC)
		}
		snaps := justforwardNativeTrafficSnapshot([]localRuleState{{RuleID: 9300, Port: "29300", ForwardType: "justforward"}, {RuleID: 9301, Port: "29301", ForwardType: "justforward"}})
		if s, s6 := snaps["29300"], snaps["29301"]; s.counters.In < 512*1024 || s.counters.Out < 512*1024 || s6.counters.In < 64*1024 || s6.counters.Out < 64*1024 {
			return fmt.Errorf("accounting mismatch: v4=%+v v6=%+v", s, s6)
		}
		return nil
	}, frontDone)

	tAssert(t, <-frontNSReady >= 0, "front netns failed")
	tMust(t, <-frontDone)
	tMust(t, <-backendErrCh)
}

func TestLinuxKernelJustForwardTwoHopTunnelLivePacketPlane(t *testing.T) {
	requireLiveEBPF(t, "live 2-hop netns verification")
	clientNSReady, clientStart, clientErrCh := make(chan int, 1), make(chan int, 1), make(chan error, 1)
	exitNSReady, exitStart, exitReady, exitStop, exitErrCh := make(chan int, 1), make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan error, 1)
	landingNSReady, landingStart, landingReady, landingStop, landingErrCh := make(chan int, 1), make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan error, 1)
	entryNSReady, entryDone := make(chan int, 1), make(chan error, 1)

	runInIsolatedNetNS(landingNSReady, func() error {
		<-landingStart
		bringUpLo()
		if err := configureNetNSIface("l_eth0", []string{"10.232.0.2/24"}, []string{"10.232.0.1"}); err != nil {
			return err
		}
		closeSrv, err := startEchoServers([][2]string{{"udp4", "10.232.0.2:8388"}}, [][2]string{{"tcp4", "10.232.0.2:8388"}})
		if err != nil {
			return err
		}
		defer closeSrv()
		close(landingReady)
		<-landingStop
		return nil
	}, landingErrCh)

	runInIsolatedNetNS(clientNSReady, func() error {
		myNsFd := <-clientStart
		bringUpLo()
		if err := configureNetNSIface("c2_eth0", []string{"10.230.0.2/24"}, []string{"10.230.0.1"}); err != nil {
			return err
		}
		payload, state := make([]byte, 128*1024), uint32(0x9e3779b9)
		for i := range payload {
			state ^= state << 13
			state ^= state >> 17
			state ^= state << 5
			payload[i] = byte(state)
		}
		udpPkts := make([][]byte, 50)
		for i := range udpPkts {
			udpPkts[i] = payload[i*16 : i*16+256]
		}
		if err := pumpUDPEcho("udp4", "10.230.0.1:28388", udpPkts); err != nil {
			return err
		}
		return pumpTCPEchoStreams(myNsFd, "tcp4", "10.230.0.1:28388", 4, payload, 10*time.Second)
	}, clientErrCh)

	landingNsFd, clientNsFd := <-landingNSReady, <-clientNSReady
	tAssert(t, landingNsFd >= 0 && clientNsFd >= 0, "landing/client netns")

	runInIsolatedNetNS(exitNSReady, func() error {
		<-exitStart
		exitReadyClosed := false
		defer func() {
			if !exitReadyClosed {
				close(exitReady)
			}
		}()
		exitMgr := newTestEBPFMgr(filepath.Join("/sys/fs/bpf", "justforward_test_2hop_exit"))
		defer stopTestEBPFMgr(exitMgr)
		bringUpLo()
		if err := configureNetNSIface("x_in", []string{"10.231.0.2/24"}, nil); err != nil {
			return err
		}
		if err := addVethAndMovePeer("x_out", "l_eth0", landingNsFd, []string{"10.232.0.1/24"}); err != nil {
			return err
		}
		close(landingStart)
		<-landingReady
		if err := applySpecInTestMgr(t, exitMgr, PortForwardSpec{RuleID: jfExitRuleIDBit | 9400, Tool: "justforward", Protocol: "both", ListenPort: 38388, TargetHost: "10.232.0.2", TargetPort: 8388, JustForwardTCPMode: "tc_l4"}); err != nil {
			close(landingStop)
			return err
		}
		exitReadyClosed = true
		close(exitReady)
		<-exitStop
		return nil
	}, exitErrCh)

	exitNsFd := <-exitNSReady
	tAssert(t, exitNsFd >= 0, "exit netns")

	runInIsolatedNetNS(entryNSReady, func() error {
		entryMgr := newTestEBPFMgr(filepath.Join("/sys/fs/bpf", "justforward_test_2hop_entry"))
		defer stopTestEBPFMgr(entryMgr)
		bringUpLo()
		if err := addVethAndMovePeer("e_in", "c2_eth0", clientNsFd, []string{"10.230.0.1/24"}); err != nil {
			return err
		}
		if err := addVethAndMovePeer("e_out", "x_in", exitNsFd, []string{"10.231.0.1/24"}); err != nil {
			return err
		}
		close(exitStart)
		<-exitReady
		if err := applySpecInTestMgr(t, entryMgr, PortForwardSpec{RuleID: 9400, Tool: "justforward", Protocol: "both", ListenPort: 28388, TargetHost: "10.231.0.2", TargetPort: 38388, JustForwardTCPMode: "tc_l4"}); err != nil {
			close(exitStop)
			close(landingStop)
			return err
		}
		clientStart <- clientNsFd
		err := <-clientErrCh
		close(exitStop)
		close(landingStop)
		return err
	}, entryDone)

	tAssert(t, <-entryNSReady >= 0, "entry netns")
	tMust(t, <-entryDone)
	tMust(t, <-exitErrCh)
	tMust(t, <-landingErrCh)
}

func TestLinuxKernelJustForwardStaleXDPDetachOnUpgrade(t *testing.T) {
	requireLiveEBPF(t, "live XDP detach verification")
	t.Setenv("JUSTFORWARD_ENABLE_XDP", "")
	nsReady, nsDone := make(chan int, 1), make(chan error, 1)
	runInIsolatedNetNS(nsReady, func() error {
		mgr := newTestEBPFMgr(filepath.Join("/sys/fs/bpf", "justforward_test_xdp_upgrade"))
		defer stopTestEBPFMgr(mgr)
		bringUpLo()
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth_upg0"}}); err != nil {
			return err
		}
		l, err := netlink.LinkByName("eth_upg0")
		if err != nil {
			return err
		}
		_ = netlink.LinkSetUp(l)
		mgr.mu.Lock()
		if err := mgr.ensureLoadedLocked(); err != nil {
			mgr.mu.Unlock()
			return err
		}
		xdpProg := mgr.coll.Programs["jf_xdp_udp_ingress"]
		if xdpProg == nil {
			mgr.mu.Unlock()
			return fmt.Errorf("missing jf_xdp_udp_ingress")
		}
		if err := netlink.LinkSetXdpFdWithFlags(l, xdpProg.FD(), 0); err != nil {
			mgr.mu.Unlock()
			return err
		}
		lBefore, err := netlink.LinkByName("eth_upg0")
		if err != nil || lBefore.Attrs().Xdp == nil || !lBefore.Attrs().Xdp.Attached {
			mgr.mu.Unlock()
			return fmt.Errorf("expected XDP attached")
		}
		mgr.attachInterfaceXDPLocked(lBefore)
		mgr.mu.Unlock()
		lAfter, err := netlink.LinkByName("eth_upg0")
		if err == nil && lAfter.Attrs().Xdp != nil && lAfter.Attrs().Xdp.Attached {
			return fmt.Errorf("stale XDP remained attached (progId=%d)", lAfter.Attrs().Xdp.ProgId)
		}
		return err
	}, nsDone)
	tAssert(t, <-nsReady >= 0, "netns")
	tMust(t, <-nsDone)
}

func TestLinuxKernelJustForwardDualNICPacketPlaneHelper(t *testing.T) {
	if os.Getenv("JF_NETNS_LIVE_DAEMON") != "1" {
		t.Skip("set JF_NETNS_LIVE_DAEMON=1 inside a dual-NIC netns to run live packet traversal")
	}
	readyFile, stopFile, statsFile := os.Getenv("JF_NETNS_READY_FILE"), os.Getenv("JF_NETNS_STOP_FILE"), os.Getenv("JF_NETNS_STATS_FILE")
	setupIsolatedPinDir(t, "justforward_netns_live")
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9100, Tool: "justforward", Protocol: "both", ListenPort: 29100, TargetHost: "10.202.0.2", TargetPort: 9100, ExtraRemotes: []string{"10.202.0.3:9100"}, Balance: "round_robin", JustForwardTCPMode: "tc_l4"}))
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte("ready\n"), 0644)
	}
	for range 600 {
		if stopFile != "" {
			if _, err := os.Stat(stopFile); err == nil {
				break
			}
		}
		select {
		case <-jfEBPFManager.stopCh:
			return
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	if statsFile != "" {
		if s, ok := justforwardNativeTrafficSnapshot([]localRuleState{{RuleID: 9100, Port: "29100", ForwardType: "justforward"}})["29100"]; ok {
			_ = os.WriteFile(statsFile, fmt.Appendf(nil, "in=%d out=%d\n", s.counters.In, s.counters.Out), 0644)
		}
	}
}

func TestLinuxKernelJustForwardWeightedLBSelectiveFailoverAndZeroDropRehydrate(t *testing.T) {
	requireLiveEBPF(t, "live weighted LB, selective failover, and exec-upgrade rehydration verification")

	// 1. Verify BPF verifier instruction counts for all 5 programs via LogLevelStats.
	spec, err := loadJustForwardCollectionSpec(runtime.GOARCH)
	tMust(t, err)
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats},
	})
	tMust(t, err)
	for name, prog := range coll.Programs {
		t.Logf("verifier stats %s: %s", name, bytes.TrimSpace([]byte(prog.VerifierLog)))
	}
	coll.Close()

	// 2. Live netns packet plane: 2 backends (B0, B1) with 3:1 weighted RR, selective failover,
	//    stale jf_nat_rev_map eviction, SYN-only TCP admission guard, and zero-drop exec-upgrade rehydration.
	clientNSReady, clientStart, clientPhase2, clientDone := make(chan int, 1), make(chan struct{}), make(chan struct{}), make(chan error, 1)
	b0Ready, b1Ready, bStop, bErrCh := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan error, 1)
	b0Kill := make(chan struct{})
	b1Kill := make(chan struct{})
	backendNSReady := make(chan int, 1)
	frontNSReady, frontDone := make(chan int, 1), make(chan error, 1)

	startTaggedServer := func(addr string, tag []byte, killCh <-chan struct{}) (func(), error) {
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			return nil, err
		}
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		closeBoth := func() {
			_ = ln.Close()
			_ = pc.Close()
		}
		go func() {
			<-killCh
			closeBoth()
		}()
		go func() {
			for buf := make([]byte, 2048); ; {
				n, ra, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				_, _ = pc.WriteTo(append(append([]byte(nil), tag...), buf[:n]...), ra)
			}
		}()
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 256)
					for {
						n, rerr := conn.Read(buf)
						if n > 0 {
							_, _ = conn.Write(append(append([]byte(nil), tag...), buf[:n]...))
						}
						if rerr != nil {
							return
						}
					}
				}(c)
			}
		}()
		return closeBoth, nil
	}

	runInIsolatedNetNS(backendNSReady, func() error {
		<-b0Ready
		bringUpLo()
		if err := configureNetNSIface("bw_eth0", []string{"10.222.0.2/24", "10.222.0.3/24"}, []string{"10.222.0.1"}); err != nil {
			return err
		}
		c0, err := startTaggedServer("10.222.0.2:9500", []byte("b0:"), b0Kill)
		if err != nil {
			return err
		}
		defer c0()
		c1, err := startTaggedServer("10.222.0.3:9500", []byte("b1:"), b1Kill)
		if err != nil {
			return err
		}
		defer c1()
		close(b1Ready)
		<-bStop
		return nil
	}, bErrCh)

	runInIsolatedNetNS(clientNSReady, func() error {
		<-clientStart
		bringUpLo()
		if err := configureNetNSIface("cw_eth0", []string{"10.221.0.2/24"}, []string{"10.221.0.1"}); err != nil {
			return err
		}
		// Weighted 3:1 TCP distribution across 24 fresh flows.
		c0, c1 := 0, 0
		var liveOnB0, liveOnB1 net.Conn
		defer func() {
			if liveOnB0 != nil {
				_ = liveOnB0.Close()
			}
			if liveOnB1 != nil {
				_ = liveOnB1.Close()
			}
		}()
		for i := range 24 {
			conn, err := net.DialTimeout("tcp4", "10.221.0.1:29500", 2*time.Second)
			if err != nil {
				return fmt.Errorf("weighted dial %d: %w", i, err)
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write([]byte("hi")); err != nil {
				_ = conn.Close()
				return err
			}
			buf := make([]byte, 16)
			n, err := conn.Read(buf)
			if err != nil {
				_ = conn.Close()
				return err
			}
			got := buf[:n]
			if bytes.Equal(got, []byte("b0:hi")) {
				c0++
				if liveOnB0 == nil {
					liveOnB0 = conn
					continue
				}
			} else if bytes.Equal(got, []byte("b1:hi")) {
				c1++
				if liveOnB1 == nil {
					liveOnB1 = conn
					continue
				}
			} else {
				_ = conn.Close()
				return fmt.Errorf("unexpected tag %q", got)
			}
			_ = conn.Close()
		}
		if !(c0 > c1 && c1 >= 4 && c0+c1 == 24) {
			return fmt.Errorf("expected ~3:1 weighted split, got b0=%d b1=%d", c0, c1)
		}
		if liveOnB0 == nil || liveOnB1 == nil {
			return fmt.Errorf("failed to capture live streams on both backends")
		}

		// Signal frontNS to kill B1 and run 2 health probes (zero-drop selective failover).
		close(clientPhase2)
		<-clientStart // wait for frontNS to mark B1 unhealthy and complete rehydration test

		// Live stream on healthy B0 MUST stay 100% unbroken across B1 failure AND exec-upgrade rehydration!
		_ = liveOnB0.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := liveOnB0.Write([]byte("ok")); err != nil {
			return fmt.Errorf("healthy B0 stream write broke after B1 failover/rehydrate: %w", err)
		}
		buf := make([]byte, 16)
		n, err := liveOnB0.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], []byte("b0:ok")) {
			return fmt.Errorf("healthy B0 stream read broke after B1 failover/rehydrate: n=%d err=%v got=%q", n, err, buf[:n])
		}

		// Trigger dead-backend selective eviction on liveOnB1 (must fail fast via host RST, NOT hang 600s).
		_ = liveOnB1.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = liveOnB1.Write([]byte("dead"))
		_, _ = liveOnB1.Read(buf)

		// All new connections MUST route 100% to healthy B0.
		for i := range 8 {
			conn, err := net.DialTimeout("tcp4", "10.221.0.1:29500", 2*time.Second)
			if err != nil {
				return fmt.Errorf("post-failover dial %d: %w", i, err)
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.Write([]byte("up"))
			n, err := conn.Read(buf)
			_ = conn.Close()
			if err != nil || !bytes.Equal(buf[:n], []byte("b0:up")) {
				return fmt.Errorf("post-failover flow %d routed wrong: n=%d err=%v got=%q", i, n, err, buf[:n])
			}
		}
		return nil
	}, clientDone)

	backendNsFd, clientNsFd := <-backendNSReady, <-clientNSReady
	tAssert(t, backendNsFd >= 0 && clientNsFd >= 0, "netns creation failed")
	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_weighted_failover")

	runInIsolatedNetNS(frontNSReady, func() error {
		mgr := newTestEBPFMgr(pinDir)
		var mgr2 *justforwardEBPFManager
		defer func() {
			if mgr2 != nil {
				stopTestEBPFMgr(mgr2)
			} else {
				stopTestEBPFMgr(mgr)
			}
			_ = removeBPFPinnedMaps(pinDir)
		}()
		bringUpLo()
		if err := addVethAndMovePeer("fw_in", "cw_eth0", clientNsFd, []string{"10.221.0.1/24"}); err != nil {
			return err
		}
		if err := addVethAndMovePeer("fw_out", "bw_eth0", backendNsFd, []string{"10.222.0.1/24"}); err != nil {
			return err
		}
		close(b0Ready)
		<-b1Ready

		ruleSpec := PortForwardSpec{
			RuleID: 9500, Tool: "justforward", Protocol: "both", ListenPort: 29500,
			TargetHost: "10.222.0.2", TargetPort: 9500,
			ExtraRemotes:       []string{"10.222.0.3:9500"},
			Balance:            "round_robin: 3, 1",
			JustForwardTCPMode: "tc_l4",
		}
		if err := applySpecInTestMgr(t, mgr, ruleSpec); err != nil {
			return err
		}
		mgr.mu.Lock()
		genBefore := mgr.rules[9500].generation
		mgr.mu.Unlock()

		// Phase 1: run 24 weighted connections and capture live streams on B0 and B1.
		clientStart <- struct{}{}
		<-clientPhase2

		// Kill B1 and apply in-place unhealthy state via syncRuleBackendsAndTotalsLocked (ZERO generation bump!).
		// (Note: probeMultiBackendHealth itself is verified in TestLinuxKernelJustForwardEBPFLiveLoadAndMultiBackend
		// because its worker goroutines dial in the process netns rather than this unshared frontNS.)
		close(b1Kill)
		mgr.mu.Lock()
		active9500 := mgr.rules[9500]
		active9500.backends[1].Healthy = 0
		mgr.syncRuleBackendsAndTotalsLocked(active9500, mgr.coll.Maps["jf_backends_map"], mgr.coll.Maps["jf_rules_map"])
		h0, h1, genAfterFail := active9500.backends[0].Healthy, active9500.backends[1].Healthy, active9500.generation
		var b1Pinned jfBPFBackendVal
		slot1 := active9500.backendStart + 1
		_ = mgr.coll.Maps["jf_backends_map"].Lookup(&slot1, &b1Pinned)
		mgr.mu.Unlock()
		if h0 != 1 || h1 != 0 || b1Pinned.Healthy != 0 || b1Pinned.Weight != 0 || genAfterFail != genBefore {
			return fmt.Errorf("selective failover violated: h0=%d h1=%d pinned=%+v gen %d->%d", h0, h1, b1Pinned, genBefore, genAfterFail)
		}

		// Simulate zero-drop exec-upgrade: close mgr (keeping pinned maps!) and start a brand-new cold mgr2!
		mgr.mu.Lock()
		mgr.stopping.Store(true)
		if mgr.bgCancel != nil {
			mgr.bgCancel()
		}
		if mgr.stopCh != nil {
			close(mgr.stopCh)
		}
		if mgr.coll != nil {
			mgr.coll.Close()
			mgr.coll = nil
		}
		mgr.loaded = false
		mgr.mu.Unlock()

		mgr2 = newTestEBPFMgr(pinDir)
		// Apply same ruleSpec via mgr2: rehydratePinnedRulesLocked MUST preserve generation without drop!
		backends, addrs, routeIfaces, err := mgr2.resolveEndpointsForSpec(t.Context(), ruleSpec)
		if err != nil {
			return err
		}
		mgr2.mu.Lock()
		if err := mgr2.ensureLoadedLocked(); err != nil {
			mgr2.mu.Unlock()
			return err
		}
		active2 := mgr2.rules[9500]
		if active2 == nil || active2.lastAppliedSpec.ListenPort != 29500 || len(active2.resolvedAddrs) != 2 {
			mgr2.mu.Unlock()
			return fmt.Errorf("rehydration failed: active=%+v", active2)
		}
		active2.spec = ruleSpec
		if err := mgr2.writeRuleMapsLocked(active2, backends, addrs, routeIfaces, false); err != nil {
			mgr2.mu.Unlock()
			return err
		}
		genAfterRehydrate := active2.generation
		h1AfterRehydrate := active2.backends[1].Healthy
		mgr2.mu.Unlock()
		if genAfterRehydrate != genBefore || h1AfterRehydrate != 0 {
			return fmt.Errorf("exec-upgrade rehydrate broke zero-drop: gen %d->%d h1=%d", genBefore, genAfterRehydrate, h1AfterRehydrate)
		}

		// Phase 2: resume client to confirm healthy B0 stream survived BOTH B1 failover AND exec-upgrade,
		// and dead-backend liveOnB1 evicted BOTH jf_nat_fwd_map and jf_nat_rev_map entries!
		clientStart <- struct{}{}
		err = <-clientDone
		if err == nil {
			b1IP, _, _ := addrToJFIP(netip.MustParseAddr("10.222.0.3"))
			mgr2.mu.Lock()
			var activeB1Rev, activeB1Fwd int
			var rk jfBPFNatRevKey
			var rv jfBPFNatRevVal
			for it := mgr2.coll.Maps["jf_nat_rev_map"].Iterate(); it.Next(&rk, &rv); {
				if rv.RuleID == 9500 && rk.BackendIP == b1IP && rv.TCPState == 2 { // ESTABLISHED
					activeB1Rev++
				}
			}
			var fk jfBPFNatFwdKey
			var fv jfBPFNatFwdVal
			for it := mgr2.coll.Maps["jf_nat_fwd_map"].Iterate(); it.Next(&fk, &fv); {
				if fv.RuleID == 9500 && fv.BackendIP == b1IP && fv.TCPState == 2 { // ESTABLISHED
					activeB1Fwd++
				}
			}
			mgr2.mu.Unlock()
			if activeB1Fwd != 0 || activeB1Rev != 0 {
				err = fmt.Errorf("expected dead B1 ESTABLISHED fwd/rev evicted, found fwd=%d rev=%d", activeB1Fwd, activeB1Rev)
			}
		}
		close(b0Kill)
		close(bStop)
		return err
	}, frontDone)

	tAssert(t, <-frontNSReady >= 0, "front netns failed")
	tMust(t, <-frontDone)
	tMust(t, <-bErrCh)
}

func TestLinuxKernelJustForwardCleanupProbeDedupAndRehydrationMode(t *testing.T) {
	requireLiveEBPF(t, "live map cleanup, probe deduplication, and rehydration protocol reconstruction")
	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_r2_cleanup_rehydrate")
	_ = removeBPFPinnedMaps(pinDir)
	mgr := newTestEBPFMgr(pinDir)
	t.Cleanup(func() {
		if mgr != nil {
			stopTestEBPFMgr(mgr)
		}
		_ = removeBPFPinnedMaps(pinDir)
	})

	// 1. Delete cleanup: deleteJustForwardRuleLocked MUST zero jf_backends_map slots and delete
	//    jf_rate_map, jf_rule_gen_map, jf_lb_rr_map, and jf_stats_map entries.
	delSpec := PortForwardSpec{
		RuleID: 9600, Tool: "justforward", Protocol: "both", ListenPort: 29600,
		TargetHost: "198.51.100.10", TargetPort: 443,
		ExtraRemotes: []string{"198.51.100.11:443", "198.51.100.12:443"},
		Balance:      "round_robin", JustForwardTCPMode: "tc_l4", RateLimitMbps: 100,
	}
	tMust(t, applySpecInTestMgr(t, mgr, delSpec))
	rid9600 := uint32(9600)
	perCPUInit := make([]jfBPFRuleStats, max(ebpf.MustPossibleCPU(), 1))
	perCPUInit[0] = jfBPFRuleStats{RxBytes: 1234, TxBytes: 5678, RxPackets: 10, TxPackets: 20}
	var rrVal uint32 = 7
	var rrErr, statsErr, rateErr, genErr error
	allZero := true
	func() {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		slotStart := mgr.rules[9600].backendStart
		tMust(t, mgr.coll.Maps["jf_lb_rr_map"].Update(&rid9600, &rrVal, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_stats_map"].Update(&rid9600, perCPUInit, ebpf.UpdateAny))
		mgr.deleteJustForwardRuleLocked(9600, mgr.rules[9600], "both")
		var gotRR, gotGen uint32
		var gotRate jfBPFRateState
		gotStats := make([]jfBPFRuleStats, max(ebpf.MustPossibleCPU(), 1))
		rrErr = mgr.coll.Maps["jf_lb_rr_map"].Lookup(&rid9600, &gotRR)
		statsErr = mgr.coll.Maps["jf_stats_map"].Lookup(&rid9600, &gotStats)
		rateErr = mgr.coll.Maps["jf_rate_map"].Lookup(&rid9600, &gotRate)
		genErr = mgr.coll.Maps["jf_rule_gen_map"].Lookup(&rid9600, &gotGen)
		for i := uint32(0); i < jfBPFMaxBackendsPerRule; i++ {
			s := slotStart + i
			var bv jfBPFBackendVal
			if err := mgr.coll.Maps["jf_backends_map"].Lookup(&s, &bv); err != nil || bv != (jfBPFBackendVal{}) {
				allZero = false
				break
			}
		}
	}()
	tAssert(t, errors.Is(rrErr, ebpf.ErrKeyNotExist), "jf_lb_rr_map leaked: %v", rrErr)
	tAssert(t, errors.Is(statsErr, ebpf.ErrKeyNotExist), "jf_stats_map leaked: %v", statsErr)
	tAssert(t, errors.Is(rateErr, ebpf.ErrKeyNotExist), "jf_rate_map leaked: %v", rateErr)
	tAssert(t, errors.Is(genErr, ebpf.ErrKeyNotExist), "jf_rule_gen_map leaked: %v", genErr)
	tAssert(t, allZero, "cleared jf_backends_map slots were not zeroed")

	// 2. Probe deduplication: 3 rules sharing [ln1, ln2] must emit exactly 1 TCP dial per unique ip:port,
	//    and a 4th UDP-only rule sharing [ln1, deadAddr] must be skipped completely.
	startCountLn := func() (net.Listener, *atomic.Int64) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		tMust(t, err)
		var accepts atomic.Int64
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepts.Add(1)
				_ = c.Close()
			}
		}()
		t.Cleanup(func() { _ = ln.Close() })
		return ln, &accepts
	}
	ln1, acc1 := startCountLn()
	ln2, acc2 := startCountLn()
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	h1, p1s, _ := net.SplitHostPort(ln1.Addr().String())
	p1, _ := strconv.Atoi(p1s)
	for i, rid := range []int{9601, 9602, 9603} {
		tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
			RuleID: rid, Tool: "justforward", Protocol: "tcp", ListenPort: 29601 + i,
			TargetHost: h1, TargetPort: p1, ExtraRemotes: []string{ln2.Addr().String()},
			Balance: "latency", JustForwardTCPMode: "tc_l4",
		}))
	}
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9604, Tool: "justforward", Protocol: "udp", ListenPort: 29604,
		TargetHost: h1, TargetPort: p1, ExtraRemotes: []string{deadAddr},
		Balance: "ip_hash", JustForwardTCPMode: "tc_l4",
	}))
	mgr.probeMultiBackendHealth()
	// Give listener goroutines a brief moment to record Accept() after client Close().
	for dl := time.Now().Add(300 * time.Millisecond); time.Now().Before(dl) && (acc1.Load() < 1 || acc2.Load() < 1); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	tAssert(t, acc1.Load() == 1 && acc2.Load() == 1, "expected 1 probe per unique addr across 3 rules, got acc1=%d acc2=%d", acc1.Load(), acc2.Load())
	mgr.mu.Lock()
	for _, rid := range []int{9601, 9602, 9603} {
		r := mgr.rules[rid]
		tAssert(t, r != nil && r.ewmaRttUs[0] > 0 && r.ewmaRttUs[1] > 0, "rule %d missed deduplicated probe result", rid)
	}
	rUdp := mgr.rules[9604]
	tAssert(t, rUdp != nil && rUdp.backends[1].Healthy == 1 && rUdp.failCounts[1] == 0, "UDP-only rule should not be TCP probed")
	mgr.mu.Unlock()

	// 3. Partial protocol delete on both+sockmap, pure TCP sockmap slot hygiene, and mode switch tc_l4 -> tcp+sockmap.
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9607, Tool: "justforward", Protocol: "both", ListenPort: 29607,
		TargetHost: "198.51.100.22", TargetPort: 443, Balance: "round_robin", JustForwardTCPMode: "sockmap", RateLimitMbps: 80,
	}))
	rid9607 := uint32(9607)
	func() {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		r7 := mgr.rules[9607]
		tAssert(t, r7 != nil && r7.hasBackendSlot && len(r7.ruleKeys) == 1, "both+sockmap 9607 setup")
		slot7 := r7.backendStart
		tMust(t, mgr.coll.Maps["jf_lb_rr_map"].Update(&rid9607, &rrVal, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_stats_map"].Update(&rid9607, perCPUInit, ebpf.UpdateAny))
		// Removing ONLY udp from both+sockmap MUST preserve TCP sockmap rule, jf_rate_map, and jf_stats_map
		// while releasing unused jf_backends_map slots, jf_rule_gen_map, and jf_lb_rr_map.
		mgr.deleteJustForwardRuleLocked(9607, r7, "udp")
		r7After := mgr.rules[9607]
		tAssert(t, r7After != nil && r7After.spec.Protocol == "tcp" && !r7After.hasBackendSlot && len(r7After.ruleKeys) == 0, "both+sockmap partial udp delete: %+v", r7After)
		var gotRR, gotGen uint32
		var gotRate jfBPFRateState
		gotStats := make([]jfBPFRuleStats, max(ebpf.MustPossibleCPU(), 1))
		tAssert(t, errors.Is(mgr.coll.Maps["jf_rule_gen_map"].Lookup(&rid9607, &gotGen), ebpf.ErrKeyNotExist), "gen not freed on udp->tcp sockmap")
		tAssert(t, errors.Is(mgr.coll.Maps["jf_lb_rr_map"].Lookup(&rid9607, &gotRR), ebpf.ErrKeyNotExist), "rr not freed on udp->tcp sockmap")
		tAssert(t, mgr.coll.Maps["jf_rate_map"].Lookup(&rid9607, &gotRate) == nil && gotRate.BpsOut == 80*125_000, "jf_rate_map destroyed on partial udp delete")
		tAssert(t, mgr.coll.Maps["jf_stats_map"].Lookup(&rid9607, &gotStats) == nil, "jf_stats_map destroyed on partial udp delete")
		var bv jfBPFBackendVal
		tAssert(t, mgr.coll.Maps["jf_backends_map"].Lookup(&slot7, &bv) == nil && bv == (jfBPFBackendVal{}), "backend slot not zeroed on partial udp delete")
		// Repeated udp delete on now-tcp-only sockmap rule MUST be a no-op!
		mgr.deleteJustForwardRuleLocked(9607, r7After, "udp")
		tAssert(t, mgr.rules[9607] != nil && mgr.coll.Maps["jf_rate_map"].Lookup(&rid9607, &gotRate) == nil, "redundant udp delete destroyed tcp sockmap rule")
		// Final tcp delete cleans up everything.
		mgr.deleteJustForwardRuleLocked(9607, mgr.rules[9607], "tcp")
		tAssert(t, mgr.rules[9607] == nil && errors.Is(mgr.coll.Maps["jf_rate_map"].Lookup(&rid9607, &gotRate), ebpf.ErrKeyNotExist) && errors.Is(mgr.coll.Maps["jf_stats_map"].Lookup(&rid9607, &gotStats), ebpf.ErrKeyNotExist), "final tcp delete leaked sockmap rule")
	}()

	// Pure TCP sockmap rule MUST NOT allocate backend slots or jf_rule_gen_map, and switching tc_l4 -> tcp+sockmap frees them.
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9608, Tool: "justforward", Protocol: "tcp", ListenPort: 29608,
		TargetHost: "198.51.100.23", TargetPort: 443, JustForwardTCPMode: "sockmap", RateLimitMbps: 50,
	}))
	rid9608 := uint32(9608)
	func() {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		r8 := mgr.rules[9608]
		var gotGen uint32
		var gotRate jfBPFRateState
		tAssert(t, r8 != nil && !r8.hasBackendSlot && len(r8.ruleKeys) == 0, "pure tcp sockmap allocated backend slot: %+v", r8)
		tAssert(t, errors.Is(mgr.coll.Maps["jf_rule_gen_map"].Lookup(&rid9608, &gotGen), ebpf.ErrKeyNotExist), "pure tcp sockmap wrote jf_rule_gen_map")
		tAssert(t, mgr.coll.Maps["jf_rate_map"].Lookup(&rid9608, &gotRate) == nil && gotRate.BpsOut == 50*125_000, "pure tcp sockmap missing jf_rate_map")
	}()
	// Switch 9608 to tc_l4 (allocates slot + gen) then back to tcp+sockmap (must free slot + gen + rr, keep rate).
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9608, Tool: "justforward", Protocol: "tcp", ListenPort: 29608,
		TargetHost: "198.51.100.23", TargetPort: 443, JustForwardTCPMode: "tc_l4", RateLimitMbps: 50,
	}))
	var slot8 uint32
	func() {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		tAssert(t, mgr.rules[9608].hasBackendSlot, "tc_l4 missing backend slot")
		slot8 = mgr.rules[9608].backendStart
		tMust(t, mgr.coll.Maps["jf_lb_rr_map"].Update(&rid9608, &rrVal, ebpf.UpdateAny))
	}()
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9608, Tool: "justforward", Protocol: "tcp", ListenPort: 29608,
		TargetHost: "198.51.100.23", TargetPort: 443, JustForwardTCPMode: "sockmap", RateLimitMbps: 50,
	}))
	func() {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		var gotRR, gotGen uint32
		var gotRate jfBPFRateState
		var bv jfBPFBackendVal
		tAssert(t, !mgr.rules[9608].hasBackendSlot && len(mgr.rules[9608].ruleKeys) == 0, "tc_l4->sockmap did not release slot")
		tAssert(t, errors.Is(mgr.coll.Maps["jf_rule_gen_map"].Lookup(&rid9608, &gotGen), ebpf.ErrKeyNotExist) && errors.Is(mgr.coll.Maps["jf_lb_rr_map"].Lookup(&rid9608, &gotRR), ebpf.ErrKeyNotExist), "tc_l4->sockmap leaked gen/rr")
		tAssert(t, mgr.coll.Maps["jf_backends_map"].Lookup(&slot8, &bv) == nil && bv == (jfBPFBackendVal{}), "tc_l4->sockmap did not zero backend slot")
		tAssert(t, mgr.coll.Maps["jf_rate_map"].Lookup(&rid9608, &gotRate) == nil && gotRate.BpsOut == 50*125_000, "tc_l4->sockmap lost jf_rate_map")
		mgr.deleteJustForwardRuleLocked(9608, mgr.rules[9608], "both")
	}()

	// 4. Rehydration: reconstruct Protocol/JustForwardTCPMode/Balance/RateLimit + firewall ports
	//    (including both+sockmap with ZERO active sockets via jfBPFRuleFlagTCPSockmap, and partial tcp
	//    delete clearing jfBPFRuleFlagTCPSockmap), and prune stale jf_rule_gen_map / jf_lb_rr_map /
	//    jf_rate_map / jf_stats_map entries while keeping live rules & live sockmap entries.
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9605, Tool: "justforward", Protocol: "both", ListenPort: 29605,
		TargetHost: "198.51.100.20", TargetPort: 443, Balance: "round_robin", JustForwardTCPMode: "tc_l4",
	}))
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9606, Tool: "justforward", Protocol: "both", ListenPort: 29606,
		TargetHost: "198.51.100.21", TargetPort: 443, Balance: "fallback", JustForwardTCPMode: "sockmap", RateLimitMbps: 120,
	}))
	tMust(t, applySpecInTestMgr(t, mgr, PortForwardSpec{
		RuleID: 9609, Tool: "justforward", Protocol: "both", ListenPort: 29609,
		TargetHost: "198.51.100.24", TargetPort: 443, Balance: "fallback", JustForwardTCPMode: "sockmap",
	}))
	staleRid, liveSockOnlyRid, liveTcpRid, rid9606 := uint32(99999), uint32(88888), uint32(9601), uint32(9606)
	sockCookie88888 := uint64(0x1111_2222_3333_8888)
	rateInit := jfBPFRateState{BpsOut: 10_000_000, BpsIn: 10_000_000, HorizonNs: jfBPFDefaultEDTHorizonNS}
	func() {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		// Remove tcp from 9609 (both+sockmap -> udp) and ensure jfBPFRuleFlagTCPSockmap is cleared.
		mgr.deleteJustForwardRuleLocked(9609, mgr.rules[9609], "tcp")
		// Leave 9606 with ZERO entries in jf_sock_meta_map to prove zero-socket exec-upgrade preserves both+sockmap!
		tMust(t, mgr.coll.Maps["jf_rule_gen_map"].Update(&staleRid, &rrVal, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_lb_rr_map"].Update(&staleRid, &rrVal, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_rate_map"].Update(&staleRid, &rateInit, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_rate_map"].Update(&liveSockOnlyRid, &rateInit, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_stats_map"].Update(&staleRid, perCPUInit, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_stats_map"].Update(&liveTcpRid, perCPUInit, ebpf.UpdateAny))
		tMust(t, mgr.coll.Maps["jf_stats_map"].Update(&liveSockOnlyRid, perCPUInit, ebpf.UpdateAny))
		meta88888 := jfBPFSockMeta{PeerKey: 2, RuleID: liveSockOnlyRid, Direction: 0}
		tMust(t, mgr.coll.Maps["jf_sock_meta_map"].Update(&sockCookie88888, &meta88888, ebpf.UpdateAny))
		// Preserve pinned maps (simulate exec-upgrade restart).
		mgr.stopping.Store(true)
		if mgr.bgCancel != nil {
			mgr.bgCancel()
		}
		if mgr.stopCh != nil {
			close(mgr.stopCh)
			mgr.stopCh = nil
		}
		mgr.coll.Close()
		mgr.coll = nil
		mgr.loaded = false
	}()
	mgr = nil

	mgr2 := newTestEBPFMgr(pinDir)
	t.Cleanup(func() { stopTestEBPFMgr(mgr2) })
	var r601, r604, r605, r606, r609 *justforwardActiveRule
	var fwPorts []hostFirewallPortSpec
	var staleGenErr, staleRRErr, staleRateErr, staleStatsErr, liveStatsErr, sockStatsErr, liveRateErr, sockRateErr error
	func() {
		mgr2.mu.Lock()
		defer mgr2.mu.Unlock()
		tMust(t, mgr2.ensureLoadedLocked())
		r601 = mgr2.rules[9601]
		r604 = mgr2.rules[9604]
		r605 = mgr2.rules[9605]
		r606 = mgr2.rules[9606]
		r609 = mgr2.rules[9609]
		fwPorts = mgr2.firewallPortsLocked()
		var gotRR, gotGen uint32
		var gotRate jfBPFRateState
		gotStats := make([]jfBPFRuleStats, max(ebpf.MustPossibleCPU(), 1))
		staleGenErr = mgr2.coll.Maps["jf_rule_gen_map"].Lookup(&staleRid, &gotGen)
		staleRRErr = mgr2.coll.Maps["jf_lb_rr_map"].Lookup(&staleRid, &gotRR)
		staleRateErr = mgr2.coll.Maps["jf_rate_map"].Lookup(&staleRid, &gotRate)
		staleStatsErr = mgr2.coll.Maps["jf_stats_map"].Lookup(&staleRid, &gotStats)
		liveStatsErr = mgr2.coll.Maps["jf_stats_map"].Lookup(&liveTcpRid, &gotStats)
		sockStatsErr = mgr2.coll.Maps["jf_stats_map"].Lookup(&liveSockOnlyRid, &gotStats)
		liveRateErr = mgr2.coll.Maps["jf_rate_map"].Lookup(&rid9606, &gotRate)
		sockRateErr = mgr2.coll.Maps["jf_rate_map"].Lookup(&liveSockOnlyRid, &gotRate)
	}()

	tAssert(t, r601 != nil && r601.spec.Protocol == "tcp" && r601.spec.JustForwardTCPMode == "tc_l4" && r601.spec.Balance == "latency", "rehydrate 9601: %+v", r601)
	tAssert(t, r604 != nil && r604.spec.Protocol == "udp" && r604.spec.JustForwardTCPMode == "sockmap" && r604.spec.Balance == "ip_hash", "rehydrate 9604: %+v", r604)
	tAssert(t, r605 != nil && r605.spec.Protocol == "both" && r605.spec.JustForwardTCPMode == "tc_l4" && r605.spec.Balance == "round_robin", "rehydrate 9605: %+v", r605)
	tAssert(t, r606 != nil && r606.spec.Protocol == "both" && r606.spec.JustForwardTCPMode == "sockmap" && r606.hasRateEntry && r606.spec.RateLimitMbps == 120, "rehydrate 9606 (zero-socket both+sockmap): %+v", r606)
	tAssert(t, r609 != nil && r609.spec.Protocol == "udp" && r609.spec.JustForwardTCPMode == "sockmap", "rehydrate 9609 (after partial tcp delete): %+v", r609)
	tAssert(t, slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "udp", Port: 29604}) && !slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "tcp", Port: 29604}), "UDP-only firewall ports: %+v", fwPorts)
	tAssert(t, slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "tcp", Port: 29605}) && slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "udp", Port: 29605}), "both tc_l4 firewall ports: %+v", fwPorts)
	tAssert(t, slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "tcp", Port: 29606}) && slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "udp", Port: 29606}), "zero-socket both sockmap firewall ports: %+v", fwPorts)
	tAssert(t, slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "udp", Port: 29609}) && !slices.Contains(fwPorts, hostFirewallPortSpec{Proto: "tcp", Port: 29609}), "partial-tcp-deleted 9609 firewall ports: %+v", fwPorts)
	tAssert(t, errors.Is(staleGenErr, ebpf.ErrKeyNotExist) && errors.Is(staleRRErr, ebpf.ErrKeyNotExist) && errors.Is(staleRateErr, ebpf.ErrKeyNotExist) && errors.Is(staleStatsErr, ebpf.ErrKeyNotExist), "stale entries not pruned: gen=%v rr=%v rate=%v stats=%v", staleGenErr, staleRRErr, staleRateErr, staleStatsErr)
	tAssert(t, liveStatsErr == nil && sockStatsErr == nil && liveRateErr == nil && sockRateErr == nil, "live entries unexpectedly pruned: tcpStats=%v sockStats=%v liveRate=%v sockRate=%v", liveStatsErr, sockStatsErr, liveRateErr, sockRateErr)
}

func TestLinuxKernelJustForwardRustDataplaneSockmapLive(t *testing.T) {
	requireLiveEBPF(t, "live Rust dataplane justforward_sockmap SOCKHASH promotion & teardown")
	dpBin := os.Getenv("JUSTFORWARD_TEST_DATAPLANE_BIN")
	if dpBin == "" {
		t.Skip("set JUSTFORWARD_TEST_DATAPLANE_BIN to a compiled Linux justforward-dataplane binary to run live SOCKHASH test")
	}
	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_rust_sockmap_live")
	_ = removeBPFPinnedMaps(pinDir)
	mgr := newTestEBPFMgr(pinDir)
	t.Cleanup(func() {
		stopTestEBPFMgr(mgr)
		_ = removeBPFPinnedMaps(pinDir)
	})
	var shPath, smPath string
	func() {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		tMust(t, mgr.ensureLoadedLocked())
		shPath, smPath = mgr.sockhashMapPath(), mgr.sockMetaMapPath()
	}()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	listenPort := pickFreePort(t, "tcp")

	dp := &rustDataplaneClient{
		binaryPath:  dpBin,
		pending:     map[uint64]chan rustDataplaneMessage{},
		activeRules: map[string]guardRule{},
	}
	dp.enabled.Store(true)
	t.Cleanup(func() { dp.stop() })

	const ruleID = 9701
	rule := guardRule{
		RuleID:          ruleID,
		ListenPort:      listenPort,
		BindAddress:     "127.0.0.1",
		TargetIP:        "127.0.0.1",
		TargetPort:      echoPort,
		Protocol:        "tcp",
		EngineMode:      "justforward_sockmap",
		SockhashMapPath: shPath,
		SockMetaMapPath: smPath,
		Policy:          protocolPolicy{BlockHTTP: true},
	}
	ack, _, err := dp.call("apply", []guardRule{rule}, true)
	tMust(t, err)
	tAssert(t, ack.OK && ack.Error == "", "rust dataplane apply failed: %+v", ack)

	countMetaForRule := func(rid uint32) int {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		var k uint64
		var v jfBPFSockMeta
		cnt := 0
		for it := mgr.coll.Maps["jf_sock_meta_map"].Iterate(); it.Next(&k, &v); {
			if v.RuleID == rid {
				cnt++
			}
		}
		return cnt
	}
	readRuleStats := func(rid uint32) (uint64, uint64) {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		perCPU := make([]jfBPFRuleStats, max(ebpf.MustPossibleCPU(), 1))
		if mgr.coll.Maps["jf_stats_map"].Lookup(&rid, &perCPU) != nil {
			return 0, 0
		}
		var rx, tx uint64
		for i := range perCPU {
			rx += perCPU[i].RxBytes
			tx += perCPU[i].TxBytes
		}
		return rx, tx
	}

	// 1. Verify DPI blocks HTTP BEFORE sockmap promotion.
	httpConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), 2*time.Second)
	tMust(t, err)
	_ = httpConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = httpConn.Write([]byte("GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n"))
	gotHTTP, _ := io.ReadAll(httpConn)
	_ = httpConn.Close()
	tAssert(t, len(gotHTTP) == 0, "expected HTTP DPI block before sockmap promotion, got %q", gotHTTP)

	// 2. Open non-HTTP binary TCP flow -> passes DPI -> promoted into kernel BPF SOCKHASH!
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), 2*time.Second)
	tMust(t, err)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	first := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	_, err = conn.Write(first)
	tMust(t, err)
	buf := make([]byte, len(first))
	_, err = io.ReadFull(conn, buf)
	tMust(t, err)
	tAssert(t, bytes.Equal(buf, first), "first binary echo mismatch")

	// Wait for sockmap promotion (2 cookies registered in jf_sock_meta_map for ruleID).
	promoted := false
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		if countMetaForRule(ruleID) == 2 {
			promoted = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tAssert(t, promoted, "expected 2 socket cookies promoted in jf_sock_meta_map, got %d", countMetaForRule(ruleID))

	// 3. Pump 64 KiB through promoted SOCKHASH -> must echo cleanly AND increment kernel jf_stats_map!
	payload := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, 16*1024)
	wDone := make(chan error, 1)
	go func() {
		_, we := conn.Write(payload)
		wDone <- we
	}()
	echoed := make([]byte, len(payload))
	_, err = io.ReadFull(conn, echoed)
	tMust(t, err)
	tMust(t, <-wDone)
	tAssert(t, bytes.Equal(echoed, payload), "SOCKHASH zero-copy payload mismatch")

	rxBytes, txBytes := readRuleStats(ruleID)
	tAssert(t, rxBytes >= uint64(len(payload)) && txBytes >= uint64(len(payload)), "expected kernel jf_sockmap_verdict stats >= %d, got rx=%d tx=%d", len(payload), rxBytes, txBytes)

	// 4. Close client connection -> Rust epoll_proxy MUST unregister both cookies cleanly.
	_ = conn.Close()
	cleaned := false
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		if countMetaForRule(ruleID) == 0 {
			cleaned = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tAssert(t, cleaned, "expected jf_sock_meta_map cookies cleaned on teardown, remaining=%d", countMetaForRule(ruleID))

	// 4b. Rapid multi-burst stress across sockmap promotion boundary (reproduces the exact 78-byte
	//     second-burst race during register_pair; must never drop bytes or spin EPOLLIN/EAGAIN).
	burst1 := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 96) // 384 bytes
	burst2 := bytes.Repeat([]byte{0x78}, 78)                   // 78 bytes
	for i := range 32 {
		c, derr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), 2*time.Second)
		tMust(t, derr)
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = c.Write(burst1)
		tMust(t, err)
		if i%2 == 0 {
			time.Sleep(time.Duration(i%4) * 200 * time.Microsecond)
		}
		_, err = c.Write(burst2)
		tMust(t, err)
		got := make([]byte, len(burst1)+len(burst2))
		_, err = io.ReadFull(c, got)
		tMust(t, err)
		tAssert(t, bytes.Equal(got[:len(burst1)], burst1) && bytes.Equal(got[len(burst1):], burst2), "burst %d echo mismatch", i)
		_ = c.Close()
	}
	cleanedBurst := false
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		if countMetaForRule(ruleID) == 0 {
			cleanedBurst = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tAssert(t, cleanedBurst, "expected jf_sock_meta_map empty after burst stress, remaining=%d", countMetaForRule(ruleID))

	// 5. Verify userspace UDP forwarding with MarkValue set on a justforward_sockmap rule (SO_MARK + live UDP echo).
	udpEcho, err := net.ListenPacket("udp4", "127.0.0.1:0")
	tMust(t, err)
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, ra, rerr := udpEcho.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpEcho.WriteTo(append([]byte("jf-udp:"), buf[:n]...), ra)
		}
	}()
	udpListenPort := pickFreePort(t, "udp")
	udpRule := guardRule{
		RuleID:          ruleID + 1,
		ListenPort:      udpListenPort,
		BindAddress:     "127.0.0.1",
		TargetIP:        "127.0.0.1",
		TargetPort:      udpEcho.LocalAddr().(*net.UDPAddr).Port,
		Protocol:        "udp",
		EngineMode:      "justforward_sockmap",
		MarkValue:       justforwardRuleMark(ruleID + 1),
		InterfaceName:   "lo",
		SockhashMapPath: shPath,
		SockMetaMapPath: smPath,
	}
	ackUDP, _, err := dp.call("apply", []guardRule{rule, udpRule}, true)
	tMust(t, err)
	tAssert(t, ackUDP.OK && ackUDP.Error == "", "rust dataplane UDP apply failed: %+v", ackUDP)
	uCli, err := net.DialTimeout("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(udpListenPort)), 2*time.Second)
	tMust(t, err)
	defer uCli.Close()
	_ = uCli.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = uCli.Write([]byte("ping-marked"))
	tMust(t, err)
	uBuf := make([]byte, 64)
	un, err := uCli.Read(uBuf)
	tMust(t, err)
	tAssert(t, string(uBuf[:un]) == "jf-udp:ping-marked", "marked UDP echo mismatch: %q", string(uBuf[:un]))
}

func TestLinuxKernelJustForwardPureTCPSockmapNoDNSAndDDNSSkip(t *testing.T) {
	requireLiveEBPF(t, "pure-TCP sockmap DNS bypass and refreshDDNSBackends skip verification")
	setupIsolatedPinDir(t, "justforward_test_r3_sockmap_nodns")

	// 1. Pure-TCP sockmap rule with an unresolvable hostname MUST apply jf_rate_map cleanly without DNS failure.
	const unresolvableHost = "nonexistent-r3-test.justforward.invalid"
	sockmapSpec := PortForwardSpec{
		RuleID:             9801,
		Tool:               "justforward",
		Protocol:           "tcp",
		ListenPort:         29801,
		TargetHost:         unresolvableHost,
		TargetPort:         443,
		JustForwardTCPMode: "sockmap",
		RateLimitMbps:      80,
	}
	tMust(t, applyJustForwardForward(sockmapSpec))

	rid9801 := uint32(9801)
	var rateVal jfBPFRateState
	var genVal uint32
	jfEBPFManager.mu.Lock()
	r801 := jfEBPFManager.rules[9801]
	rateErr := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9801, &rateVal)
	genErr := jfEBPFManager.coll.Maps["jf_rule_gen_map"].Lookup(&rid9801, &genVal)
	jfEBPFManager.mu.Unlock()
	tAssert(t, r801 != nil && !r801.hasBackendSlot && len(r801.ruleKeys) == 0, "pure-TCP sockmap unexpected slot/keys: %+v", r801)
	tAssert(t, rateErr == nil && rateVal.BpsOut == 80*125_000 && rateVal.BpsIn == 80*125_000, "pure-TCP sockmap jf_rate_map mismatch: err=%v val=%+v", rateErr, rateVal)
	tAssert(t, errors.Is(genErr, ebpf.ErrKeyNotExist), "pure-TCP sockmap must not write jf_rule_gen_map: err=%v", genErr)

	// Updating target host or rate limit on pure-TCP sockmap with unresolvable hostname MUST continue succeeding.
	sockmapSpec.TargetHost = "other-unresolvable-r3.justforward.invalid"
	sockmapSpec.RateLimitMbps = 160
	tMust(t, applyJustForwardForward(sockmapSpec))
	jfEBPFManager.mu.Lock()
	rateErr2 := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9801, &rateVal)
	hostAfter := jfEBPFManager.rules[9801].spec.TargetHost
	jfEBPFManager.mu.Unlock()
	tAssert(t, rateErr2 == nil && rateVal.BpsOut == 160*125_000 && hostAfter == "other-unresolvable-r3.justforward.invalid", "pure-TCP sockmap update failed: err=%v val=%+v host=%s", rateErr2, rateVal, hostAfter)

	// Removing rate limit deletes jf_rate_map cleanly.
	sockmapSpec.RateLimitMbps = 0
	tMust(t, applyJustForwardForward(sockmapSpec))
	jfEBPFManager.mu.Lock()
	rateDelErr := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9801, &rateVal)
	jfEBPFManager.mu.Unlock()
	tAssert(t, errors.Is(rateDelErr, ebpf.ErrKeyNotExist), "pure-TCP sockmap rate=0 did not delete jf_rate_map: %v", rateDelErr)

	// Non-pure-TCP-sockmap rule (tc_l4) with unresolvable hostname MUST still fail endpoint resolution.
	tcL4Bad := PortForwardSpec{
		RuleID: 9809, Tool: "justforward", Protocol: "tcp", ListenPort: 29809,
		TargetHost: unresolvableHost, TargetPort: 443, JustForwardTCPMode: "tc_l4",
	}
	tAssert(t, applyJustForwardForward(tcL4Bad) != nil, "expected DNS failure for tc_l4 unresolvable hostname")
	removeJustForwardForwardForPort(9801, 29801, "tcp")

	// Transitioning a live tc_l4 rule to pure-TCP sockmap with an unresolvable hostname MUST release
	// old jf_rules_map keys, jf_rule_gen_map, and backend slots while preserving jf_rate_map.
	tMust(t, applyJustForwardForward(PortForwardSpec{
		RuleID: 9804, Tool: "justforward", Protocol: "tcp", ListenPort: 29804,
		TargetHost: "198.51.100.34", TargetPort: 443, JustForwardTCPMode: "tc_l4", RateLimitMbps: 60,
	}))
	tMust(t, applyJustForwardForward(PortForwardSpec{
		RuleID: 9804, Tool: "justforward", Protocol: "tcp", ListenPort: 29804,
		TargetHost: unresolvableHost, TargetPort: 443, JustForwardTCPMode: "sockmap", RateLimitMbps: 60,
	}))
	rid9804 := uint32(9804)
	jfEBPFManager.mu.Lock()
	r804 := jfEBPFManager.rules[9804]
	rate804Err := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9804, &rateVal)
	gen804Err := jfEBPFManager.coll.Maps["jf_rule_gen_map"].Lookup(&rid9804, &genVal)
	jfEBPFManager.mu.Unlock()
	tAssert(t, r804 != nil && !r804.hasBackendSlot && len(r804.ruleKeys) == 0, "tc_l4->sockmap failed to release slots/keys: %+v", r804)
	tAssert(t, rate804Err == nil && rateVal.BpsOut == 60*125_000 && errors.Is(gen804Err, ebpf.ErrKeyNotExist), "tc_l4->sockmap map state: rateErr=%v rate=%+v genErr=%v", rate804Err, rateVal, gen804Err)
	removeJustForwardForwardForPort(9804, 29804, "tcp")

	// Removing an exec-upgrade-preserved pure-TCP sockmap rule (absent from in-memory m.rules)
	// MUST clean up orphan jf_rate_map and jf_stats_map entries on tcp/both remove, while ignoring udp-only remove.
	rid9806 := uint32(9806)
	rateSeed := jfBPFRateState{BpsOut: 40 * 125_000, BpsIn: 40 * 125_000, HorizonNs: jfBPFDefaultEDTHorizonNS}
	perCPUSeed := make([]jfBPFRuleStats, max(ebpf.MustPossibleCPU(), 1))
	perCPUSeed[0] = jfBPFRuleStats{RxBytes: 1024, TxBytes: 2048}
	jfEBPFManager.mu.Lock()
	tMust(t, jfEBPFManager.coll.Maps["jf_rate_map"].Update(&rid9806, &rateSeed, ebpf.UpdateAny))
	tMust(t, jfEBPFManager.coll.Maps["jf_stats_map"].Update(&rid9806, perCPUSeed, ebpf.UpdateAny))
	jfEBPFManager.mu.Unlock()
	removeJustForwardForwardForPort(9806, 29806, "udp")
	jfEBPFManager.mu.Lock()
	udpKeepErr := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9806, &rateVal)
	jfEBPFManager.mu.Unlock()
	tAssert(t, udpKeepErr == nil, "udp-only remove should not delete orphan tcp sockmap rate entry: %v", udpKeepErr)
	removeJustForwardForwardForPort(9806, 29806, "tcp")
	jfEBPFManager.mu.Lock()
	orphanRateErr := jfEBPFManager.coll.Maps["jf_rate_map"].Lookup(&rid9806, &rateVal)
	orphanStatsErr := jfEBPFManager.coll.Maps["jf_stats_map"].Lookup(&rid9806, &perCPUSeed)
	jfEBPFManager.mu.Unlock()
	tAssert(t, errors.Is(orphanRateErr, ebpf.ErrKeyNotExist) && errors.Is(orphanStatsErr, ebpf.ErrKeyNotExist), "orphan pure-TCP sockmap maps leaked: rateErr=%v statsErr=%v", orphanRateErr, orphanStatsErr)

	// 2. Verify refreshDDNSBackends skips pure-TCP sockmap rules (len(ruleKeys)==0) AND rehydrated rules
	//    with empty TargetHost, while still resolving active TC-L4 rules with non-empty TargetHost,
	//    AND never triggers a spurious generation bump after a partial protocol delete.
	pinDir := filepath.Join("/sys/fs/bpf", "justforward_test_r3_ddns_skip")
	_ = removeBPFPinnedMaps(pinDir)
	mgr1 := newTestEBPFMgr(pinDir)
	tMust(t, applySpecInTestMgr(t, mgr1, PortForwardSpec{
		RuleID: 9802, Tool: "justforward", Protocol: "tcp", ListenPort: 29802,
		TargetHost: "198.51.100.32", TargetPort: 443, JustForwardTCPMode: "tc_l4",
	}))
	// Preserve pinned maps across simulated exec-upgrade so rule 9802 rehydrates with TargetHost == "".
	mgr1.mu.Lock()
	mgr1.stopping.Store(true)
	if mgr1.bgCancel != nil {
		mgr1.bgCancel()
	}
	if mgr1.stopCh != nil {
		close(mgr1.stopCh)
		mgr1.stopCh = nil
	}
	mgr1.coll.Close()
	mgr1.coll = nil
	mgr1.loaded = false
	mgr1.mu.Unlock()

	mgr2 := newTestEBPFMgr(pinDir)
	t.Cleanup(func() {
		stopTestEBPFMgr(mgr2)
		_ = removeBPFPinnedMaps(pinDir)
	})
	// Rehydrate rule 9802 (empty TargetHost, len(ruleKeys) > 0), add pure-TCP sockmap 9801 (len(ruleKeys)==0),
	// live TC-L4 rule 9803 (len(ruleKeys) > 0, non-empty TargetHost), and both rule 9805 partially deleted to udp.
	tMust(t, applySpecInTestMgr(t, mgr2, PortForwardSpec{
		RuleID: 9801, Tool: "justforward", Protocol: "tcp", ListenPort: 29801,
		TargetHost: unresolvableHost, TargetPort: 443, JustForwardTCPMode: "sockmap", RateLimitMbps: 50,
	}))
	tMust(t, applySpecInTestMgr(t, mgr2, PortForwardSpec{
		RuleID: 9803, Tool: "justforward", Protocol: "tcp", ListenPort: 29803,
		TargetHost: "198.51.100.33", TargetPort: 443, JustForwardTCPMode: "tc_l4",
	}))
	tMust(t, applySpecInTestMgr(t, mgr2, PortForwardSpec{
		RuleID: 9805, Tool: "justforward", Protocol: "both", ListenPort: 29805,
		TargetHost: "198.51.100.35", TargetPort: 443, JustForwardTCPMode: "tc_l4",
	}))
	var gen9805Before uint32
	mgr2.mu.Lock()
	mgr2.deleteJustForwardRuleLocked(9805, mgr2.rules[9805], "tcp")
	gen9805Before = mgr2.rules[9805].generation
	mgr2.mu.Unlock()

	var resolvedIDs []int
	var recMu sync.Mutex
	mgr2.mu.Lock()
	rRehyd := mgr2.rules[9802]
	tAssert(t, rRehyd != nil && len(rRehyd.ruleKeys) > 0 && rRehyd.spec.TargetHost == "", "expected rehydrated 9802 with empty TargetHost: %+v", rRehyd)
	mgr2.resolveFn = func(ctx context.Context, spec PortForwardSpec) ([]jfBPFBackendVal, []string, []int, error) {
		recMu.Lock()
		resolvedIDs = append(resolvedIDs, spec.RuleID)
		recMu.Unlock()
		return mgr2.resolveEndpointsForSpec(ctx, spec)
	}
	mgr2.mu.Unlock()

	mgr2.refreshDDNSBackends(t.Context())

	recMu.Lock()
	gotIDs := slices.Clone(resolvedIDs)
	slices.Sort(gotIDs)
	recMu.Unlock()
	mgr2.mu.Lock()
	gen9805After := mgr2.rules[9805].generation
	mgr2.mu.Unlock()
	tAssert(t, slices.Equal(gotIDs, []int{9803, 9805}), "refreshDDNSBackends should skip pure-TCP sockmap (9801) and rehydrated empty-TargetHost (9802), resolving only [9803, 9805]; got %v", gotIDs)
	tAssert(t, gen9805After == gen9805Before, "partial-delete surviving protocol must NOT spuriously bump generation on unchanged refreshDDNSBackends: %d -> %d", gen9805Before, gen9805After)
}

func TestLinuxKernelJustForwardResolveKernelRouteEgressIface(t *testing.T) {
	loLink, err := netlink.LinkByName("lo")
	tMust(t, err)
	loIdx := loLink.Attrs().Index

	// Loopback backend with a non-loopback explicit iface (e.g. "eth0") must still route over lo, not eth0.
	nonLoIface := "eth0"
	if links, err := netlink.LinkList(); err == nil {
		for _, l := range links {
			if l.Attrs() != nil && l.Attrs().Name != "lo" && (l.Attrs().Flags&net.FlagUp) != 0 {
				nonLoIface = l.Attrs().Name
				break
			}
		}
	}
	wantLoSnat, wantLoIdx := resolveKernelRouteForBackend(netip.MustParseAddr("127.0.0.1"), "")
	snatLo, outLo := resolveKernelRouteForBackend(netip.MustParseAddr("127.0.0.1"), nonLoIface)
	tAssert(t, outLo == loIdx && outLo == wantLoIdx && snatLo == (jfBPFIPAddr{}) && snatLo == wantLoSnat,
		"loopback target with non-lo iface %q must resolve via lo (idx=%d, zero snat), got idx=%d snat=%+v", nonLoIface, loIdx, outLo, snatLo)

	// Remote IPv4 backend with explicit "lo" must NOT route onto lo when a non-loopback default route exists.
	if routes, err := netlink.RouteGet(net.ParseIP("198.51.100.1")); err == nil && len(routes) > 0 && routes[0].LinkIndex != loIdx {
		wantExtSnat, wantExtIdx := resolveKernelRouteForBackend(netip.MustParseAddr("198.51.100.1"), "")
		snatExt, outExt := resolveKernelRouteForBackend(netip.MustParseAddr("198.51.100.1"), "lo")
		tAssert(t, outExt > 0 && outExt != loIdx && outExt == wantExtIdx && snatExt == wantExtSnat,
			"remote IPv4 target with iface=\"lo\" must not bind to lo (idx=%d), got idx=%d snat=%+v want idx=%d snat=%+v", loIdx, outExt, snatExt, wantExtIdx, wantExtSnat)
	}
}

func TestLinuxKernelJustForwardAuditP104P204RiskA(t *testing.T) {
	requireLiveEBPF(t, "audit regressions P1-03/P1-04/P2-04/Risk A")
	setupIsolatedPinDir(t, fmt.Sprintf("jf-audit-%d", time.Now().UnixNano()))

	// P1-04: Migrate rule 9901 from 29901 -> 29902 and assign 9902 to 29901, then run stale cleanup (9901, 29901).
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9901, Tool: "justforward", Protocol: "tcp", ListenPort: 29901, TargetHost: "198.51.100.10", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9901, Tool: "justforward", Protocol: "tcp", ListenPort: 29902, TargetHost: "198.51.100.10", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9902, Tool: "justforward", Protocol: "tcp", ListenPort: 29901, TargetHost: "198.51.100.11", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	removeJustForwardForwardForPort(9901, 29901, "both")
	jfEBPFManager.mu.Lock()
	r9901, r9902 := jfEBPFManager.rules[9901], jfEBPFManager.rules[9902]
	jfEBPFManager.mu.Unlock()
	tAssert(t, r9901 != nil && r9901.spec.ListenPort == 29902, "stale old-port cleanup must NOT delete migrated rule 9901@29902: %+v", r9901)
	tAssert(t, r9902 != nil && r9902.spec.ListenPort == 29901, "stale old-port cleanup must NOT delete reassigned rule 9902@29901: %+v", r9902)

	// P2-04: Reject >24 backends explicitly instead of silently truncating.
	extras := make([]string, jfBPFMaxBackendsPerRule)
	for i := range extras {
		extras[i] = fmt.Sprintf("198.51.100.%d:443", 20+i)
	}
	errTooMany := applyJustForwardForward(PortForwardSpec{RuleID: 9903, Tool: "justforward", Protocol: "tcp", ListenPort: 29903, TargetHost: "198.51.100.19", TargetPort: 443, ExtraRemotes: extras, JustForwardTCPMode: "tc_l4"})
	tAssert(t, errTooMany != nil && strings.Contains(errTooMany.Error(), "exceeds kernel limit"), "expected error for 25 backends, got %v", errTooMany)

	// Risk A: userspace UDP mode installs NO UDP entry in jf_rules_map while still preserving TCP tc_l4 & jf_rate_map.
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9904, Tool: "justforward", Protocol: "both", ListenPort: 29904, TargetHost: "198.51.100.10", TargetPort: 443, JustForwardTCPMode: "tc_l4", JustForwardUDPMode: "userspace", RateLimitMbps: 50}))
	var rv jfBPFRuleVal
	jfEBPFManager.mu.Lock()
	udpKey := jfBPFRuleKey{Proto: jfBPFProtoUDP, Family: jfBPFAfInet, ListenPort: htonsU16(29904)}
	tcpKey := jfBPFRuleKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, ListenPort: htonsU16(29904)}
	udpErr := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&udpKey, &rv)
	tcpErr := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&tcpKey, &rv)
	jfEBPFManager.mu.Unlock()
	tAssert(t, errors.Is(udpErr, ebpf.ErrKeyNotExist) && tcpErr == nil, "userspace UDP must NOT write UDP jf_rules_map key while TCP tc_l4 key stays active: udpErr=%v tcpErr=%v", udpErr, tcpErr)

	// P1-03: Simultaneous revocation of a tunnel probe AND a JustForward exit rule cleans up BOTH in a single syncDesiredState pass.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	probePort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()
	tMust(t, ensureJustForwardTunnelProbeListener(probePort))
	t.Cleanup(func() { reconcileJustForwardTunnelProbes(nil) })
	exitRuleID := jfExitRuleIDBit | 77
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: exitRuleID, Tool: "justforward", Protocol: "tcp", ListenPort: 29905, TargetHost: "198.51.100.12", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	tmpState := t.TempDir()
	origStateDir, origRecPath := agentStateDir, desiredStateRecordPath
	agentStateDir, desiredStateRecordPath = tmpState, filepath.Join(tmpState, "desired_records.json")
	actionRt.recordMu.Lock()
	origRecs, origLoaded := actionRt.records, actionRt.recordsLoaded
	actionRt.records, actionRt.recordsLoaded = map[string]desiredActionRecord{}, true
	actionRt.recordMu.Unlock()
	desiredRevisionMu.Lock()
	origRev := desiredLastReceivedRevision
	desiredLastReceivedRevision = 0
	desiredRevisionMu.Unlock()
	defer func() {
		agentStateDir, desiredStateRecordPath = origStateDir, origRecPath
		actionRt.recordMu.Lock()
		actionRt.records, actionRt.recordsLoaded = origRecs, origLoaded
		actionRt.recordMu.Unlock()
		desiredRevisionMu.Lock()
		desiredLastReceivedRevision = origRev
		desiredRevisionMu.Unlock()
	}()
	_ = syncDesiredState(Config{}, &desiredState{Version: 1, ConfigRevision: 1, ConfigHash: "p1-03-linux", IssuedAt: time.Now().Unix(), Actions: nil})
	jfEBPFManager.mu.Lock()
	_, exitStillPresent := jfEBPFManager.rules[exitRuleID]
	jfEBPFManager.mu.Unlock()
	tAssert(t, !isJustForwardTunnelProbeListening(probePort) && !exitStillPresent, "single syncDesiredState must remove BOTH probe listener and exit rule %d", exitRuleID)

	// P1-04 (reverse-order takeover): Rule 9911@29911 -> Rule 9912 takes over 29911 FIRST -> Rule 9911 migrates to 29912.
	// Pruning 9911's old key must NOT delete 9912's live jf_rules_map entry on 29911!
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9911, Tool: "justforward", Protocol: "tcp", ListenPort: 29911, TargetHost: "198.51.100.10", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9912, Tool: "justforward", Protocol: "tcp", ListenPort: 29911, TargetHost: "198.51.100.11", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9911, Tool: "justforward", Protocol: "tcp", ListenPort: 29912, TargetHost: "198.51.100.10", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	var rvOld, rvNew jfBPFRuleVal
	kOld := jfBPFRuleKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, ListenPort: htonsU16(29911)}
	kNew := jfBPFRuleKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, ListenPort: htonsU16(29912)}
	jfEBPFManager.mu.Lock()
	errOld := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&kOld, &rvOld)
	errNew := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&kNew, &rvNew)
	jfEBPFManager.mu.Unlock()
	tAssert(t, errOld == nil && rvOld.RuleID == 9912, "migrating 9911 away from 29911 must NOT clobber 9912@29911: err=%v val=%+v", errOld, rvOld)
	tAssert(t, errNew == nil && rvNew.RuleID == 9911, "migrated 9911@29912 must be active: err=%v val=%+v", errNew, rvNew)

	// P1-04 (delete-after-takeover): Rule 9913@29913 -> Rule 9914 overwrites 29913 -> remove 9913@29913 must preserve 9914@29913.
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9913, Tool: "justforward", Protocol: "tcp", ListenPort: 29913, TargetHost: "198.51.100.10", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	tMust(t, applyJustForwardForward(PortForwardSpec{RuleID: 9914, Tool: "justforward", Protocol: "tcp", ListenPort: 29913, TargetHost: "198.51.100.11", TargetPort: 443, JustForwardTCPMode: "tc_l4"}))
	removeJustForwardForwardForPort(9913, 29913, "both")
	kTake := jfBPFRuleKey{Proto: jfBPFProtoTCP, Family: jfBPFAfInet, ListenPort: htonsU16(29913)}
	var rvTake jfBPFRuleVal
	jfEBPFManager.mu.Lock()
	errTake := jfEBPFManager.coll.Maps["jf_rules_map"].Lookup(&kTake, &rvTake)
	jfEBPFManager.mu.Unlock()
	tAssert(t, errTake == nil && rvTake.RuleID == 9914, "deleting 9913@29913 must NOT delete 9914@29913: err=%v val=%+v", errTake, rvTake)

	// R2: Go fallback entered via REAL syncProtocolGuards with raw heartbeat guardRule (MarkValue == 0, Rust disabled)
	// must enrich MarkValue and set SO_MARK = mark | jfBPFMarkDirIn on TCP & UDP listeners!
	wantMark := justforwardRuleMark(9915)
	wantInMark := wantMark | jfBPFMarkDirIn
	pLn, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	gPort := pLn.Addr().(*net.TCPAddr).Port
	_ = pLn.Close()
	prevRustEnabled := rustDataplane.enabled.Swap(false)
	t.Cleanup(func() { rustDataplane.enabled.Store(prevRustEnabled) })
	rawHeartbeatRule := guardRule{
		RuleID: 9915, ListenPort: gPort, BindAddress: "127.0.0.1", TargetIP: "127.0.0.1", TargetPort: 9,
		Protocol: "both", EngineMode: "justforward_sockmap",
	}
	syncProtocolGuards(Config{}, []guardRule{rawHeartbeatRule})
	t.Cleanup(func() { stopProtocolGuard(guardID(rawHeartbeatRule)) })
	protocolGuardMu.Lock()
	gSrv := protocolGuards[guardID(rawHeartbeatRule)]
	protocolGuardMu.Unlock()
	tAssert(t, gSrv != nil && gSrv.tcpLn != nil && gSrv.udpConn != nil, "Go fallback must bind both TCP & UDP with enriched SO_MARK")
	tAssert(t, gSrv.rule.MarkValue == wantMark, "Go fallback must enrich MarkValue=%#x (got %#x)", wantMark, gSrv.rule.MarkValue)
	readSockMark := func(sc syscall.Conn) uint32 {
		rc, err := sc.SyscallConn()
		tMust(t, err)
		var got int
		var gerr error
		tMust(t, rc.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) }))
		tMust(t, gerr)
		return uint32(got)
	}
	tcpMark := readSockMark(gSrv.tcpLn.(*net.TCPListener))
	udpMark := readSockMark(gSrv.udpConn.(*udpReplyPacketConn).UDPConn)
	tAssert(t, tcpMark == wantInMark && udpMark == wantInMark, "Go fallback listeners must set SO_MARK=%#x (got tcp=%#x udp=%#x)", wantInMark, tcpMark, udpMark)

	// R2 hybrid accounting: Go Guard userspace traffic + kernel jf_stats_map counters MUST sum cleanly for forwardType="justforward".
	gSrv.trafficIn.Store(1234)
	gSrv.trafficOut.Store(5678)
	gSrv.trafficConns.Store(7)
	var rid9915 uint32 = 9915
	numCPUs := ebpf.MustPossibleCPU()
	seedStats := make([]jfBPFRuleStats, numCPUs)
	seedStats[0] = jfBPFRuleStats{RxBytes: 4000, TxBytes: 6000}
	jfEBPFManager.mu.Lock()
	tMust(t, jfEBPFManager.coll.Maps["jf_stats_map"].Update(&rid9915, seedStats, ebpf.UpdateAny))
	jfEBPFManager.mu.Unlock()
	hybridSnap := justforwardNativeTrafficSnapshotWithDP([]localRuleState{{RuleID: 9915, Port: strconv.Itoa(gPort), ForwardType: "justforward", Protocol: "both"}}, map[string]nativeTrafficSample{})
	hs, okHS := hybridSnap[strconv.Itoa(gPort)]
	tAssert(t, okHS && hs.counters.In == 5234 && hs.counters.Out == 11678 && hs.counters.Connections == 7 && strings.Contains(hs.epoch, gSrv.trafficEpoch),
		"hybrid kernel-TCP + Go-Guard-UDP snapshot must merge jf_stats_map + Go Guard counters: ok=%v got=%+v", okHS, hs)
}

func TestLinuxHelperHoldForProcExe(t *testing.T) {
	if os.Getenv("JF_TEST_HELPER_HOLD") != "1" {
		return
	}
	_, _ = fmt.Fprintln(os.Stdout, "READY")
	_, _ = io.ReadAll(os.Stdin)
}

func TestLinuxRecheckLiveProcDeletedAndGoGuardOutboundMark(t *testing.T) {
	// R3: Live Linux /proc/<pid>/exe (deleted) detection on a real running child process when its binary is atomically replaced on disk.
	// Copy the running Go test ELF itself (not /usr/bin/sleep, which may be a multi-call binary dispatching on argv[0]).
	selfSrc, err := os.Executable()
	tMust(t, err)
	selfBytes, err := os.ReadFile(selfSrc)
	tMust(t, err)
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "realm-live-test")
	tMust(t, os.WriteFile(binPath, selfBytes, 0755))

	cmd := exec.Command(binPath, "-test.run=^TestLinuxHelperHoldForProcExe$")
	cmd.Env = append(os.Environ(), "JF_TEST_HELPER_HOLD=1")
	stdinPipe, err := cmd.StdinPipe()
	tMust(t, err)
	stdoutPipe, err := cmd.StdoutPipe()
	tMust(t, err)
	tMust(t, cmd.Start())
	t.Cleanup(func() {
		_ = stdinPipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	readyCh := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "READY" {
				readyCh <- true
				return
			}
		}
		readyCh <- false
	}()
	select {
	case ok := <-readyCh:
		tAssert(t, ok, "helper process exited before READY")
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for helper process READY")
	}

	pid := cmd.Process.Pid
	resolvedBin, rerr := filepath.EvalSymlinks(binPath)
	if rerr != nil || resolvedBin == "" {
		resolvedBin = binPath
	}
	exeBefore, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	tMust(t, err)
	tAssert(t, exeBefore == resolvedBin, "expected live /proc/%d/exe == %q before replacement, got %q", pid, resolvedBin, exeBefore)
	tAssert(t, processMatchesBinaryOnDisk(pid, binPath), "live process must match its original binary on disk before replacement")

	// Atomically replace binary on disk (same flow as install-agent.sh --upgrade mv -f)
	staged := filepath.Join(tmp, "realm-live-test.new")
	tMust(t, os.WriteFile(staged, []byte("replaced-binary"), 0755))
	tMust(t, os.Rename(staged, binPath))
	exeLink, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	tMust(t, err)
	tAssert(t, strings.HasSuffix(exeLink, " (deleted)"), "expected kernel /proc/%d/exe to report (deleted), got %q", pid, exeLink)
	tAssert(t, !processMatchesBinaryOnDisk(pid, binPath), "processMatchesBinaryOnDisk must reject live process running deleted binary")

	// R2/R8: Real Linux outbound SO_MARK verification (when CAP_NET_ADMIN is present) & error propagation check.
	probeSock, err := net.ListenPacket("udp", "127.0.0.1:0")
	tMust(t, err)
	defer probeSock.Close()
	canMark := false
	if sc, ok := probeSock.(syscall.Conn); ok {
		if rc, rerr := sc.SyscallConn(); rerr == nil {
			_ = rc.Control(func(fd uintptr) {
				canMark = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 1) == nil
			})
		}
	}
	wantMark := justforwardRuleMark(9916)
	if !canMark {
		// Unprivileged kernel: R8 requires SO_MARK failure to propagate (NOT be silently swallowed).
		_, lerr := (&net.ListenConfig{Control: applySocketMarkControl(wantMark | jfBPFMarkDirIn)}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		tAssert(t, lerr != nil && strings.Contains(lerr.Error(), "SO_MARK"), "unprivileged SO_MARK must propagate error, got %v", lerr)
		return
	}

	// Privileged kernel: verify outbound TCP & UDP dials via applySocketOutboundControl carry exact SO_MARK = wantMark!
	tcpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	tMust(t, err)
	defer tcpEcho.Close()
	go func() {
		for {
			c, aerr := tcpEcho.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dialer := &net.Dialer{Timeout: 2 * time.Second, Control: applySocketOutboundControl(wantMark, "")}
	tc, err := dialer.Dial("tcp", tcpEcho.Addr().String())
	tMust(t, err)
	defer tc.Close()
	uc, err := dialer.Dial("udp", "127.0.0.1:9")
	tMust(t, err)
	defer uc.Close()
	readMark := func(c net.Conn) uint32 {
		rc, rerr := c.(syscall.Conn).SyscallConn()
		tMust(t, rerr)
		var v int
		var gerr error
		tMust(t, rc.Control(func(fd uintptr) { v, gerr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) }))
		tMust(t, gerr)
		return uint32(v)
	}
	tAssert(t, readMark(tc) == wantMark, "outbound Go Guard TCP socket must set SO_MARK=%#x, got %#x", wantMark, readMark(tc))
	tAssert(t, readMark(uc) == wantMark, "outbound Go Guard UDP socket must set SO_MARK=%#x, got %#x", wantMark, readMark(uc))
}
