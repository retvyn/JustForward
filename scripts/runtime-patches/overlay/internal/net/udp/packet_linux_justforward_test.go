//go:build linux

package udp

import (
	"bytes"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxPktInfoV4V6AndBoundedDestCache(t *testing.T) {
	oobV4 := unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: 7, Spec_dst: [4]byte{10, 0, 1, 2}, Addr: [4]byte{192, 0, 2, 10}})
	k4, ok := parseLinuxPktInfo(oobV4, true)
	if !ok || !k4.isV4 || k4.ifIndex != 7 || k4.specDst != [4]byte{10, 0, 1, 2} || [4]byte(k4.dst[:4]) != [4]byte{192, 0, 2, 10} {
		t.Fatalf("v4 pktinfo: ok=%v key=%+v", ok, k4)
	}
	if _, ok := parseLinuxPktInfo(unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: 1}), true); ok {
		t.Fatal("unspecified IPv4 dst must be ignored")
	}
	var addr6 [16]byte
	copy(addr6[:], net.ParseIP("2001:db8::42").To16())
	if k6, ok := parseLinuxPktInfo(unix.PktInfo6(&unix.Inet6Pktinfo{Addr: addr6, Ifindex: 3}), false); !ok || k6.isV4 || k6.ifIndex != 3 || k6.dst != addr6 {
		t.Fatalf("v6 pktinfo: ok=%v key=%+v", ok, k6)
	}
	dc := &destinationConn{localPort: 5353}
	loopV4 := unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: 2, Spec_dst: [4]byte{127, 0, 0, 1}, Addr: [4]byte{127, 0, 0, 1}})
	lk, _ := parseLinuxPktInfo(loopV4, true)
	first := dc.lookupOrBuildDest(lk)
	wantCtrl := unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: [4]byte{127, 0, 0, 1}})
	if first.local.String() != "127.0.0.1:5353" || !bytes.Equal(first.control, wantCtrl) {
		t.Fatal("dest mismatch")
	}
	if allocs := testing.AllocsPerRun(100, func() { k, _ := parseLinuxPktInfo(loopV4, true); _ = dc.lookupOrBuildDest(k) }); allocs != 0 {
		t.Fatalf("cached PKTINFO allocs = %.2f", allocs)
	}
	for i := range maxDestCacheEntries + 64 {
		dc.lookupOrBuildDest(destCacheKey{isV4: true, dst: [16]byte{10, byte(i >> 8), byte(i), 1}, specDst: [4]byte{10, byte(i >> 8), byte(i), 1}})
	}
	dc.destMu.RLock()
	n := len(dc.destCache)
	dc.destMu.RUnlock()
	if n > maxDestCacheEntries {
		t.Fatalf("destCache=%d > %d", n, maxDestCacheEntries)
	}
}
