package udp

import (
	"bytes"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseLinuxPktInfoV4AndV6(t *testing.T) {
	oobV4 := unix.PktInfo4(&unix.Inet4Pktinfo{
		Ifindex:  7,
		Spec_dst: [4]byte{10, 0, 1, 2},
		Addr:     [4]byte{192, 0, 2, 10},
	})
	k4, ok := parseLinuxPktInfo(oobV4, true)
	if !ok {
		t.Fatal("expected valid IPv4 pktinfo")
	}
	if !k4.isV4 || k4.ifIndex != 7 || k4.specDst != [4]byte{10, 0, 1, 2} || [4]byte(k4.dst[:4]) != [4]byte{192, 0, 2, 10} {
		t.Fatalf("unexpected v4 key: %+v", k4)
	}

	// Unspecified destination must be rejected.
	oobZeroV4 := unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: 1})
	if _, ok := parseLinuxPktInfo(oobZeroV4, true); ok {
		t.Fatal("expected unspecified IPv4 dst to be ignored")
	}

	var addr6 [16]byte
	copy(addr6[:], net.ParseIP("2001:db8::42").To16())
	oobV6 := unix.PktInfo6(&unix.Inet6Pktinfo{
		Addr:    addr6,
		Ifindex: 3,
	})
	k6, ok := parseLinuxPktInfo(oobV6, false)
	if !ok {
		t.Fatal("expected valid IPv6 pktinfo")
	}
	if k6.isV4 || k6.ifIndex != 3 || k6.dst != addr6 {
		t.Fatalf("unexpected v6 key: %+v", k6)
	}
}

func TestDestinationConnCacheZeroAllocsAndBounded(t *testing.T) {
	dc := &destinationConn{localPort: 5353}
	oobV4 := unix.PktInfo4(&unix.Inet4Pktinfo{
		Ifindex:  2,
		Spec_dst: [4]byte{127, 0, 0, 1},
		Addr:     [4]byte{127, 0, 0, 1},
	})

	key, ok := parseLinuxPktInfo(oobV4, true)
	if !ok {
		t.Fatal("expected parse ok")
	}
	first := dc.lookupOrBuildDest(key)
	if first.local.String() != "127.0.0.1:5353" {
		t.Fatalf("unexpected local addr: %s", first.local)
	}
	expectedCtrl := unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: [4]byte{127, 0, 0, 1}})
	if !bytes.Equal(first.control, expectedCtrl) {
		t.Fatalf("control bytes mismatch: got %x want %x", first.control, expectedCtrl)
	}

	// Steady-state parse + cache hit must perform 0 heap allocations.
	allocs := testing.AllocsPerRun(200, func() {
		k, parsed := parseLinuxPktInfo(oobV4, true)
		if !parsed {
			t.Fatal("parse failed")
		}
		got := dc.lookupOrBuildDest(k)
		if got != first {
			t.Fatal("expected cached entry pointer")
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on cached PKTINFO lookup, got %.2f", allocs)
	}

	// Bounded cache check: > maxDestCacheEntries unique keys must not exceed cap.
	for i := 0; i < maxDestCacheEntries+64; i++ {
		var k destCacheKey
		k.isV4 = true
		k.dst[0] = 10
		k.dst[1] = byte(i >> 8)
		k.dst[2] = byte(i & 0xff)
		k.dst[3] = 1
		k.specDst = [4]byte{10, byte(i >> 8), byte(i & 0xff), 1}
		dc.lookupOrBuildDest(k)
	}
	dc.destMu.RLock()
	cacheLen := len(dc.destCache)
	dc.destMu.RUnlock()
	if cacheLen > maxDestCacheEntries {
		t.Fatalf("destCache grew beyond cap: %d > %d", cacheLen, maxDestCacheEntries)
	}
}

func BenchmarkParseAndLookupLinuxPktInfoV4(b *testing.B) {
	dc := &destinationConn{localPort: 5353}
	oobV4 := unix.PktInfo4(&unix.Inet4Pktinfo{
		Ifindex:  2,
		Spec_dst: [4]byte{127, 0, 0, 1},
		Addr:     [4]byte{127, 0, 0, 1},
	})
	k, ok := parseLinuxPktInfo(oobV4, true)
	if !ok {
		b.Fatal("seed parse failed")
	}
	_ = dc.lookupOrBuildDest(k)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key, parsed := parseLinuxPktInfo(oobV4, true)
		if !parsed || dc.lookupOrBuildDest(key) == nil {
			b.Fatal("lookup failed")
		}
	}
}
