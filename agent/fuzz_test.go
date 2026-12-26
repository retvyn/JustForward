package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func FuzzDetectProtocolFast(f *testing.F) {
	for _, s := range [][]byte{[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), []byte(http2Preface), {0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c, 0x03, 0x03}, {0x05, 0x01, 0x00}, {0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0}, []byte("SSH-2.0-OpenSSH_9.6\r\n"), []byte("\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00"), {}} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, data []byte) { _ = detectProtocolFast(data).String() })
}

func FuzzConsumeProxyProtocol(f *testing.F) {
	for _, s := range [][]byte{[]byte("PROXY TCP4 203.0.113.5 198.51.100.1 40001 443\r\nhello"), []byte("PROXY UNKNOWN\r\n"), []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xcb\x00\x71\x05\xc6\x33\x64\x01\x9c\x41\x01\xbbpayload"), []byte("PROXY "), {}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, rem, matched, err := consumeProxyProtocol(data)
		tAssert(t, !(matched && err == nil && len(rem) > len(data)), "consumed remainder longer than input")
	})
}

func FuzzScanProcNetParsers(f *testing.F) {
	for _, s := range [][]byte{[]byte("  sl  local_address rem_address   st\n   0: 00000000:1F90 00000000:0000 0A\n"), []byte("Inter-|\n face |bytes\n  eth0: 12345 10 0 0 0 0 0 0 67890 20 0 0 0 0 0 0\n"), []byte("cpu  100 20 30 400 5 1 2 0 0 0\n"), []byte("MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n"), {}} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _, _ = scanProcNetListenBytes(data, false, func(uint16) {}), scanProcNetListenBytes(data, true, func(uint16) {}), scanProcNetDevBytes(data, 0), scanProcNetDevBytes(data, 8)
		_, _ = scanProcStatCPUBytes(data)
		_, _ = scanProcMeminfoBytes(data)
	})
}

func FuzzGuardRuleUnmarshal(f *testing.F) {
	for _, s := range [][]byte{[]byte(`{"ruleId":1,"listenPort":8080,"targetIp":"127.0.0.1","targetPort":80,"protocol":"both","blockHttp":true}`), []byte(`{"ruleId":2,"sourcePort":9090,"policy":{"blockTls":true},"backupTargets":[{"targetIp":"10.0.0.2","targetPort":443}]}`), []byte(`{}`)} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		var gr guardRule
		if json.Unmarshal(data, &gr) == nil {
			_, _, _ = guardRoutingSignature(gr), guardTCPEnabled(gr), guardUDPEnabled(gr)
		}
	})
}

func FuzzIPAccessMatcher(f *testing.F) {
	f.Add("10.0.0.0/8,192.168.1.1,2001:db8::/32", "10.1.2.3")
	f.Add("::ffff:192.0.2.1/128", "192.0.2.1")
	f.Add("invalid/999,,", "not-an-ip")
	f.Fuzz(func(_ *testing.T, rulesCSV, ipStr string) {
		matcher := newIPAccessMatcher(strings.Split(rulesCSV, ","))
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			_ = matcher.MatchAddr(addr)
		}
	})
}
