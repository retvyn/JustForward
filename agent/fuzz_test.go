package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func FuzzDetectProtocolFast(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c, 0x03, 0x03})
	f.Add([]byte{0x05, 0x01, 0x00})
	f.Add([]byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0})
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	f.Add([]byte("\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		p := detectProtocolFast(data)
		_ = p.String()
	})
}

func FuzzConsumeProxyProtocol(f *testing.F) {
	f.Add([]byte("PROXY TCP4 203.0.113.5 198.51.100.1 40001 443\r\nhello"))
	f.Add([]byte("PROXY UNKNOWN\r\n"))
	f.Add([]byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xcb\x00\x71\x05\xc6\x33\x64\x01\x9c\x41\x01\xbbpayload"))
	f.Add([]byte("PROXY "))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, rem, matched, err := consumeProxyProtocol(data)
		if matched && err == nil && len(rem) > len(data) {
			t.Fatalf("consumed remainder longer than input: %d > %d", len(rem), len(data))
		}
	})
}

func FuzzScanProcNetParsers(f *testing.F) {
	f.Add([]byte("  sl  local_address rem_address   st\n   0: 00000000:1F90 00000000:0000 0A\n"))
	f.Add([]byte("Inter-|\n face |bytes\n  eth0: 12345 10 0 0 0 0 0 0 67890 20 0 0 0 0 0 0\n"))
	f.Add([]byte("cpu  100 20 30 400 5 1 2 0 0 0\n"))
	f.Add([]byte("MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = scanProcNetListenBytes(data, false, func(uint16) {})
		_ = scanProcNetListenBytes(data, true, func(uint16) {})
		_ = scanProcNetDevBytes(data, 0)
		_ = scanProcNetDevBytes(data, 8)
		_, _ = scanProcStatCPUBytes(data)
		_, _ = scanProcMeminfoBytes(data)
	})
}

func FuzzGuardRuleUnmarshal(f *testing.F) {
	f.Add([]byte(`{"ruleId":1,"listenPort":8080,"targetIp":"127.0.0.1","targetPort":80,"protocol":"both","blockHttp":true}`))
	f.Add([]byte(`{"ruleId":2,"sourcePort":9090,"policy":{"blockTls":true},"backupTargets":[{"targetIp":"10.0.0.2","targetPort":443}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var gr guardRule
		if err := json.Unmarshal(data, &gr); err == nil {
			_ = guardRoutingSignature(gr)
			_ = guardTCPEnabled(gr)
			_ = guardUDPEnabled(gr)
		}
	})
}

func FuzzIPAccessMatcher(f *testing.F) {
	f.Add("10.0.0.0/8,192.168.1.1,2001:db8::/32", "10.1.2.3")
	f.Add("::ffff:192.0.2.1/128", "192.0.2.1")
	f.Add("invalid/999,,", "not-an-ip")
	f.Fuzz(func(t *testing.T, rulesCSV, ipStr string) {
		matcher := newIPAccessMatcher(strings.Split(rulesCSV, ","))
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			_ = matcher.MatchAddr(addr)
		}
	})
}
