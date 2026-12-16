package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func generateMTLSWave6Cert(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

func TestMTLSListenerSlowLorisHandshakeTimeoutAndCloseCancel(t *testing.T) {
	tlsCfg := generateMTLSWave6Cert(t)

	// 1. Slow-loris TCP probe must be closed promptly at handshakeTimeout without hanging.
	ln1 := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(tlsCfg),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln1.Init(xmd.NewMetadata(map[string]any{
		"handshakeTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init ln1: %v", err)
	}
	defer ln1.Close()

	silent1, err := net.Dial("tcp", ln1.Addr().String())
	if err != nil {
		t.Fatalf("dial silent1: %v", err)
	}
	defer silent1.Close()

	_ = silent1.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, err = silent1.Read(make([]byte, 16))
	if err == nil {
		t.Fatalf("expected mtls slow-loris probe to be closed on handshakeTimeout")
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("mtls slow-loris close took %v, want < 1.5s", elapsed)
	}

	// 2. Listener Close() must immediately interrupt an in-flight slow-loris handshake.
	ln2 := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(tlsCfg),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln2.Init(xmd.NewMetadata(map[string]any{
		"handshakeTimeout": "10s",
	})); err != nil {
		t.Fatalf("init ln2: %v", err)
	}

	silent2, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatalf("dial silent2: %v", err)
	}
	defer silent2.Close()

	// Allow accept + mux goroutine to enter HandshakeContext.
	time.Sleep(40 * time.Millisecond)

	closeStart := time.Now()
	if err := ln2.Close(); err != nil {
		t.Fatalf("close ln2: %v", err)
	}

	_ = silent2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := silent2.Read(make([]byte, 16)); err == nil {
		t.Fatalf("expected silent2 to observe EOF/reset on ln2.Close()")
	}
	if elapsed := time.Since(closeStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("ln2.Close() handshake cancel took %v, want < 1.5s", elapsed)
	}
}
