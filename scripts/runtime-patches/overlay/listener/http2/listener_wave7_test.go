package http2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func generateHTTP2Wave7Cert(t *testing.T) *tls.Config {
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

func TestHTTP2ListenerHardeningSlowLorisAndConcurrentClose(t *testing.T) {
	tlsCfg := generateHTTP2Wave7Cert(t)

	// 1. Default bounds verification.
	lnDef := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(tlsCfg.Clone()),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := lnDef.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init default: %v", err)
	}
	hlDef := lnDef.(*http2Listener)
	if hlDef.server.ReadHeaderTimeout != defaultReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", hlDef.server.ReadHeaderTimeout, defaultReadHeaderTimeout)
	}
	if hlDef.server.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", hlDef.server.IdleTimeout, defaultIdleTimeout)
	}
	if hlDef.server.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("MaxHeaderBytes = %d, want %d", hlDef.server.MaxHeaderBytes, defaultMaxHeaderBytes)
	}
	if hlDef.server.ErrorLog == nil {
		t.Fatalf("expected non-nil ErrorLog")
	}
	_ = lnDef.Close()

	// 2. Slow-loris silent TLS client must time out promptly at readHeaderTimeout.
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(tlsCfg.Clone()),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln.Init(xmd.NewMetadata(map[string]any{
		"readHeaderTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init slowloris: %v", err)
	}

	silent, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial silent: %v", err)
	}
	defer silent.Close()
	_ = silent.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	if _, err := silent.Read(make([]byte, 16)); err == nil {
		t.Fatalf("expected slow-loris TLS probe to be closed")
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("http2 slow-loris TLS close took %v, want < 1.5s", elapsed)
	}

	// 3. Concurrent Close() calls must be race-free and return listener.ErrClosed on Accept().
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ln.Close()
		}()
	}
	wg.Wait()
	if _, err := ln.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
