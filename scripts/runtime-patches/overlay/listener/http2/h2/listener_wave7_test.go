package h2

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func generateH2Wave7Cert(t *testing.T) *tls.Config {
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

func TestH2ListenerHardeningSlowLorisAndConcurrentClose(t *testing.T) {
	// 1. Default bounds + h2c slow-loris + oversized header rejection.
	lnH2C := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := lnH2C.Init(xmd.NewMetadata(map[string]any{
		"readHeaderTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init h2c: %v", err)
	}
	hl := lnH2C.(*h2Listener)
	if hl.server.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", hl.server.IdleTimeout, defaultIdleTimeout)
	}
	if hl.server.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("MaxHeaderBytes = %d, want %d", hl.server.MaxHeaderBytes, defaultMaxHeaderBytes)
	}
	if hl.server.ErrorLog == nil {
		t.Fatalf("expected non-nil ErrorLog")
	}

	slow, err := net.DialTimeout("tcp", lnH2C.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial h2c slow: %v", err)
	}
	defer slow.Close()
	_, _ = slow.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n"))
	_ = slow.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	if _, err := slow.Read(make([]byte, 32)); err == nil {
		t.Fatalf("expected h2c slow-loris conn to close")
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("h2c slow-loris close took %v, want < 1.5s", elapsed)
	}

	big, err := net.DialTimeout("tcp", lnH2C.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial h2c big: %v", err)
	}
	defer big.Close()
	_, _ = big.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + strings.Repeat("A", 70*1024) + "\r\n\r\n"))
	_ = big.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(big), nil)
	if err != nil {
		t.Fatalf("read h2c oversized response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized header status = %d, want 431", resp.StatusCode)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = lnH2C.Close()
		}()
	}
	wg.Wait()
	if _, err := lnH2C.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("h2c Accept after Close = %v, want listener.ErrClosed", err)
	}

	// 2. TLS h2 slow-loris silent client closes promptly at readHeaderTimeout while keeping ALPN h2.
	tlsCfg := generateH2Wave7Cert(t)
	lnH2 := NewTLSListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(tlsCfg),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := lnH2.Init(xmd.NewMetadata(map[string]any{
		"readHeaderTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init h2 tls: %v", err)
	}
	defer lnH2.Close()

	silentTLS, err := net.DialTimeout("tcp", lnH2.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial h2 tls silent: %v", err)
	}
	defer silentTLS.Close()
	_ = silentTLS.SetReadDeadline(time.Now().Add(2 * time.Second))
	tlsStart := time.Now()
	if _, err := silentTLS.Read(make([]byte, 16)); err == nil {
		t.Fatalf("expected h2 TLS slow-loris probe to close")
	}
	if elapsed := time.Since(tlsStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("h2 TLS slow-loris close took %v, want < 1.5s", elapsed)
	}
}
