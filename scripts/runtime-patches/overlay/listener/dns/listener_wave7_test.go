package dns

import (
	"bytes"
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
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
	mdns "github.com/miekg/dns"
)

func generateDNSWave7Cert(t *testing.T) *tls.Config {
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

func TestDNSListenerDoTAndDoHHardeningBodyCapAndClose(t *testing.T) {
	tlsCfg := generateDNSWave7Cert(t)

	// 1. DoT (mode=tls): silent slow-loris TCP client must time out promptly at handshakeTimeout.
	dot := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(tlsCfg.Clone()),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := dot.Init(xmd.NewMetadata(map[string]any{
		"mode":             "tls",
		"handshakeTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init dot: %v", err)
	}
	defer dot.Close()

	silentDoT, err := net.DialTimeout("tcp", dot.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial dot silent: %v", err)
	}
	defer silentDoT.Close()
	_ = silentDoT.SetReadDeadline(time.Now().Add(2 * time.Second))
	dotStart := time.Now()
	if _, err := silentDoT.Read(make([]byte, 16)); err == nil {
		t.Fatalf("expected DoT slow-loris client to be closed on handshakeTimeout")
	}
	if elapsed := time.Since(dotStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("DoT slow-loris close took %v, want < 1.5s", elapsed)
	}

	// 2. DoH (mode=https): default HTTP bounds + slow-loris TLS timeout + 64 KiB POST cap + Close() non-deadlock.
	doh := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(tlsCfg.Clone()),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := doh.Init(xmd.NewMetadata(map[string]any{
		"mode":              "https",
		"readHeaderTimeout": "120ms",
	})); err != nil {
		t.Fatalf("init doh: %v", err)
	}
	dl := doh.(*dnsListener)
	ds := dl.server.(*dohServer)
	if ds.server.ReadHeaderTimeout != 120*time.Millisecond {
		t.Fatalf("DoH ReadHeaderTimeout = %v, want 120ms", ds.server.ReadHeaderTimeout)
	}
	if ds.server.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("DoH IdleTimeout = %v, want %v", ds.server.IdleTimeout, defaultIdleTimeout)
	}
	if ds.server.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("DoH MaxHeaderBytes = %d, want %d", ds.server.MaxHeaderBytes, defaultMaxHeaderBytes)
	}

	// Slow-loris TLS probe on DoH port closes promptly.
	silentDoH, err := net.DialTimeout("tcp", doh.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial doh silent: %v", err)
	}
	defer silentDoH.Close()
	_ = silentDoH.SetReadDeadline(time.Now().Add(2 * time.Second))
	dohStart := time.Now()
	if _, err := silentDoH.Read(make([]byte, 16)); err == nil {
		t.Fatalf("expected DoH slow-loris client to be closed")
	}
	if elapsed := time.Since(dohStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("DoH slow-loris close took %v, want < 1.5s", elapsed)
	}

	// Oversized DoH POST body (> maxDoHMessageBytes) returns 413 instead of OOM.
	oversizedBody := bytes.Repeat([]byte{0x41}, maxDoHMessageBytes+1024)
	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(oversizedBody))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	dl.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized DoH POST status = %d, want 413", rec.Code)
	}

	// Queued DoH request waiting in serve() must unblock cleanly when doh.Close() is called (no deadlock!).
	msg := new(mdns.Msg)
	msg.SetQuestion("example.com.", mdns.TypeA)
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack dns msg: %v", err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		qReq := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
		qReq.Header.Set("Content-Type", "application/dns-message")
		qRec := httptest.NewRecorder()
		dl.ServeHTTP(qRec, qReq)
	}()

	waitDeadline := time.Now().Add(2 * time.Second)
	for len(dl.cqueue) == 0 && time.Now().Before(waitDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(dl.cqueue) == 0 {
		t.Fatalf("expected DoH request queued in cqueue")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- doh.Close()
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("doh.Close() deadlocked with queued request")
	}
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("queued ServeHTTP did not unblock after doh.Close()")
	}
	if _, err := doh.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
