package quic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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

func testSelfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
		NextProtos: []string{"quic/v1"},
	}
}

func TestQUICListenerConcurrentCloseAndQueueDrain(t *testing.T) {
	// Closing an uninitialized listener must be safe and idempotent.
	uninit := NewListener(listener.LoggerOption(xlogger.Nop()))
	if err := uninit.Close(); err != nil {
		t.Fatalf("close uninit: %v", err)
	}
	if uninit.Addr() != nil {
		t.Fatalf("expected nil Addr on uninitialized listener")
	}

	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(testSelfSignedTLSConfig(t)),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln.Init(xmd.NewMetadata(map[string]any{})); err != nil {
		t.Fatalf("init quic: %v", err)
	}

	ql := ln.(*quicListener)
	c1, c2 := net.Pipe()
	defer c1.Close()
	ql.cqueue <- c2

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ln.Close()
		}()
	}
	wg.Wait()

	if _, err := c1.Read(make([]byte, 8)); err == nil {
		t.Fatalf("expected queued conn in quicListener.cqueue to be closed on Close()")
	}
	if _, err := ln.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
