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
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xmd "github.com/go-gost/x/metadata"
)

func selfSignedWave17TLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
}

func TestQUICListenerWave17NilSafetyAndCloseReleasesUDPSocket(t *testing.T) {
	var nilLn *quicListener
	if nilLn.Addr() != nil {
		t.Fatalf("nil Addr must be nil")
	}
	if _, err := nilLn.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("nil Accept = %v, want ErrClosed", err)
	}
	if err := nilLn.Close(); err != nil {
		t.Fatalf("nil Close = %v", err)
	}

	// Nil logger & nil option must work and Close must release the bound UDP socket port.
	ln := NewListener(
		nil,
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(selfSignedWave17TLSConfig(t)),
	)
	if err := ln.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init quic listener: %v", err)
	}
	boundAddr := ln.Addr().(*net.UDPAddr)

	if err := ln.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want ErrClosed", err)
	}

	// Re-binding the exact same UDP port must succeed immediately because Close() closed pc.
	rebound, err := net.ListenUDP("udp4", boundAddr)
	if err != nil {
		t.Fatalf("UDP socket leaked after quicListener.Close() (port %s busy): %v", boundAddr, err)
	}
	_ = rebound.Close()
}
