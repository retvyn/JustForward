package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

func generateWave6SelfSignedTLS(t *testing.T) (*tls.Config, *tls.Config) {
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
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}},
		&tls.Config{InsecureSkipVerify: true}
}

func TestTLSListenerSlowLorisHandshakeTimeout(t *testing.T) {
	serverCfg, _ := generateWave6SelfSignedTLS(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln := NewListenerWithTimeout(rawLn, serverCfg, 120*time.Millisecond)
	defer ln.Close()

	// Silent slow-loris client connects and never sends ClientHello.
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer srvConn.Close()

	start := time.Now()
	buf := make([]byte, 16)
	_, err = srvConn.Read(buf)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected handshake timeout error for silent client, got nil")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout error, got %T: %v", err, err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("slow-loris TLS handshake took %v, want < 2s", elapsed)
	}
}

func TestTLSListenerHonorsCallerDeadlineAndValidHandshake(t *testing.T) {
	serverCfg, clientCfg := generateWave6SelfSignedTLS(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln := NewListenerWithTimeout(rawLn, serverCfg, 5*time.Second)
	defer ln.Close()

	// 1. Caller deadline shorter than listener handshakeTimeout must win.
	silentClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial silent: %v", err)
	}
	defer silentClient.Close()

	srvSilent, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept silent: %v", err)
	}
	defer srvSilent.Close()

	_ = srvSilent.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	start := time.Now()
	_, err = srvSilent.Read(make([]byte, 8))
	elapsed := time.Since(start)
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected caller read deadline timeout, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("caller deadline took %v, expected ~80ms instead of 5s handshakeTimeout", elapsed)
	}

	// 2. Valid TLS handshake + concurrent Read/Write succeeds cleanly.
	errCh := make(chan error, 1)
	go func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		if _, err := c.Write([]byte("ping")); err != nil {
			errCh <- err
			return
		}
		reply := make([]byte, 4)
		if _, err := io.ReadFull(c, reply); err != nil {
			errCh <- err
			return
		}
		if string(reply) != "pong" {
			errCh <- errors.New("unexpected reply: " + string(reply))
			return
		}
		errCh <- nil
	}()

	srvValid, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept valid: %v", err)
	}
	defer srvValid.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	var writeErr error
	go func() {
		defer wg.Done()
		_, writeErr = srvValid.Write([]byte("pong"))
	}()

	got := make([]byte, 4)
	if _, err := io.ReadFull(srvValid, got); err != nil {
		t.Fatalf("server read: %v", err)
	}
	wg.Wait()
	if writeErr != nil {
		t.Fatalf("server write: %v", writeErr)
	}
	if string(got) != "ping" {
		t.Fatalf("server read %q, want %q", got, "ping")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client error: %v", err)
	}
}
