package http

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/handler"
	xhttp "github.com/go-gost/x/internal/net/http"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestHTTPHandlerSlowLorisHeaderTimeoutAndOversizedHeaderRejection(t *testing.T) {
	// 1. Slow-loris incomplete HTTP request must time out within readTimeout.
	h := NewHandler(handler.LoggerOption(xlogger.Nop()))
	if err := h.Init(xmd.NewMetadata(map[string]any{
		"readTimeout": "100ms",
	})); err != nil {
		t.Fatalf("init: %v", err)
	}
	defer h.(*httpHandler).Close()

	c1, c2 := net.Pipe()
	defer c1.Close()
	go func() {
		_, _ = c1.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"))
	}()

	start := time.Now()
	err := h.Handle(context.Background(), c2)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected timeout error on slow-loris HTTP request, got nil")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("slow-loris timeout took too long: %v", elapsed)
	}

	// 2. Oversized HTTP header (>64 KiB) must fail fast with ErrHeaderTooLarge.
	o1, o2 := net.Pipe()
	defer o1.Close()
	go func() {
		_, _ = o1.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Pad: " +
			strings.Repeat("a", xhttp.DefaultMaxHeaderBytes+2048) + "\r\n\r\n"))
		_ = o1.Close()
	}()
	if err := h.Handle(context.Background(), o2); !errors.Is(err, xhttp.ErrHeaderTooLarge) {
		t.Fatalf("oversized header err = %v, want ErrHeaderTooLarge", err)
	}
}

func TestHTTPHandlerConcurrentCustomHeaderNoMutationAndMITMCertPoolWired(t *testing.T) {
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	crtPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	h := NewHandler(handler.LoggerOption(xlogger.Nop()))
	if err := h.Init(xmd.NewMetadata(map[string]any{
		"readTimeout":  "200ms",
		"mitm.certFile": crtPath,
		"mitm.keyFile":  keyPath,
		"header": map[string]any{
			"X-Wave9": "ok",
		},
	})); err != nil {
		t.Fatalf("init: %v", err)
	}
	hh := h.(*httpHandler)
	defer hh.Close()

	// Regression: Init previously built h.sniffer before initializing h.certPool.
	if hh.certPool == nil || hh.sniffer.CertPool == nil {
		t.Fatalf("expected MITM certPool to be wired into h.sniffer.CertPool")
	}

	// Regression: concurrent handleRequest must clone h.md.header instead of mutating it.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			defer c1.Close()
			go func() {
				_, _ = c1.Write([]byte("CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"))
				_, _ = io.Copy(io.Discard, c1)
			}()
			_ = h.Handle(context.Background(), c2)
		}()
	}
	wg.Wait()

	if hh.md.header.Get("Proxy-Agent") != "" {
		t.Fatalf("shared h.md.header was mutated with Proxy-Agent=%q", hh.md.header.Get("Proxy-Agent"))
	}
}
