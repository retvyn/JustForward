package service

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMetricsServiceHTTPServerHardeningAndOversizedHeader(t *testing.T) {
	svc, err := NewService("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ms := svc.(*metricService)
	if ms.s.ReadHeaderTimeout != defaultReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", ms.s.ReadHeaderTimeout, defaultReadHeaderTimeout)
	}
	if ms.s.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", ms.s.IdleTimeout, defaultIdleTimeout)
	}
	if ms.s.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("MaxHeaderBytes = %d, want %d", ms.s.MaxHeaderBytes, defaultMaxHeaderBytes)
	}

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = ms.Serve()
	}()

	// Oversized HTTP header (> 64 KiB) must be rejected with 431.
	conn, err := net.DialTimeout("tcp", ms.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial metrics: %v", err)
	}
	defer conn.Close()
	bigReq := "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + strings.Repeat("A", 70*1024) + "\r\n\r\n"
	_, _ = conn.Write([]byte(bigReq))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read oversized response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized header status = %d, want 431", resp.StatusCode)
	}

	if ms.IsClosed() {
		t.Fatalf("IsClosed() = true before Close()")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ms.Close()
		}()
	}
	wg.Wait()
	if !ms.IsClosed() {
		t.Fatalf("IsClosed() = false after Close()")
	}
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("Serve() did not exit after Close()")
	}
}
