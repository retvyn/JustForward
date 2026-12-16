package http

import (
	"io"
	"net"
	"net/http"
	"sync"
	"testing"

	xlogger "github.com/go-gost/x/logger"
)

func TestObfsHTTPHandshakeConcurrentHeaderSafeAndBoundedPayload(t *testing.T) {
	sharedHeader := http.Header{
		"X-Custom": []string{"val"},
	}

	// 1. 16 concurrent handshakes sharing sharedHeader must never race or mutate it.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli, srv := net.Pipe()
			defer cli.Close()
			defer srv.Close()

			go func() {
				_, _ = cli.Write([]byte(
					"GET / HTTP/1.1\r\n" +
						"Host: example.com\r\n" +
						"Upgrade: websocket\r\n" +
						"Connection: Upgrade\r\n" +
						"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
				))
				_, _ = io.Copy(io.Discard, cli)
			}()

			oc := &obfsHTTPConn{
				Conn:   srv,
				header: sharedHeader,
				logger: xlogger.Nop(),
			}
			if err := oc.Handshake(); err != nil {
				t.Errorf("concurrent handshake failed: %v", err)
			}
			_ = srv.Close()
		}()
	}
	wg.Wait()

	if sharedHeader.Get("Date") != "" || sharedHeader.Get("Upgrade") != "" {
		t.Fatalf("sharedHeader was mutated during concurrent handshakes: %v", sharedHeader)
	}

	// 2. Oversized Content-Length (> 64 KiB) must be rejected immediately without OOM.
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()
	go func() {
		_, _ = cli.Write([]byte(
			"GET / HTTP/1.1\r\n" +
				"Host: example.com\r\n" +
				"Upgrade: websocket\r\n" +
				"Content-Length: 10485760\r\n\r\n",
		))
	}()
	oc := &obfsHTTPConn{
		Conn:   srv,
		logger: xlogger.Nop(),
	}
	if err := oc.Handshake(); err == nil {
		t.Fatalf("expected oversized obfs HTTP handshake Content-Length to be rejected")
	}
}
