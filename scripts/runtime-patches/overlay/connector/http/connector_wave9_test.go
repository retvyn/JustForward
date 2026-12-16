package http

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/connector"
	xhttp "github.com/go-gost/x/internal/net/http"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestHTTPConnectorDefaultTimeoutConcurrentHeadersOversizeAndPipelinedBanner(t *testing.T) {
	// 1. Default connectTimeout must be 15s when unset.
	cDef := NewConnector(connector.LoggerOption(xlogger.Nop()))
	if err := cDef.Init(xmd.NewMetadata(map[string]any{})); err != nil {
		t.Fatalf("init default: %v", err)
	}
	if got := cDef.(*httpConnector).md.connectTimeout; got != defaultConnectTimeout {
		t.Fatalf("default connectTimeout = %v, want %v", got, defaultConnectTimeout)
	}

	// 2. Slow-loris proxy must time out cleanly within configured timeout.
	c := NewConnector(connector.LoggerOption(xlogger.Nop()))
	if err := c.Init(xmd.NewMetadata(map[string]any{
		"timeout": "100ms",
		"header": map[string]any{
			"X-Client": "wave9",
		},
	})); err != nil {
		t.Fatalf("init: %v", err)
	}

	s1, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	go func() {
		_, _ = io.Copy(io.Discard, s1)
	}()
	start := time.Now()
	_, err := c.Connect(context.Background(), s2, "tcp", "example.com:443")
	if err == nil {
		t.Fatalf("expected timeout on silent CONNECT proxy")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(start))
	}

	// 3. Oversized CONNECT response header (>64 KiB) must fail fast with ErrHeaderTooLarge.
	o1, o2 := net.Pipe()
	defer o1.Close()
	defer o2.Close()
	go func() {
		_, _ = http.ReadRequest(bufio.NewReader(o1))
		_, _ = o1.Write([]byte("HTTP/1.1 200 Connection established\r\nX-Big: " +
			strings.Repeat("x", xhttp.DefaultMaxHeaderBytes+2048) + "\r\n\r\n"))
		_ = o1.Close()
	}()
	if _, err := c.Connect(context.Background(), o2, "tcp", "example.com:443"); !errors.Is(err, xhttp.ErrHeaderTooLarge) {
		t.Fatalf("oversized CONNECT response err = %v, want ErrHeaderTooLarge", err)
	}

	// 4. Concurrent Connect with custom header must not mutate c.md.header AND must
	// preserve pipelined server bytes arriving right after "200 Connection established".
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p1, p2 := net.Pipe()
			defer p1.Close()
			go func() {
				_, _ = http.ReadRequest(bufio.NewReader(p1))
				_, _ = p1.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-Wave9\r\n"))
			}()
			gotConn, cerr := c.Connect(context.Background(), p2, "tcp", "example.com:22")
			if cerr != nil {
				p2.Close()
				errs <- cerr
				return
			}
			defer gotConn.Close()
			buf := make([]byte, len("SSH-2.0-Wave9\r\n"))
			if _, rerr := io.ReadFull(gotConn, buf); rerr != nil {
				errs <- rerr
				return
			}
			if string(buf) != "SSH-2.0-Wave9\r\n" {
				errs <- errors.New("pipelined banner mismatch: " + string(buf))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for cerr := range errs {
		t.Fatalf("concurrent connect failed: %v", cerr)
	}
	if c.(*httpConnector).md.header.Get("Proxy-Connection") != "" {
		t.Fatalf("shared c.md.header was mutated with Proxy-Connection")
	}
}
