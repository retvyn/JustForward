package entrypoint

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	xhttp "github.com/go-gost/x/internal/net/http"
	xlogger "github.com/go-gost/x/logger"
)

func TestEntrypointDefaultTimeoutSlowLorisAndOversizedHTTPHeader(t *testing.T) {
	// 1. New() with ReadTimeout <= 0 must default to 15s (matching doc comment).
	epDef := New(&Config{Logger: xlogger.Nop()}, nil)
	if epDef.readTimeout != defaultReadTimeout {
		t.Fatalf("default readTimeout = %v, want %v", epDef.readTimeout, defaultReadTimeout)
	}

	ep := New(&Config{
		Logger:      xlogger.Nop(),
		ReadTimeout: 100 * time.Millisecond,
	}, nil)

	// 2. Slow-loris 0-byte stall must time out on initial Peek(1).
	p1, p2 := net.Pipe()
	defer p1.Close()
	start := time.Now()
	err := ep.Handle(context.Background(), p2)
	if err == nil {
		t.Fatalf("expected timeout on 0-byte entrypoint conn")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("peek timeout took too long: %v", time.Since(start))
	}

	// 3. Oversized HTTP header (>64 KiB) must fail fast with ErrHeaderTooLarge.
	h1, h2 := net.Pipe()
	defer h1.Close()
	go func() {
		_, _ = h1.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: " +
			strings.Repeat("q", xhttp.DefaultMaxHeaderBytes+2048) + "\r\n\r\n"))
		_ = h1.Close()
	}()
	if err := ep.Handle(context.Background(), h2); !errors.Is(err, xhttp.ErrHeaderTooLarge) {
		t.Fatalf("oversized entrypoint HTTP header err = %v, want ErrHeaderTooLarge", err)
	}

	// 4. Slow-loris TLS ClientHello after 0x16 must time out cleanly.
	t1, t2 := net.Pipe()
	defer t1.Close()
	go func() {
		_, _ = t1.Write([]byte{0x16, 0x03, 0x01, 0x02, 0x00})
	}()
	start = time.Now()
	err = ep.Handle(context.Background(), t2)
	if err == nil {
		t.Fatalf("expected timeout on truncated TLS ClientHello")
	}
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net timeout error on TLS ClientHello, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("TLS ClientHello timeout took too long: %v", time.Since(start))
	}
}
