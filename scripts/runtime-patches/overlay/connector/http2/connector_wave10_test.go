package http2

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/go-gost/core/connector"
	ictx "github.com/go-gost/x/internal/ctx"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type ctxConn struct {
	net.Conn
	ctx context.Context
}

func (c *ctxConn) Context() context.Context {
	return c.ctx
}

func TestHTTP2ConnectorDefaultTimeoutAndConcurrentCustomHeaderClone(t *testing.T) {
	c := NewConnector(
		connector.AuthOption(url.UserPassword("alice", "secret")),
		connector.LoggerOption(xlogger.Nop()),
	)
	if err := c.Init(xmd.NewMetadata(map[string]any{
		"header": map[string]any{
			"X-Custom": "wave10",
		},
	})); err != nil {
		t.Fatalf("init: %v", err)
	}
	hc := c.(*http2Connector)
	if hc.md.connectTimeout != defaultConnectTimeout {
		t.Fatalf("default connectTimeout = %v, want %v", hc.md.connectTimeout, defaultConnectTimeout)
	}

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     http.Header{},
			}, nil
		}),
	}
	mdCtx := ictx.ContextWithMetadata(context.Background(), xmd.NewMetadata(map[string]any{
		"client": client,
	}))

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p1, p2 := net.Pipe()
			defer p1.Close()
			defer p2.Close()
			got, err := c.Connect(context.Background(), &ctxConn{Conn: p2, ctx: mdCtx}, "tcp", "example.com:443")
			if err == nil && got != nil {
				_ = got.Close()
			}
		}()
	}
	wg.Wait()

	if hc.md.header.Get("Proxy-Authorization") != "" {
		t.Fatalf("shared c.md.header was mutated with Proxy-Authorization")
	}
}
