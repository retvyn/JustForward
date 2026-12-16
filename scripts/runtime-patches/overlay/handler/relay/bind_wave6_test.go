package relay

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/go-gost/core/handler"
	"github.com/go-gost/relay"
	"github.com/go-gost/x/internal/util/mux"
	xrecorder "github.com/go-gost/x/recorder"
)

func TestRelayBindTCPCancelsOnContextDone(t *testing.T) {
	rh := &relayHandler{
		options: handler.Options{
			Service: "test-relay-bind",
			Logger:  &testLogger{},
		},
	}
	rh.parseMetadata(testMD(map[string]any{"bind": true}))

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ro := &xrecorder.HandlerRecorderObject{}
	errCh := make(chan error, 1)
	go func() {
		errCh <- rh.bindTCP(ctx, serverConn, "tcp", "127.0.0.1:0", ro, &testLogger{})
	}()

	// Read relay.Response written by bindTCP to learn the bound address.
	var resp relay.Response
	if _, err := resp.ReadFrom(clientConn); err != nil {
		t.Fatalf("read bind response: %v", err)
	}
	if resp.Status != relay.StatusOK {
		t.Fatalf("bind status = %d, want StatusOK", resp.Status)
	}
	if len(resp.Features) == 0 {
		t.Fatalf("missing AddrFeature in bind response")
	}
	af, ok := resp.Features[0].(*relay.AddrFeature)
	if !ok {
		t.Fatalf("feature[0] type = %T, want *relay.AddrFeature", resp.Features[0])
	}
	boundAddr := net.JoinHostPort(af.Host, strconv.Itoa(int(af.Port)))

	// Complete mux upgrade on client side so bindTCP enters srv.Serve().
	clientMux, err := mux.ServerSession(clientConn, nil)
	if err != nil {
		t.Fatalf("client mux server session: %v", err)
	}
	defer clientMux.Close()

	// Confirm the bound TCP port is actively accepting connections.
	probe, err := net.DialTimeout("tcp", boundAddr, time.Second)
	if err != nil {
		t.Fatalf("dial bound port %s: %v", boundAddr, err)
	}
	probe.Close()

	// Cancel ctx: bindTCP must tear down srv + mux session and release boundAddr promptly.
	cancelStart := time.Now()
	cancel()
	select {
	case <-errCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("bindTCP did not return on ctx.Done() within 2s (leaked listener/session)")
	}
	if elapsed := time.Since(cancelStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("bindTCP cancel took %v, want < 1.5s", elapsed)
	}

	// Verify the bound TCP port is closed.
	if c, err := net.DialTimeout("tcp", boundAddr, 200*time.Millisecond); err == nil {
		c.Close()
		t.Fatalf("bound TCP port %s is still accepting connections after ctx cancel", boundAddr)
	}
}
