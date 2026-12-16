package local

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
	xmd "github.com/go-gost/x/metadata"
	xrecorder "github.com/go-gost/x/recorder"
)

func TestHandleRawDatagramZeroReadTimeoutSucceedsAndHonorsContextDeadline(t *testing.T) {
	// 1. With readTimeout == 0 and no ctx deadline, handleRawDatagram must NOT set
	// an immediate deadline (time.Now()+0) that fails reads with os.ErrDeadlineExceeded.
	srvEnd, cliEnd := net.Pipe()
	defer srvEnd.Close()
	defer cliEnd.Close()

	go func() {
		buf := make([]byte, 32)
		n, err := cliEnd.Read(buf)
		if err != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
		_, _ = cliEnd.Write(append([]byte("ECHO:"), buf[:n]...))
	}()

	h := newInitdHandler(withRouter(&mockRouter{
		opts: &chain.RouterOptions{},
		dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
			return srvEnd, nil
		},
	}))
	if err := h.Init(xmd.NewMetadata(map[string]any{
		"readTimeout": "0s",
	})); err != nil {
		t.Fatalf("Init: %v", err)
	}
	h.md.readTimeout = 0
	h.Forward(&mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("udp-upstream", "127.0.0.1:5353")
		},
	})

	in := newStringConn([]byte("PING"))
	ro := &xrecorder.HandlerRecorderObject{}
	if err := h.handleRawDatagram(context.Background(), in, ro, nopLog(), "udp"); err != nil {
		t.Fatalf("handleRawDatagram with readTimeout=0 failed: %v", err)
	}
	if got := in.writeBuf.String(); got != "ECHO:PING" {
		t.Fatalf("written response = %q, want %q", got, "ECHO:PING")
	}

	// 2. With readTimeout == 0 and a bounded ctx deadline, a silent upstream times out promptly.
	silentSrv, silentCli := net.Pipe()
	defer silentSrv.Close()
	defer silentCli.Close()
	go func() {
		buf := make([]byte, 32)
		_, _ = silentCli.Read(buf) // consume request, never reply
	}()

	h2 := newInitdHandler(withRouter(&mockRouter{
		opts: &chain.RouterOptions{},
		dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
			return silentSrv, nil
		},
	}))
	h2.md.readTimeout = 0
	h2.Forward(&mockHop{
		selectFn: func(ctx context.Context, opts ...hop.SelectOption) *chain.Node {
			return chain.NewNode("udp-silent", "127.0.0.1:5354")
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := h2.handleRawDatagram(ctx, newStringConn([]byte("PING")), &xrecorder.HandlerRecorderObject{}, nopLog(), "udp")
	if err == nil {
		t.Fatal("expected timeout error from silent upstream under ctx deadline")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("silent upstream timed out too slowly: %v", elapsed)
	}
}
