package grpc

import (
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
)

func TestGRPCListenerConcurrentCloseAndQueueDrain(t *testing.T) {
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(xlogger.Nop()),
	)
	if err := ln.Init(xmd.NewMetadata(map[string]any{
		"insecure": true,
	})); err != nil {
		t.Fatalf("init grpc: %v", err)
	}

	gl := ln.(*grpcListener)
	c1, c2 := net.Pipe()
	defer c1.Close()
	gl.cqueue <- c2

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ln.Close()
		}()
	}
	wg.Wait()

	if _, err := c1.Read(make([]byte, 8)); err == nil {
		t.Fatalf("expected queued conn in grpcListener.cqueue to be closed on Close()")
	}
	if _, err := ln.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want listener.ErrClosed", err)
	}
}
