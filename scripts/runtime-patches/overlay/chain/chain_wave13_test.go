package chain

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	core_chain "github.com/go-gost/core/chain"
	core_hop "github.com/go-gost/core/hop"
)

type blockingProbeRoute struct {
	dialStarted chan struct{}
	dialCanceled atomic.Bool
}

func (r *blockingProbeRoute) Dial(ctx context.Context, network, address string, opts ...core_chain.DialOption) (net.Conn, error) {
	select {
	case <-r.dialStarted:
	default:
		close(r.dialStarted)
	}
	<-ctx.Done()
	r.dialCanceled.Store(true)
	return nil, ctx.Err()
}

func (r *blockingProbeRoute) Bind(ctx context.Context, network, address string, opts ...core_chain.BindOption) (net.Listener, error) {
	return nil, context.Canceled
}

func (r *blockingProbeRoute) Nodes() []*core_chain.Node { return nil }

type blockingProbeChainer struct {
	route *blockingProbeRoute
}

func (c *blockingProbeChainer) Route(ctx context.Context, network, address string, opts ...core_chain.RouteOption) core_chain.Route {
	return c.route
}

type countingCloseHop struct {
	closes atomic.Int32
}

func (h *countingCloseHop) Select(ctx context.Context, opts ...core_hop.SelectOption) *core_chain.Node {
	return nil
}

func (h *countingCloseHop) Close() error {
	h.closes.Add(1)
	return nil
}

func TestChainGroupCloseCancelsInFlightProbeDialAndIdempotentChainClose(t *testing.T) {
	rt := &blockingProbeRoute{dialStarted: make(chan struct{})}
	chainer := &blockingProbeChainer{route: rt}
	entry := NewChainEntry(chainer, nil, &core_chain.ProbeConfig{
		Type:     core_chain.ProbeTypeTCP,
		Addr:     "192.0.2.1:443",
		Interval: 30 * time.Second,
		Timeout:  30 * time.Second,
	})

	// Include a nil entry to verify nil filtering does not panic.
	g := NewChainGroup().WithGroupEntries(nil, entry)

	select {
	case <-rt.dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("probe dial did not start")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- g.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("chainGroup.Close failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("chainGroup.Close blocked instead of cancelling in-flight probe Dial")
	}

	if !rt.dialCanceled.Load() {
		t.Fatal("expected in-flight probe Dial context to be cancelled on Close")
	}
	if got := entry.Marker().Count(); got != 0 {
		t.Fatalf("shutdown cancellation must not spuriously mark healthy chain failed; count=%d", got)
	}

	// Chain.Close must be idempotent across owned hops.
	h := &countingCloseHop{}
	c := NewChain("wave13-chain")
	c.AddHop(h)
	_ = c.Close()
	_ = c.Close()
	if got := h.closes.Load(); got != 1 {
		t.Fatalf("expected owned hop Close once, got %d", got)
	}
}
