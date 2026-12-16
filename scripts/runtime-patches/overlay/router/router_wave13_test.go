package router

import (
	"context"
	"io"
	"sync/atomic"
	"testing"

	core_router "github.com/go-gost/core/router"
)

type listerRouteLoader struct {
	lines  []string
	closes atomic.Int32
}

func (l *listerRouteLoader) Load(ctx context.Context) (io.Reader, error) {
	return nil, nil
}

func (l *listerRouteLoader) List(ctx context.Context) ([]string, error) {
	return l.lines, nil
}

func (l *listerRouteLoader) Close() error {
	l.closes.Add(1)
	return nil
}

func TestRouterReloadNoAliasingNilListerLineSafeAndIdempotentClose(t *testing.T) {
	ctx := context.Background()

	sentinel := ParseRoute("198.51.100.0/24", "198.51.100.1")
	backing := make([]*core_router.Route, 2, 4)
	backing[0] = ParseRoute("10.0.0.0/16", "10.0.0.1")
	backing[1] = sentinel
	staticRoutes := backing[:1]

	ldr := &listerRouteLoader{
		lines: []string{"# comment", "   ", "badline", "10.1.0.0/16 10.1.0.1"},
	}

	r := NewRouter(
		RoutesOption(staticRoutes),
		FileLoaderOption(ldr),
		NoSysRouteOption(),
	).(*localRouter)

	if backing[1] != sentinel {
		t.Fatalf("router reload mutated caller backing array: got %+v, want sentinel", backing[1])
	}

	if got := r.GetRoute(ctx, "10.1.2.3"); got == nil || got.Gateway != "10.1.0.1" {
		t.Fatalf("expected loaded CIDR route 10.1.0.1, got %+v", got)
	}
	if got := r.GetRoute(ctx, "192.0.2.9"); got != nil {
		t.Fatalf("expected nil for unmatched IP, got %+v", got)
	}

	// Idempotent Close closes loader once and clears routes.
	_ = r.Close()
	_ = r.Close()
	if got := ldr.closes.Load(); got != 1 {
		t.Fatalf("expected fileLoader.Close once, got %d", got)
	}
	if got := r.GetRoute(ctx, "10.1.2.3"); got != nil {
		t.Fatalf("expected nil route after Close, got %+v", got)
	}

	var nilRouter *localRouter
	if err := nilRouter.Close(); err != nil {
		t.Fatalf("nil router Close error: %v", err)
	}
}
