package ingress

import (
	"context"
	"io"
	"sync/atomic"
	"testing"

	core_ingress "github.com/go-gost/core/ingress"
)

type listerIngressLoader struct {
	lines  []string
	closes atomic.Int32
}

func (l *listerIngressLoader) Load(ctx context.Context) (io.Reader, error) {
	return nil, nil
}

func (l *listerIngressLoader) List(ctx context.Context) ([]string, error) {
	return l.lines, nil
}

func (l *listerIngressLoader) Close() error {
	l.closes.Add(1)
	return nil
}

func TestIngressSyncStaticInitNilRuleNoPanicAndIdempotentClose(t *testing.T) {
	ctx := context.Background()

	// Static rules (including nil entries) must load synchronously without panic.
	ing := NewIngress(
		RulesOption([]*core_ingress.Rule{
			nil,
			{Hostname: "api.example.test", Endpoint: "ep-1"},
		}),
	).(*localIngress)
	rule := ing.GetRule(ctx, "api.example.test:443")
	if rule == nil || rule.Endpoint != "ep-1" {
		t.Fatalf("expected immediate static rule ep-1, got %+v", rule)
	}

	// Close clears rules and is idempotent.
	_ = ing.Close()
	_ = ing.Close()
	if got := ing.GetRule(ctx, "api.example.test"); got != nil {
		t.Fatalf("expected nil rule after Close, got %+v", got)
	}

	// Lister returning comment/blank/invalid lines (where parseLine returns nil) must not panic.
	ldr := &listerIngressLoader{
		lines: []string{"# comment line", "   ", "single-token", "web.example.test ep-web"},
	}
	dyn := NewIngress(FileLoaderOption(ldr)).(*localIngress)
	if err := dyn.reload(ctx); err != nil {
		t.Fatalf("reload with comment/blank lines failed: %v", err)
	}
	if got := dyn.GetRule(ctx, "web.example.test"); got == nil || got.Endpoint != "ep-web" {
		t.Fatalf("expected web.example.test -> ep-web, got %+v", got)
	}
	_ = dyn.Close()
	_ = dyn.Close()
	if got := ldr.closes.Load(); got != 1 {
		t.Fatalf("expected fileLoader.Close once, got %d", got)
	}
}
