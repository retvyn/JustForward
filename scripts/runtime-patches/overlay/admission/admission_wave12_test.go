package admission

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
)

type countingAdmissionLoader struct {
	content string
	closes  atomic.Int32
}

func (l *countingAdmissionLoader) Load(ctx context.Context) (io.Reader, error) {
	return strings.NewReader(l.content), nil
}

func (l *countingAdmissionLoader) Close() error {
	l.closes.Add(1)
	return nil
}

func TestAdmissionSyncStaticInitNoAliasingAndIdempotentClose(t *testing.T) {
	ctx := context.Background()

	// Static matchers must be active immediately with zero sleep.
	adm := NewAdmission(
		WhitelistOption(true),
		MatchersOption([]string{"10.1.2.3"}),
	).(*localAdmission)
	if !adm.Admit(ctx, "tcp", "10.1.2.3:443") {
		t.Fatal("expected whitelisted static IP to be admitted immediately")
	}
	if adm.Admit(ctx, "tcp", "10.1.2.4:443") {
		t.Fatal("expected non-whitelisted IP to be denied immediately")
	}

	// Double Close must be idempotent and clear matchers without panicking on later Admit.
	_ = adm.Close()
	_ = adm.Close()
	if adm.Admit(ctx, "tcp", "10.1.2.3:443") {
		t.Fatal("expected closed whitelist admission to deny after matchers reset")
	}

	// Slice with spare capacity must not have its backing array mutated by reload().
	backing := make([]string, 2, 4)
	backing[0] = "192.0.2.1"
	backing[1] = "SENTINEL"
	staticSlice := backing[:1]

	ldr := &countingAdmissionLoader{content: "198.51.100.1\n"}
	dyn := NewAdmission(
		MatchersOption(staticSlice),
		FileLoaderOption(ldr),
	).(*localAdmission)
	if err := dyn.reload(ctx); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if backing[1] != "SENTINEL" {
		t.Fatalf("reload mutated caller backing array: got %q, want SENTINEL", backing[1])
	}
	if dyn.Admit(ctx, "tcp", "198.51.100.1:80") {
		t.Fatal("expected dynamically loaded IP to be denied in blacklist mode")
	}

	_ = dyn.Close()
	_ = dyn.Close()
	if got := ldr.closes.Load(); got != 1 {
		t.Fatalf("expected fileLoader.Close once, got %d", got)
	}
}
