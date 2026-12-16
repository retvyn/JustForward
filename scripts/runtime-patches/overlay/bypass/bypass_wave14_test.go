package bypass

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-gost/core/bypass"
)

type wave14CountLoader struct {
	data   string
	closes atomic.Int32
}

func (l *wave14CountLoader) Load(ctx context.Context) (io.Reader, error) {
	return strings.NewReader(l.data), nil
}

func (l *wave14CountLoader) Close() error {
	l.closes.Add(1)
	return nil
}

func TestBypassWave14SliceCloningIdempotentCloseAndNilGroupSafety(t *testing.T) {
	// 1. Caller slice mutation after NewBypass must not alias options.matchers.
	srcMatchers := []string{"10.0.0.1"}
	fl := &wave14CountLoader{data: "192.168.1.1\n"}
	bp := NewBypass(
		MatchersOption(srcMatchers),
		FileLoaderOption(fl),
	)
	lb := bp.(*localBypass)
	srcMatchers[0] = "203.0.113.99"

	if err := lb.reload(context.Background()); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if !lb.Contains(context.Background(), "tcp", "10.0.0.1") {
		t.Fatal("expected original matcher 10.0.0.1 to remain active after caller slice mutation")
	}
	if lb.Contains(context.Background(), "tcp", "203.0.113.99") {
		t.Fatal("caller slice mutation leaked into localBypass matchers")
	}

	// 2. Nil receiver Close() and IsWhitelist() must not panic.
	var nilLB *localBypass
	if err := nilLB.Close(); err != nil {
		t.Fatalf("nil Close returned error: %v", err)
	}
	if nilLB.IsWhitelist() {
		t.Fatal("nil IsWhitelist should be false")
	}

	// 3. Close() is idempotent (closes loader once), clears patterns, and blocks late reload resurrection.
	if err := lb.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := lb.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if got := fl.closes.Load(); got != 1 {
		t.Fatalf("fileLoader closed %d times, want 1", got)
	}
	if lb.Contains(context.Background(), "tcp", "10.0.0.1") {
		t.Fatal("patterns were not cleared on Close()")
	}
	if err := lb.reload(context.Background()); err != nil {
		t.Fatalf("late reload after Close returned unexpected error: %v", err)
	}
	if lb.Contains(context.Background(), "tcp", "10.0.0.1") {
		t.Fatal("late reload resurrected patterns after Close()")
	}

	// 4. BypassGroup filters nil members, clones caller slice, and is nil-receiver safe.
	var nilGrp *bypassGroup
	if nilGrp.Contains(context.Background(), "tcp", "10.0.0.1") {
		t.Fatal("nil bypassGroup Contains should be false")
	}
	if nilGrp.IsWhitelist() {
		t.Fatal("nil bypassGroup IsWhitelist should be false")
	}

	rule := NewBypass(WhitelistOption(true), MatchersOption([]string{"allowed.example"}))
	defer rule.(io.Closer).Close()

	members := []bypass.Bypass{nil, rule, nil}
	grp := BypassGroup(members...)
	members[1] = nil // mutate caller slice after constructing group

	if !grp.IsWhitelist() {
		t.Fatal("expected pure-whitelist group (ignoring nil members) to report IsWhitelist=true")
	}
	if grp.Contains(context.Background(), "tcp", "allowed.example") {
		t.Fatal("whitelisted domain should be proxied (Contains=false)")
	}
	if !grp.Contains(context.Background(), "tcp", "other.example") {
		t.Fatal("non-whitelisted domain should bypass (Contains=true)")
	}

	nilOnly := BypassGroup(nil, nil)
	if nilOnly.IsWhitelist() {
		t.Fatal("nil-only group must report IsWhitelist=false")
	}
	if nilOnly.Contains(context.Background(), "tcp", "any.example") {
		t.Fatal("nil-only group must not bypass")
	}
}
