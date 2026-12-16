package hop

import (
	"context"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	xctx "github.com/go-gost/x/ctx"
	ictx "github.com/go-gost/x/internal/ctx"
	xselector "github.com/go-gost/x/selector"
)

func TestChainHopSelect_AllFailedLastResortRotatesInsteadOfPinningFirst(t *testing.T) {
	t.Run("round_robin", func(t *testing.T) {
		n0 := chain.NewNode("n0", "10.0.0.1:443")
		n1 := chain.NewNode("n1", "10.0.0.2:443")
		n2 := chain.NewNode("n2", "10.0.0.3:443")
		for _, n := range []*chain.Node{n0, n1, n2} {
			for range 3 {
				n.Marker().Mark()
			}
		}

		sel := xselector.NewSelector(
			xselector.RoundRobinStrategy[*chain.Node](),
			xselector.FailFilter[*chain.Node](3, 15*time.Second),
			xselector.BackupFilter[*chain.Node](),
		)
		h := NewHop(
			NodeOption(n0, n1, n2),
			SelectorOption(sel),
			FailFilterSettingsOption(3, 15*time.Second),
		)
		defer h.(*chainHop).Close()

		seen := map[string]int{}
		for range 6 {
			got := h.Select(context.Background())
			if got == nil {
				t.Fatal("expected non-nil last-resort node")
			}
			seen[got.Name]++
		}
		if seen["n0"] != 2 || seen["n1"] != 2 || seen["n2"] != 2 {
			t.Fatalf("expected balanced last-resort rotation across all 3 failed nodes, got %v", seen)
		}
	})

	t.Run("justforward_failover_selector", func(t *testing.T) {
		n0 := chain.NewNode("n0", "10.0.0.1:443")
		n1 := chain.NewNode("n1", "10.0.0.2:443")
		for _, n := range []*chain.Node{n0, n1} {
			for range 2 {
				n.Marker().Mark()
			}
		}

		h := NewHop(
			NodeOption(n0, n1),
			SelectorOption(xselector.JustForwardFailoverNodeSelector(2, 5*time.Second)),
			FailFilterSettingsOption(2, 5*time.Second),
		)
		defer h.(*chainHop).Close()

		seen := map[string]int{}
		for range 4 {
			got := h.Select(context.Background())
			if got == nil {
				t.Fatal("expected non-nil failover last-resort node")
			}
			seen[got.Name]++
		}
		if seen["n0"] != 2 || seen["n1"] != 2 {
			t.Fatalf("expected JustForwardFailoverNodeSelector rotation across failed nodes, got %v", seen)
		}
	})
}

func TestChainHopSelect_TriedNodesSkipsFailedAttemptBeforeMaxFails(t *testing.T) {
	n0 := chain.NewNode("n0", "10.0.0.1:443")
	n1 := chain.NewNode("n1", "10.0.0.2:443")
	n2 := chain.NewNode("n2", "10.0.0.3:443")

	sel := xselector.NewSelector(
		xselector.HashStrategy[*chain.Node](),
		xselector.FailFilter[*chain.Node](3, 15*time.Second),
		xselector.BackupFilter[*chain.Node](),
	)
	h := NewHop(
		NodeOption(n0, n1, n2),
		SelectorOption(sel),
		FailFilterSettingsOption(3, 15*time.Second),
	)
	defer h.(*chainHop).Close()

	baseCtx := xctx.ContextWithHash(context.Background(), &xctx.Hash{Source: "203.0.113.10"})
	first := h.Select(baseCtx)
	if first == nil {
		t.Fatal("expected initial hashed node")
	}
	// Simulate 1 failure (< maxFails=3): node is not globally evicted yet.
	first.Marker().Mark()

	tried := map[*chain.Node]struct{}{first: {}}
	second := h.Select(ictx.ContextWithTriedNodes(baseCtx, tried))
	if second == nil || second == first {
		t.Fatalf("expected retry to select an untried node instead of %v, got %v", first, second)
	}

	tried[second] = struct{}{}
	third := h.Select(ictx.ContextWithTriedNodes(baseCtx, tried))
	if third == nil || third == first || third == second {
		t.Fatalf("expected third retry to select the remaining untried node, got %v", third)
	}

	// When every node is already in tried, fall back instead of returning nil (which would bypass the hop).
	tried[third] = struct{}{}
	fallback := h.Select(ictx.ContextWithTriedNodes(baseCtx, tried))
	if fallback == nil {
		t.Fatal("expected fallback node when all candidates are in tried")
	}
}
