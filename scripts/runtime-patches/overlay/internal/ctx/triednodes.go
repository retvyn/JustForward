package ctx

import (
	"context"

	"github.com/go-gost/core/chain"
)

type triedNodesKey struct{}

// ContextWithTriedNodes attaches a set of already-tried hop nodes to ctx so
// subsequent retries on the same dial attempt prefer untried candidates even
// when maxFails > 1 has not yet evicted the failed node globally.
func ContextWithTriedNodes(ctx context.Context, tried map[*chain.Node]struct{}) context.Context {
	if len(tried) == 0 {
		return ctx
	}
	return context.WithValue(ctx, triedNodesKey{}, tried)
}

// TriedNodesFromContext returns the per-attempt tried-node exclusion set
// attached to ctx, or nil when none is present.
func TriedNodesFromContext(ctx context.Context) map[*chain.Node]struct{} {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(triedNodesKey{}).(map[*chain.Node]struct{})
	return v
}

// IsNodeTried reports whether node matches any already-tried candidate in tried.
// Multiplexed transports (mtcp/mtls/mws) copy *chain.Node during Chain.Route while
// preserving the shared Marker, Name, and Addr, so matching must check Marker and
// identity in addition to pointer equality.
func IsNodeTried(tried map[*chain.Node]struct{}, node *chain.Node) bool {
	if len(tried) == 0 || node == nil {
		return false
	}
	if _, ok := tried[node]; ok {
		return true
	}
	nm := node.Marker()
	for t := range tried {
		if t == nil {
			continue
		}
		if nm != nil && t.Marker() == nm {
			return true
		}
		if node.Name != "" && t.Name == node.Name && t.Addr == node.Addr {
			return true
		}
	}
	return false
}
