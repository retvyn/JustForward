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
