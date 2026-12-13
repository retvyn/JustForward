package selector

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/selector"
	mdutil "github.com/go-gost/x/metadata/util"
)

// JustForwardFailoverNodeSelector keeps known-failed nodes out of business traffic
// while an unfailed alternative exists. Upstream FailFilter alone reinstates a
// failed node after failTimeout, even without evidence that it has recovered.
// FIFO then repeatedly sends real connections to a dead, higher-priority node.
//
// Recovery is deliberately passive: do not preempt a working fallback merely
// because a timer expired. When every node has failed, bounded router retries
// can try failed nodes again. Always return an actual node in that case: nil
// means "bypass this hop" in upstream Chain.Route, NOT "fail closed".
func JustForwardFailoverNodeSelector(maxFails int, timeout time.Duration) selector.Selector[*chain.Node] {
	return &justForwardFailoverSelector{maxFails: maxFails, timeout: timeout}
}

type justForwardFailoverSelector struct {
	maxFails int
	timeout  time.Duration
	retry    uint64
}

func (s *justForwardFailoverSelector) Select(ctx context.Context, nodes ...*chain.Node) *chain.Node {
	var all, healthy []*chain.Node
	for _, node := range nodes {
		if node == nil {
			continue
		}
		all = append(all, node)
		maxFails := s.maxFails
		if md := node.Metadata(); md != nil && md.IsExists(labelMaxFails) {
			maxFails = mdutil.GetInt(md, labelMaxFails)
		}
		if maxFails <= 0 {
			maxFails = DefaultMaxFails
		}
		if marker := node.Marker(); marker == nil || marker.Count() < int64(maxFails) {
			healthy = append(healthy, node)
		}
	}
	if len(healthy) > 0 {
		return BackupFilter[*chain.Node]().Filter(ctx, healthy...)[0]
	}
	if len(all) == 0 {
		return nil
	}
	// Prefer failures whose exclusion window has expired; if all windows are
	// still open, keep the required hop and rotate retries rather than bypass it.
	candidates := FailFilter[*chain.Node](s.maxFails, s.timeout).Filter(ctx, all...)
	if len(candidates) == 0 {
		candidates = all
	}
	// Order primaries before backups without dropping backups so backup nodes
	// are not starved on the all-failed fallback rotation path.
	primaries := make([]*chain.Node, 0, len(candidates))
	backups := make([]*chain.Node, 0, len(candidates))
	for _, node := range candidates {
		if md := node.Metadata(); md != nil && mdutil.GetBool(md, "backup") {
			backups = append(backups, node)
		} else {
			primaries = append(primaries, node)
		}
	}
	ordered := append(primaries, backups...)
	i := atomic.AddUint64(&s.retry, 1) - 1
	return ordered[i%uint64(len(ordered))]
}
