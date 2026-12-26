package selector

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/selector"
	mdutil "github.com/go-gost/x/metadata/util"
)

// JustForwardFailoverNodeSelector keeps failed nodes out of business traffic
// while a healthy alternative exists, and rotates failed nodes when all fail.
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
		mf := s.maxFails
		if md := node.Metadata(); md != nil && md.IsExists(labelMaxFails) {
			mf = mdutil.GetInt(md, labelMaxFails)
		}
		if mf <= 0 {
			mf = DefaultMaxFails
		}
		if m := node.Marker(); m == nil || m.Count() < int64(mf) {
			healthy = append(healthy, node)
		}
	}
	if len(healthy) > 0 {
		return BackupFilter[*chain.Node]().Filter(ctx, healthy...)[0]
	}
	if len(all) == 0 {
		return nil
	}
	cands := FailFilter[*chain.Node](s.maxFails, s.timeout).Filter(ctx, all...)
	if len(cands) == 0 {
		cands = all
	}
	var primaries, backups []*chain.Node
	for _, n := range cands {
		if md := n.Metadata(); md != nil && mdutil.GetBool(md, "backup") {
			backups = append(backups, n)
		} else {
			primaries = append(primaries, n)
		}
	}
	ordered := append(primaries, backups...)
	return ordered[(atomic.AddUint64(&s.retry, 1)-1)%uint64(len(ordered))]
}
