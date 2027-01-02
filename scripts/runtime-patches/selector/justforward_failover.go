package selector

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/selector"
	mdutil "github.com/go-gost/x/metadata/util"
)

// JustForwardFailoverNodeSelector keeps failed nodes out of business traffic
// while a healthy alternative exists, allows a single half-open probe per
// failTimeout window for passive recovery of higher-priority nodes, and
// rotates failed nodes when all fail.
func JustForwardFailoverNodeSelector(maxFails int, timeout time.Duration) selector.Selector[*chain.Node] {
	return &justForwardFailoverSelector{
		maxFails: maxFails,
		timeout:  timeout,
		probes:   make(map[selector.Marker]*failProbeState),
	}
}

type failProbeState struct {
	lastCount int64
	readyAt   time.Time
}

type justForwardFailoverSelector struct {
	maxFails int
	timeout  time.Duration
	retry    uint64
	mu       sync.Mutex
	probes   map[selector.Marker]*failProbeState
}

func (s *justForwardFailoverSelector) tryArmProbe(m selector.Marker, count int64, now time.Time, cooldown time.Duration) bool {
	if m == nil || cooldown <= 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.probes == nil {
		s.probes = make(map[selector.Marker]*failProbeState)
	}
	st := s.probes[m]
	if st == nil || st.lastCount != count {
		if len(s.probes) > 64 {
			for k, v := range s.probes {
				if k.Count() == 0 || now.Sub(v.readyAt) > cooldown*4 {
					delete(s.probes, k)
				}
			}
		}
		s.probes[m] = &failProbeState{lastCount: count, readyAt: now.Add(cooldown)}
		return false
	}
	if now.Before(st.readyAt) {
		return false
	}
	st.readyAt = now.Add(cooldown)
	return true
}

func (s *justForwardFailoverSelector) Select(ctx context.Context, nodes ...*chain.Node) *chain.Node {
	var all, healthy []*chain.Node
	for _, node := range nodes {
		if node == nil {
			continue
		}
		all = append(all, node)
		mf, _ := effectiveFailSettings(node, s.maxFails, s.timeout)
		if m := node.Marker(); m == nil || m.Count() < int64(mf) {
			healthy = append(healthy, node)
		}
	}
	if len(healthy) > 0 {
		best := BackupFilter[*chain.Node]().Filter(ctx, healthy...)[0]
		if len(healthy) == len(all) {
			return best
		}
		now := time.Now()
		bestIsBackup := best.Metadata() != nil && mdutil.GetBool(best.Metadata(), labelBackup)
		for _, node := range all {
			if node == best {
				break
			}
			nodeIsBackup := node.Metadata() != nil && mdutil.GetBool(node.Metadata(), labelBackup)
			if nodeIsBackup && !bestIsBackup {
				continue
			}
			m := node.Marker()
			if m == nil {
				continue
			}
			mf, ft := effectiveFailSettings(node, s.maxFails, s.timeout)
			if count := m.Count(); count >= int64(mf) && ft > 0 && s.tryArmProbe(m, count, now, ft) {
				return node
			}
		}
		return best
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
		if md := n.Metadata(); md != nil && mdutil.GetBool(md, labelBackup) {
			backups = append(backups, n)
		} else {
			primaries = append(primaries, n)
		}
	}
	ordered := append(primaries, backups...)
	return ordered[(atomic.AddUint64(&s.retry, 1)-1)%uint64(len(ordered))]
}
