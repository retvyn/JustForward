package net

import (
	"context"
	"io"
	"net"
	"time"

	xio "github.com/go-gost/x/internal/io"
)

func deadlineRefreshInterval(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 0
	}
	interval := timeout / 4
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	if half := timeout / 2; interval > half {
		// Keep refresh interval strictly below short timeouts (e.g. unit tests)
		// so active half-closed streams never spuriously expire.
		interval = timeout / 4
	}
	return interval
}

func hasActivePacer(pacers []*xio.SplicePaceHook) bool {
	for _, p := range pacers {
		if p != nil && p.Active != nil && p.Active() {
			return true
		}
	}
	return false
}

func unwrapSpliceTCP(ctx context.Context, rw io.ReadWriteCloser, isRead bool) (*net.TCPConn, []func(int64), []*xio.SplicePaceHook, bool) {
	if rw == nil {
		return nil, nil, nil, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var cbs []func(int64)
	var pacers []*xio.SplicePaceHook
	cur := any(rw)
	for depth := 0; depth < 16; depth++ {
		if tc, ok := cur.(*net.TCPConn); ok {
			return tc, cbs, pacers, tc != nil
		}
		if p, ok := cur.(xio.SplicePacer); ok {
			inner, onRead, onWrite, pass := p.UnwrapSplicePacer(ctx)
			if !pass || inner == nil {
				return nil, nil, nil, false
			}
			if isRead && onRead != nil {
				pacers = append(pacers, onRead)
			} else if !isRead && onWrite != nil {
				pacers = append(pacers, onWrite)
			}
			cur = inner
			continue
		}
		u, ok := cur.(xio.SpliceUnwrapper)
		if !ok {
			return nil, nil, nil, false
		}
		inner, onRead, onWrite, pass := u.UnwrapSpliceConn(ctx)
		if !pass || inner == nil {
			return nil, nil, nil, false
		}
		if isRead && onRead != nil {
			cbs = append(cbs, onRead)
		} else if !isRead && onWrite != nil {
			cbs = append(cbs, onWrite)
		}
		cur = inner
	}
	return nil, nil, nil, false
}
