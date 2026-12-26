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
	interval := max(timeout/4, 250*time.Millisecond)
	if interval > timeout/2 {
		return timeout / 4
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
	for range 16 {
		if tc, ok := cur.(*net.TCPConn); ok {
			return tc, cbs, pacers, tc != nil
		}
		if p, ok := cur.(xio.SplicePacer); ok {
			inner, onR, onW, pass := p.UnwrapSplicePacer(ctx)
			if !pass || inner == nil {
				return nil, nil, nil, false
			}
			if isRead && onR != nil {
				pacers = append(pacers, onR)
			} else if !isRead && onW != nil {
				pacers = append(pacers, onW)
			}
			cur = inner
			continue
		}
		u, ok := cur.(xio.SpliceUnwrapper)
		if !ok {
			return nil, nil, nil, false
		}
		inner, onR, onW, pass := u.UnwrapSpliceConn(ctx)
		if !pass || inner == nil {
			return nil, nil, nil, false
		}
		if isRead && onR != nil {
			cbs = append(cbs, onR)
		} else if !isRead && onW != nil {
			cbs = append(cbs, onW)
		}
		cur = inner
	}
	return nil, nil, nil, false
}
