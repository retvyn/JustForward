package net

import (
	"io"
	"net"

	xio "github.com/go-gost/x/internal/io"
)

func unwrapSpliceTCP(rw io.ReadWriteCloser, isRead bool) (*net.TCPConn, []func(int64), bool) {
	if rw == nil {
		return nil, nil, false
	}
	var cbs []func(int64)
	cur := any(rw)
	for depth := 0; depth < 16; depth++ {
		if tc, ok := cur.(*net.TCPConn); ok {
			return tc, cbs, tc != nil
		}
		u, ok := cur.(xio.SpliceUnwrapper)
		if !ok {
			return nil, nil, false
		}
		inner, onRead, onWrite, pass := u.UnwrapSpliceConn()
		if !pass || inner == nil {
			return nil, nil, false
		}
		if isRead && onRead != nil {
			cbs = append(cbs, onRead)
		} else if !isRead && onWrite != nil {
			cbs = append(cbs, onWrite)
		}
		cur = inner
	}
	return nil, nil, false
}
