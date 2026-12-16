//go:build !unix

package udp

import (
	"errors"
	"net"
)

func isTransientUDPReadError(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Temporary() && !ne.Timeout() {
		return true
	}
	return false
}
