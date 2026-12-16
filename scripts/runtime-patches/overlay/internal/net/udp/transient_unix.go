//go:build unix

package udp

import (
	"errors"
	"net"
	"syscall"
)

func isTransientUDPReadError(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Temporary() && !ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED)
}
