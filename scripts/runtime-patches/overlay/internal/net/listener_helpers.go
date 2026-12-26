package net

import (
	"net"
	"time"

	"github.com/go-gost/core/logger"
)

// DrainConnQueue closes and drains any queued connections left in q.
func DrainConnQueue(q chan net.Conn) {
	if q == nil {
		return
	}
	for {
		select {
		case conn := <-q:
			if conn != nil {
				_ = conn.Close()
			}
		default:
			return
		}
	}
}

// WaitAcceptBackoff sleeps for an exponentially backed-off interval capped at
// maxDelay, returning false immediately if closed is signaled.
func WaitAcceptBackoff(tempDelay *time.Duration, maxDelay time.Duration, closed <-chan struct{}, log logger.Logger, err error) bool {
	if closed != nil {
		select {
		case <-closed:
			return false
		default:
		}
	}
	if *tempDelay == 0 {
		*tempDelay = 5 * time.Millisecond
	} else {
		*tempDelay *= 2
	}
	if *tempDelay > maxDelay {
		*tempDelay = maxDelay
	}
	if log != nil {
		log.Warnf("accept: %v; retrying in %v", err, *tempDelay)
	}
	timer := time.NewTimer(*tempDelay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-closed:
		return false
	}
}
