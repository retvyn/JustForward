//go:build !linux

package net

import (
	"context"
	"io"
	"sync/atomic"
	"time"
)

func pipeHalfSplice(_ context.Context, _, _ io.ReadWriteCloser, _ time.Duration, _ *atomic.Bool) (bool, error) {
	return false, nil
}
