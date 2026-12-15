//go:build linux

package net

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	spliceMove      = 0x1
	spliceNonblock  = 0x2
	spliceChunkSize = 256 * 1024
	splicePipeSize  = 256 * 1024
	fcntlFSetPipeSz = 1031
)

type splicePipe struct {
	r, w int
}

func (p *splicePipe) close() {
	if p == nil {
		return
	}
	if p.r >= 0 {
		_ = syscall.Close(p.r)
		p.r = -1
	}
	if p.w >= 0 {
		_ = syscall.Close(p.w)
		p.w = -1
	}
}

var splicePipePool sync.Pool

func acquireSplicePipe() (*splicePipe, error) {
	if v := splicePipePool.Get(); v != nil {
		if p, ok := v.(*splicePipe); ok && p != nil && p.r >= 0 && p.w >= 0 {
			return p, nil
		}
	}
	var fds [2]int
	if err := syscall.Pipe2(fds[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		return nil, err
	}
	_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[1]), uintptr(fcntlFSetPipeSz), uintptr(splicePipeSize))
	return &splicePipe{r: fds[0], w: fds[1]}, nil
}

func releaseSplicePipe(p *splicePipe, clean bool) {
	if p == nil {
		return
	}
	if !clean {
		p.close()
		return
	}
	splicePipePool.Put(p)
}

func pipeHalfSplice(ctx context.Context, src, dst io.ReadWriteCloser, readTimeout time.Duration, srcHalfClosed *atomic.Bool) (bool, error) {
	srcTCP, srcOnRead, ok1 := unwrapSpliceTCP(src, true)
	if !ok1 {
		return false, nil
	}
	dstTCP, dstOnWrite, ok2 := unwrapSpliceTCP(dst, false)
	if !ok2 {
		return false, nil
	}
	srcRaw, err := srcTCP.SyscallConn()
	if err != nil {
		return false, nil
	}
	dstRaw, err := dstTCP.SyscallConn()
	if err != nil {
		return false, nil
	}
	pipe, err := acquireSplicePipe()
	if err != nil {
		return false, nil
	}
	clean := true
	defer func() {
		releaseSplicePipe(pipe, clean)
	}()

	anyTransferred := false
	for {
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		default:
		}

		effectiveTimeout := readTimeout
		if effectiveTimeout <= 0 && srcHalfClosed != nil && srcHalfClosed.Load() {
			effectiveTimeout = tcpWaitTimeout
		}
		if effectiveTimeout > 0 {
			_ = srcTCP.SetReadDeadline(time.Now().Add(effectiveTimeout))
		}

		var inPipe int64
		var spliceErr error
		rawErr := srcRaw.Read(func(fd uintptr) bool {
			for {
				n, e := syscall.Splice(int(fd), nil, pipe.w, nil, spliceChunkSize, spliceNonblock|spliceMove)
				if e == syscall.EINTR {
					continue
				}
				if e == syscall.EAGAIN {
					return false
				}
				inPipe, spliceErr = n, e
				return true
			}
		})
		if rawErr != nil {
			return true, rawErr
		}
		if spliceErr != nil {
			if !anyTransferred && (spliceErr == syscall.EINVAL || spliceErr == syscall.ENOSYS || spliceErr == syscall.EOPNOTSUPP) {
				return false, nil
			}
			return true, spliceErr
		}
		if inPipe == 0 {
			return true, nil
		}

		anyTransferred = true
		clean = false
		for _, fn := range srcOnRead {
			fn(inPipe)
		}

		rem := inPipe
		for rem > 0 {
			var written int64
			var werr error
			wRawErr := dstRaw.Write(func(fd uintptr) bool {
				for {
					n, e := syscall.Splice(pipe.r, nil, int(fd), nil, int(rem), spliceNonblock|spliceMove)
					if e == syscall.EINTR {
						continue
					}
					if e == syscall.EAGAIN {
						return false
					}
					written, werr = n, e
					return true
				}
			})
			if wRawErr != nil {
				return true, wRawErr
			}
			if written > 0 {
				rem -= written
				for _, fn := range dstOnWrite {
					fn(written)
				}
			}
			if werr != nil {
				return true, werr
			}
			if written == 0 {
				return true, io.ErrShortWrite
			}
		}
		clean = true
	}
}
