//go:build linux

package net

import (
	"context"
	"io"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	spliceMove           = 0x1
	spliceNonblock       = 0x2
	spliceChunkSize      = 64 * 1024
	splicePipePoolCap    = 64
	spliceMaxActivePipes = 512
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

var (
	splicePipePool    = make(chan *splicePipe, splicePipePoolCap)
	spliceActivePipes atomic.Int32
)

func acquireSplicePipe() (*splicePipe, error) {
	for {
		cur := spliceActivePipes.Load()
		if cur >= spliceMaxActivePipes {
			return nil, syscall.EAGAIN
		}
		if spliceActivePipes.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	select {
	case p := <-splicePipePool:
		if p != nil && p.r >= 0 && p.w >= 0 {
			return p, nil
		}
		if p != nil {
			p.close()
		}
	default:
	}
	var fds [2]int
	if err := syscall.Pipe2(fds[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		spliceActivePipes.Add(-1)
		return nil, err
	}
	return &splicePipe{r: fds[0], w: fds[1]}, nil
}

func releaseSplicePipe(p *splicePipe, clean bool) {
	if p == nil {
		return
	}
	defer spliceActivePipes.Add(-1)
	if !clean || p.r < 0 || p.w < 0 {
		p.close()
		return
	}
	select {
	case splicePipePool <- p:
	default:
		p.close()
	}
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

	var pipe *splicePipe
	pipeClean := true
	defer func() {
		if pipe != nil {
			releaseSplicePipe(pipe, pipeClean)
			pipe = nil
		}
	}()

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
		acquireFailed := false
		rawErr := srcRaw.Read(func(fd uintptr) bool {
			if pipe == nil {
				p, aerr := acquireSplicePipe()
				if aerr != nil {
					acquireFailed = true
					return true
				}
				pipe = p
				pipeClean = true
			}
			for {
				n, e := syscall.Splice(int(fd), nil, pipe.w, nil, spliceChunkSize, spliceNonblock|spliceMove)
				if e == syscall.EINTR {
					continue
				}
				if e == syscall.EAGAIN {
					releaseSplicePipe(pipe, true)
					pipe = nil
					return false
				}
				inPipe, spliceErr = n, e
				if e != nil || n <= 0 {
					releaseSplicePipe(pipe, true)
					pipe = nil
				} else {
					pipeClean = false
				}
				return true
			}
		})
		if acquireFailed {
			if pipe != nil {
				releaseSplicePipe(pipe, pipeClean)
				pipe = nil
			}
			return false, nil
		}
		if rawErr != nil {
			if pipe != nil {
				releaseSplicePipe(pipe, pipeClean)
				pipe = nil
			}
			return true, rawErr
		}
		if spliceErr != nil {
			if pipe != nil {
				releaseSplicePipe(pipe, pipeClean)
				pipe = nil
			}
			if spliceErr == syscall.EINVAL || spliceErr == syscall.ENOSYS || spliceErr == syscall.EOPNOTSUPP || spliceErr == syscall.EPERM {
				return false, nil
			}
			return true, spliceErr
		}
		if inPipe <= 0 {
			if pipe != nil {
				releaseSplicePipe(pipe, pipeClean)
				pipe = nil
			}
			return true, nil
		}

		pipeClean = false
		for _, fn := range srcOnRead {
			fn(inPipe)
		}

		rem := inPipe
		for rem > 0 {
			select {
			case <-ctx.Done():
				releaseSplicePipe(pipe, false)
				pipe = nil
				return true, ctx.Err()
			default:
			}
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
				releaseSplicePipe(pipe, false)
				pipe = nil
				return true, wRawErr
			}
			if written > 0 {
				rem -= written
				for _, fn := range dstOnWrite {
					fn(written)
				}
			}
			if werr != nil {
				releaseSplicePipe(pipe, false)
				pipe = nil
				return true, werr
			}
			if written == 0 {
				releaseSplicePipe(pipe, false)
				pipe = nil
				return true, io.ErrShortWrite
			}
		}
		pipeClean = true
		releaseSplicePipe(pipe, true)
		pipe = nil
	}
}
