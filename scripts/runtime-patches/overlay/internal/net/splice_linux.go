//go:build linux

package net

import (
	"context"
	"io"
	"sync/atomic"
	"syscall"
	"time"

	xio "github.com/go-gost/x/internal/io"
)

const (
	spliceMove           = 0x1
	spliceNonblock       = 0x2
	spliceChunkSize      = 256 * 1024
	splicePacedChunkSize = 64 * 1024
	spliceGreedyMinChunk = 32 * 1024
	fcntlFSetPipeSz      = 1031
	fcntlFGetPipeSz      = 1032
	splicePipeShards     = 16
	splicePipeShardCap   = 16
	splicePipePoolCap    = splicePipeShards * splicePipeShardCap
	spliceMaxActivePipes = 2048
)

type splicePipe struct{ r, w, cap int }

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

type splicePipeShard struct {
	ch chan *splicePipe
	_  [56]byte
}

var (
	splicePipePool    [splicePipeShards]splicePipeShard
	spliceShardCursor atomic.Uint64
	spliceActivePipes atomic.Int32
)

func init() {
	for i := range splicePipePool {
		splicePipePool[i].ch = make(chan *splicePipe, splicePipeShardCap)
	}
}

func acquireSplicePipe(shardIdx int) (*splicePipe, error) {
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
	case p := <-splicePipePool[shardIdx&(splicePipeShards-1)].ch:
		if p != nil && p.r >= 0 && p.w >= 0 {
			return p, nil
		}
		p.close()
	default:
	}
	var fds [2]int
	if err := syscall.Pipe2(fds[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		spliceActivePipes.Add(-1)
		return nil, err
	}
	pipeCap := 64 * 1024
	if sz, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[1]), fcntlFSetPipeSz, spliceChunkSize); errno == 0 && sz > 0 {
		pipeCap = min(int(sz), spliceChunkSize)
	} else if curSz, _, getErr := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[1]), fcntlFGetPipeSz, 0); getErr == 0 && curSz > 0 {
		pipeCap = min(int(curSz), spliceChunkSize)
	}
	return &splicePipe{r: fds[0], w: fds[1], cap: pipeCap}, nil
}

func releaseSplicePipe(shardIdx int, p *splicePipe, clean bool) {
	if p == nil {
		return
	}
	defer spliceActivePipes.Add(-1)
	if !clean || p.r < 0 || p.w < 0 {
		p.close()
		return
	}
	select {
	case splicePipePool[shardIdx&(splicePipeShards-1)].ch <- p:
	default:
		p.close()
	}
}

func pipeHalfSplice(ctx context.Context, src, dst io.ReadWriteCloser, readTimeout time.Duration, srcHalfClosed *atomic.Bool) (bool, error) {
	srcTCP, srcOnRead, srcPacers, ok1 := unwrapSpliceTCP(ctx, src, true)
	dstTCP, dstOnWrite, dstPacers, ok2 := unwrapSpliceTCP(ctx, dst, false)
	if !ok1 || !ok2 {
		return false, nil
	}
	srcRaw, err1 := srcTCP.SyscallConn()
	dstRaw, err2 := dstTCP.SyscallConn()
	if err1 != nil || err2 != nil {
		return false, nil
	}
	shardIdx := int(spliceShardCursor.Add(1) & (splicePipeShards - 1))
	var pipe *splicePipe
	pipeClean := true
	dropPipe := func(clean bool) {
		if pipe != nil {
			releaseSplicePipe(shardIdx, pipe, clean)
			pipe = nil
		}
	}
	defer func() { dropPipe(pipeClean) }()
	var lastDeadline time.Time
	var lastTimeout time.Duration

	for {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		eff := readTimeout
		if eff <= 0 && srcHalfClosed != nil && srcHalfClosed.Load() {
			eff = tcpWaitTimeout
		}
		if eff > 0 {
			now := time.Now()
			if eff != lastTimeout || lastDeadline.IsZero() || now.Sub(lastDeadline) >= deadlineRefreshInterval(eff) {
				_ = srcTCP.SetReadDeadline(now.Add(eff))
				lastDeadline, lastTimeout = now, eff
			}
		} else if lastTimeout > 0 {
			_ = srcTCP.SetReadDeadline(time.Time{})
			lastDeadline, lastTimeout = time.Time{}, 0
		}

		paced := hasActivePacer(srcPacers) || hasActivePacer(dstPacers)
		var inPipe int64
		var spliceErr error
		var srcEOF, acquireFailed bool
		rawErr := srcRaw.Read(func(fd uintptr) bool {
			if pipe == nil {
				p, aerr := acquireSplicePipe(shardIdx)
				if aerr != nil {
					acquireFailed = true
					return true
				}
				pipe, pipeClean = p, true
			}
			pipeLimit := min(int64(pipe.cap), spliceChunkSize)
			if pipeLimit <= 0 {
				pipeLimit = spliceChunkSize
			}
			if paced && pipeLimit > splicePacedChunkSize {
				pipeLimit = splicePacedChunkSize
			}
			for inPipe < pipeLimit {
				n, e := syscall.Splice(int(fd), nil, pipe.w, nil, int(pipeLimit-inPipe), spliceNonblock|spliceMove)
				if e == syscall.EINTR {
					continue
				}
				if n > 0 {
					inPipe += int64(n)
					pipeClean = false
					if int64(n) < spliceGreedyMinChunk || inPipe >= pipeLimit {
						return true
					}
					continue
				}
				if e == syscall.EAGAIN {
					if inPipe > 0 {
						return true
					}
					dropPipe(true)
					return false
				}
				if e != nil {
					spliceErr = e
					if inPipe == 0 {
						dropPipe(true)
					}
					return true
				}
				if inPipe > 0 {
					srcEOF = true
				} else {
					dropPipe(true)
				}
				return true
			}
			return true
		})
		if acquireFailed {
			dropPipe(pipeClean)
			return false, nil
		}

		if inPipe > 0 {
			pipeClean = false
			for _, fn := range srcOnRead {
				fn(inPipe)
			}
			for rem := inPipe; rem > 0; {
				if err := ctx.Err(); err != nil {
					dropPipe(false)
					return true, err
				}
				var written int64
				var werr error
				wRawErr := dstRaw.Write(func(fd uintptr) bool {
					for written < rem {
						n, e := syscall.Splice(pipe.r, nil, int(fd), nil, int(rem-written), spliceNonblock|spliceMove)
						if e == syscall.EINTR {
							continue
						}
						if n > 0 {
							written += int64(n)
							continue
						}
						if e == syscall.EAGAIN {
							return written > 0
						}
						werr = e
						return true
					}
					return true
				})
				if wRawErr != nil {
					dropPipe(false)
					return true, wRawErr
				}
				if written > 0 {
					rem -= written
					for _, fn := range dstOnWrite {
						fn(written)
					}
				}
				if werr != nil || written == 0 {
					dropPipe(false)
					if werr != nil {
						return true, werr
					}
					return true, io.ErrShortWrite
				}
			}
			pipeClean = true

			var waits []func()
			for _, list := range [2][]*xio.SplicePaceHook{srcPacers, dstPacers} {
				for _, p := range list {
					if p != nil && p.Prepare != nil {
						if w := p.Prepare(inPipe); w != nil {
							waits = append(waits, w)
						}
					}
				}
			}
			if len(waits) > 0 {
				dropPipe(true)
				for _, w := range waits {
					if err := ctx.Err(); err != nil {
						return true, err
					}
					w()
				}
			}
		}

		if rawErr != nil {
			dropPipe(pipeClean)
			return true, rawErr
		}
		if spliceErr != nil {
			dropPipe(pipeClean)
			if inPipe == 0 && (spliceErr == syscall.EINVAL || spliceErr == syscall.ENOSYS || spliceErr == syscall.EOPNOTSUPP || spliceErr == syscall.EPERM) {
				return false, nil
			}
			return true, spliceErr
		}
		if srcEOF || inPipe <= 0 {
			dropPipe(pipeClean)
			return true, nil
		}
	}
}
