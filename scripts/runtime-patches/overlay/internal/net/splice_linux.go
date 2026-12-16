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

type splicePipe struct {
	r, w int
	cap  int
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
	shard := &splicePipePool[shardIdx&(splicePipeShards-1)]
	select {
	case p := <-shard.ch:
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
	pipeCap := spliceChunkSize
	if sz, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[1]), uintptr(fcntlFSetPipeSz), uintptr(spliceChunkSize)); errno == 0 && sz > 0 {
		if int(sz) < pipeCap {
			pipeCap = int(sz)
		}
	} else if curSz, _, getErr := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[1]), uintptr(fcntlFGetPipeSz), 0); getErr == 0 && curSz > 0 {
		if int(curSz) < pipeCap {
			pipeCap = int(curSz)
		}
	} else {
		pipeCap = 64 * 1024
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
	shard := &splicePipePool[shardIdx&(splicePipeShards-1)]
	select {
	case shard.ch <- p:
	default:
		p.close()
	}
}

func pipeHalfSplice(ctx context.Context, src, dst io.ReadWriteCloser, readTimeout time.Duration, srcHalfClosed *atomic.Bool) (bool, error) {
	srcTCP, srcOnRead, srcPacers, ok1 := unwrapSpliceTCP(ctx, src, true)
	if !ok1 {
		return false, nil
	}
	dstTCP, dstOnWrite, dstPacers, ok2 := unwrapSpliceTCP(ctx, dst, false)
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

	shardIdx := int(spliceShardCursor.Add(1) & (splicePipeShards - 1))

	var pipe *splicePipe
	pipeClean := true
	defer func() {
		if pipe != nil {
			releaseSplicePipe(shardIdx, pipe, pipeClean)
			pipe = nil
		}
	}()

	var (
		lastDeadline time.Time
		lastTimeout  time.Duration
	)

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
			now := time.Now()
			if effectiveTimeout != lastTimeout || lastDeadline.IsZero() || now.Sub(lastDeadline) >= deadlineRefreshInterval(effectiveTimeout) {
				_ = srcTCP.SetReadDeadline(now.Add(effectiveTimeout))
				lastDeadline = now
				lastTimeout = effectiveTimeout
			}
		} else if lastTimeout > 0 {
			_ = srcTCP.SetReadDeadline(time.Time{})
			lastDeadline = time.Time{}
			lastTimeout = 0
		}

		paced := hasActivePacer(srcPacers) || hasActivePacer(dstPacers)

		var inPipe int64
		var spliceErr error
		var srcEOF bool
		acquireFailed := false
		rawErr := srcRaw.Read(func(fd uintptr) bool {
			if pipe == nil {
				p, aerr := acquireSplicePipe(shardIdx)
				if aerr != nil {
					acquireFailed = true
					return true
				}
				pipe = p
				pipeClean = true
			}
			pipeLimit := int64(pipe.cap)
			if pipeLimit <= 0 || pipeLimit > spliceChunkSize {
				pipeLimit = spliceChunkSize
			}
			if paced && pipeLimit > splicePacedChunkSize {
				pipeLimit = splicePacedChunkSize
			}
			for inPipe < pipeLimit {
				want := int(pipeLimit - inPipe)
				n, e := syscall.Splice(int(fd), nil, pipe.w, nil, want, spliceNonblock|spliceMove)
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
					releaseSplicePipe(shardIdx, pipe, true)
					pipe = nil
					return false
				}
				if e != nil {
					spliceErr = e
					if inPipe > 0 {
						return true
					}
					releaseSplicePipe(shardIdx, pipe, true)
					pipe = nil
					return true
				}
				// n == 0 && e == nil => EOF
				if inPipe > 0 {
					srcEOF = true
					return true
				}
				releaseSplicePipe(shardIdx, pipe, true)
				pipe = nil
				return true
			}
			return true
		})
		if acquireFailed {
			if pipe != nil {
				releaseSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			return false, nil
		}

		if inPipe > 0 {
			pipeClean = false
			for _, fn := range srcOnRead {
				fn(inPipe)
			}

			rem := inPipe
			for rem > 0 {
				select {
				case <-ctx.Done():
					releaseSplicePipe(shardIdx, pipe, false)
					pipe = nil
					return true, ctx.Err()
				default:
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
					releaseSplicePipe(shardIdx, pipe, false)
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
					releaseSplicePipe(shardIdx, pipe, false)
					pipe = nil
					return true, werr
				}
				if written == 0 {
					releaseSplicePipe(shardIdx, pipe, false)
					pipe = nil
					return true, io.ErrShortWrite
				}
			}
			pipeClean = true

			if len(srcPacers) > 0 || len(dstPacers) > 0 {
				var wait1, wait2 func()
				var extraWaits []func()
				for _, p := range srcPacers {
					if p == nil || p.Prepare == nil {
						continue
					}
					if w := p.Prepare(inPipe); w != nil {
						if wait1 == nil {
							wait1 = w
						} else if wait2 == nil {
							wait2 = w
						} else {
							extraWaits = append(extraWaits, w)
						}
					}
				}
				for _, p := range dstPacers {
					if p == nil || p.Prepare == nil {
						continue
					}
					if w := p.Prepare(inPipe); w != nil {
						if wait1 == nil {
							wait1 = w
						} else if wait2 == nil {
							wait2 = w
						} else {
							extraWaits = append(extraWaits, w)
						}
					}
				}
				if wait1 != nil {
					// Drain is complete and pipeClean == true; release pipe before
					// sleeping in lim.Wait so rate-limited conns pin 0 pipe FDs.
					if pipe != nil {
						releaseSplicePipe(shardIdx, pipe, true)
						pipe = nil
					}
					wait1()
					if wait2 != nil {
						if err := ctx.Err(); err != nil {
							return true, err
						}
						wait2()
					}
					for _, w := range extraWaits {
						if err := ctx.Err(); err != nil {
							return true, err
						}
						w()
					}
				}
			}
		}

		if rawErr != nil {
			if pipe != nil {
				releaseSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			return true, rawErr
		}
		if spliceErr != nil {
			if pipe != nil {
				releaseSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			if inPipe == 0 && (spliceErr == syscall.EINVAL || spliceErr == syscall.ENOSYS || spliceErr == syscall.EOPNOTSUPP || spliceErr == syscall.EPERM) {
				return false, nil
			}
			return true, spliceErr
		}
		if srcEOF || inPipe <= 0 {
			if pipe != nil {
				releaseSplicePipe(shardIdx, pipe, pipeClean)
				pipe = nil
			}
			return true, nil
		}
	}
}
