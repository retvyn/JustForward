package local

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/logger"
	xchain "github.com/go-gost/x/chain"
	xctx "github.com/go-gost/x/ctx"
	xhop "github.com/go-gost/x/hop"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
	xrecorder "github.com/go-gost/x/recorder"
	xselector "github.com/go-gost/x/selector"
)

func TestDialTarget_FailsOverImmediatelyWhenMaxFailsExceedsOne(t *testing.T) {
	if logger.Default() == nil {
		logger.SetDefault(xlogger.Nop())
	}
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	liveLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen live: %v", err)
	}
	defer liveLn.Close()
	go func() {
		for {
			c, aerr := liveLn.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	for _, name := range []string{"fifo_maxFails3", "hash_maxFails3"} {
		t.Run(name, func(t *testing.T) {
			n0 := chain.NewNode("dead", deadAddr)
			n1 := chain.NewNode("live", liveLn.Addr().String())
			var selHop xhop.Option
			if name == "fifo_maxFails3" {
				selHop = xhop.SelectorOption(xselector.JustForwardFailoverNodeSelector(3, 15*time.Second))
			} else {
				selHop = xhop.SelectorOption(xselector.NewSelector(
					xselector.HashStrategy[*chain.Node](),
					xselector.FailFilter[*chain.Node](3, 15*time.Second),
					xselector.BackupFilter[*chain.Node](),
				))
			}
			nopLog := xlogger.Nop()
			h := NewHandler(
				handler.RouterOption(xchain.NewRouter(
					chain.TimeoutRouterOption(2*time.Second),
					chain.LoggerRouterOption(nopLog),
				)),
				handler.LoggerOption(nopLog),
			).(*forwardHandler)
			if err := h.Init(xmd.NewMetadata(map[string]any{"maxTries": 2})); err != nil {
				t.Fatalf("init: %v", err)
			}
			fwdHop := xhop.NewHop(
				xhop.NodeOption(n0, n1),
				selHop,
				xhop.FailFilterSettingsOption(3, 15*time.Second),
			)
			defer fwdHop.(interface{ Close() error }).Close()
			h.Forward(fwdHop)

			ctx := context.Background()
			if name == "hash_maxFails3" {
				for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"} {
					c := xctx.ContextWithHash(context.Background(), &xctx.Hash{Source: ip})
					if fwdHop.Select(c) == n0 {
						ctx = c
						break
					}
				}
			}

			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			ro := &xrecorder.HandlerRecorderObject{}
			res, err := h.dialTarget(ctx, c1, ro, nopLog, "tcp", "")
			if err != nil {
				t.Fatalf("expected immediate failover to live target on first connection, got error: %v", err)
			}
			defer res.cc.Close()
			if res.target.Name != "live" {
				t.Fatalf("expected live target, got %s", res.target.Name)
			}
		})
	}
}
