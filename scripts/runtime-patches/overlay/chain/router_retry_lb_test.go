package chain_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/logger"
	md "github.com/go-gost/core/metadata"
	xchain "github.com/go-gost/x/chain"
	xctx "github.com/go-gost/x/ctx"
	tcp_dialer "github.com/go-gost/x/dialer/tcp"
	xhop "github.com/go-gost/x/hop"
	xselector "github.com/go-gost/x/selector"
)

type passthroughConnector struct{}

func (passthroughConnector) Init(md.Metadata) error { return nil }
func (passthroughConnector) Connect(_ context.Context, conn net.Conn, _, _ string, _ ...connector.ConnectOption) (net.Conn, error) {
	return conn, nil
}

func TestRouterDial_RetriesUntriedExitImmediatelyWhenMaxFailsExceedsOne(t *testing.T) {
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

	makeNode := func(name, addr string) *chain.Node {
		tr := xchain.NewTransport(tcp_dialer.NewDialer(dialer.LoggerOption(logger.Default())), passthroughConnector{})
		return chain.NewNode(name, addr, chain.TransportNodeOption(tr))
	}

	for _, mode := range []string{"fifo", "hash"} {
		t.Run(mode, func(t *testing.T) {
			n0 := makeNode("exit-dead", deadAddr)
			n1 := makeNode("exit-live", liveLn.Addr().String())
			var sel xhop.Option
			if mode == "fifo" {
				sel = xhop.SelectorOption(xselector.JustForwardFailoverNodeSelector(2, 5*time.Second))
			} else {
				sel = xhop.SelectorOption(xselector.NewSelector(
					xselector.HashStrategy[*chain.Node](),
					xselector.FailFilter[*chain.Node](3, 15*time.Second),
					xselector.BackupFilter[*chain.Node](),
				))
			}
			h := xhop.NewHop(
				xhop.NodeOption(n0, n1),
				sel,
				xhop.FailFilterSettingsOption(3, 15*time.Second),
			)
			c := xchain.NewChain("test-lb-chain")
			c.AddHop(h)
			defer c.Close()

			r := xchain.NewRouter(
				chain.ChainRouterOption(c),
				chain.RetriesRouterOption(1),
				chain.TimeoutRouterOption(2*time.Second),
			).WithRequiredChain()

			ctx := context.Background()
			if mode == "hash" {
				for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"} {
					cand := xctx.ContextWithHash(context.Background(), &xctx.Hash{Source: ip})
					if h.Select(cand) == n0 {
						ctx = cand
						break
					}
				}
			}

			conn, err := r.Dial(ctx, "tcp", "127.0.0.1:443")
			if err != nil {
				t.Fatalf("expected immediate failover to healthy exit on retry=1, got error: %v", err)
			}
			if conn.RemoteAddr().String() != liveLn.Addr().String() {
				_ = conn.Close()
				t.Fatalf("expected connection to live exit %s, got %s", liveLn.Addr(), conn.RemoteAddr())
			}
			_ = conn.Close()
		})
	}
}
