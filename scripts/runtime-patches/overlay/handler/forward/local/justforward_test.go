package local_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/handler"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/core/logger"
	md "github.com/go-gost/core/metadata"
	xchain "github.com/go-gost/x/chain"
	xctx "github.com/go-gost/x/ctx"
	tcp_dialer "github.com/go-gost/x/dialer/tcp"
	"github.com/go-gost/x/handler/forward/local"
	xhop "github.com/go-gost/x/hop"
	ictx "github.com/go-gost/x/internal/ctx"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
	xselector "github.com/go-gost/x/selector"
)

type passthroughConn struct{}

func (passthroughConn) Init(md.Metadata) error { return nil }
func (passthroughConn) Connect(_ context.Context, c net.Conn, _, _ string, _ ...connector.ConnectOption) (net.Conn, error) {
	return c, nil
}

func TestSelectorHopChainAndForwardFailover(t *testing.T) {
	nopLog := xlogger.Nop()
	logger.SetDefault(nopLog)
	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	liveLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer liveLn.Close()
	liveAddr := liveLn.Addr().String()
	go func() {
		for {
			c, err := liveLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("OK"))
			_ = c.Close()
		}
	}()

	n0, n1 := chain.NewNode("n0", "10.0.0.1:443"), chain.NewNode("n1", "10.0.0.2:443")
	for range 3 {
		n0.Marker().Mark()
		n1.Marker().Mark()
	}
	for _, sel := range []xhop.Option{
		xhop.SelectorOption(xselector.NewSelector(xselector.RoundRobinStrategy[*chain.Node](), xselector.FailFilter[*chain.Node](3, 15*time.Second))),
		xhop.SelectorOption(xselector.JustForwardFailoverNodeSelector(3, 5*time.Second)),
	} {
		h := xhop.NewHop(xhop.NodeOption(n0, n1), sel, xhop.FailFilterSettingsOption(3, 15*time.Second))
		seen := map[string]int{}
		for range 4 {
			seen[h.Select(context.Background()).Name]++
		}
		_ = h.(interface{ Close() error }).Close()
		if seen["n0"] != 2 || seen["n1"] != 2 {
			t.Fatalf("last-resort rotation = %v", seen)
		}
	}

	t0, t1 := chain.NewNode("t0", "10.0.2.1:443"), chain.NewNode("t1", "10.0.2.2:443")
	hHop := xhop.NewHop(xhop.NodeOption(t0, t1), xhop.SelectorOption(xselector.NewSelector(xselector.HashStrategy[*chain.Node](), xselector.FailFilter[*chain.Node](3, 15*time.Second))), xhop.FailFilterSettingsOption(3, 15*time.Second))
	defer hHop.(interface{ Close() error }).Close()
	hCtx := xctx.ContextWithHash(context.Background(), &xctx.Hash{Source: "203.0.113.10"})
	first := hHop.Select(hCtx)
	first.Marker().Mark()
	if second := hHop.Select(ictx.ContextWithTriedNodes(hCtx, map[*chain.Node]struct{}{first: {}})); second == nil || second == first {
		t.Fatal("TriedNodes failed to skip tried node")
	}
	// Multiplexed transports (mtcp/mtls/mws) return node.Copy() during Chain.Route; TriedNodes must match the copy too.
	if secondCopy := hHop.Select(ictx.ContextWithTriedNodes(hCtx, map[*chain.Node]struct{}{first.Copy(): {}})); secondCopy == nil || secondCopy == first {
		t.Fatal("TriedNodes failed to skip copied Multiplex() node")
	}

	// JustForwardFailoverNodeSelector single-probe passive recovery without thundering herd.
	fp, fb := chain.NewNode("primary", "10.0.3.1:443"), chain.NewNode("backup", "10.0.3.2:443")
	fsel := xselector.JustForwardFailoverNodeSelector(1, 30*time.Millisecond)
	fp.Marker().Mark()
	if got := fsel.Select(context.Background(), fp, fb); got != fb {
		t.Fatalf("expected backup while primary in cooldown, got %v", got)
	}
	time.Sleep(40 * time.Millisecond)
	if got := fsel.Select(context.Background(), fp, fb); got != fp {
		t.Fatalf("expected single recovery probe on primary after failTimeout, got %v", got)
	}
	if got := fsel.Select(context.Background(), fp, fb); got != fb {
		t.Fatalf("concurrent request while probe armed must stay on backup, got %v", got)
	}
	fp.Marker().Reset()
	if got := fsel.Select(context.Background(), fp, fb); got != fp {
		t.Fatalf("recovered primary must become active again, got %v", got)
	}

	mkNode := func(name, addr string) *chain.Node {
		return chain.NewNode(name, addr, chain.TransportNodeOption(xchain.NewTransport(tcp_dialer.NewDialer(dialer.LoggerOption(nopLog)), passthroughConn{})))
	}
	ch := xchain.NewChain("c-fifo")
	ch.AddHop(xhop.NewHop(xhop.NodeOption(mkNode("dead", deadAddr), mkNode("live", liveAddr)), xhop.SelectorOption(xselector.JustForwardFailoverNodeSelector(3, 15*time.Second)), xhop.FailFilterSettingsOption(3, 15*time.Second)))
	conn, err := xchain.NewRouter(chain.ChainRouterOption(ch), chain.RetriesRouterOption(1), chain.TimeoutRouterOption(2*time.Second)).WithRequiredChain().Dial(context.Background(), "tcp", "127.0.0.1:443")
	_ = ch.Close()
	if err != nil {
		t.Fatalf("Router.Dial failover failed: %v", err)
	}
	_ = conn.Close()
	emptyChain := xchain.NewChain("empty")
	if _, err := xchain.NewRouter(chain.ChainRouterOption(emptyChain)).WithRequiredChain().Dial(context.Background(), "tcp", liveAddr); !errors.Is(err, xchain.ErrEmptyRoute) {
		t.Fatalf("required chain must fail closed: %v", err)
	}
	_ = emptyChain.Close()

	lh := local.NewHandler(handler.RouterOption(xchain.NewRouter(chain.TimeoutRouterOption(2*time.Second), chain.LoggerRouterOption(nopLog))))
	_ = lh.Init(xmd.NewMetadata(map[string]any{"maxTries": 2}))
	targetDead, targetLive := chain.NewNode("dead", deadAddr), chain.NewNode("live", liveAddr)
	fwdHop := xhop.NewHop(xhop.NodeOption(targetDead, targetLive), xhop.SelectorOption(xselector.JustForwardFailoverNodeSelector(3, 15*time.Second)), xhop.FailFilterSettingsOption(3, 15*time.Second))
	defer fwdHop.(interface{ Close() error }).Close()
	lh.(handler.Forwarder).Forward(fwdHop)
	c1, c2 := net.Pipe()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = lh.Handle(context.Background(), c2) }()
	buf := make([]byte, 2)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(buf); err != nil || string(buf) != "OK" {
		t.Fatalf("local forward failover: buf=%q err=%v", buf, err)
	}
	_ = c1.Close()
	wg.Wait()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	before := targetLive.Marker().Count()
	p1, p2 := net.Pipe()
	_ = lh.Handle(canceledCtx, p1)
	_ = p1.Close()
	_ = p2.Close()
	_ = lh.Handle(context.Background(), nil)
	_ = lh.(interface{ Close() error }).Close()
	_ = lh.(interface{ Close() error }).Close()
	if targetLive.Marker().Count() != before || fwdHop.(hop.Hop).Select(context.Background()) == nil {
		t.Fatal("cancel fail-count or shared hop preservation failed")
	}
}
