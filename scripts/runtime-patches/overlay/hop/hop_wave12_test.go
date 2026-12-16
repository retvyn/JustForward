package hop

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/go-gost/core/chain"
)

type staticJSONHopLoader struct {
	json string
}

func (l *staticJSONHopLoader) Load(ctx context.Context) (io.Reader, error) {
	return strings.NewReader(l.json), nil
}

func (l *staticJSONHopLoader) Close() error {
	return nil
}

func TestHopReloadNoSliceAliasingAndConcurrentSelectRaceFree(t *testing.T) {
	n1 := chain.NewNode("n1", "127.0.0.1:8001")
	sentinel := chain.NewNode("sentinel", "127.0.0.1:8002")

	backing := make([]*chain.Node, 2, 4)
	backing[0] = n1
	backing[1] = sentinel
	staticNodes := backing[:1]

	h := NewHop(
		NameOption("wave12-hop"),
		NodeOption(staticNodes...),
		FileLoaderOption(&staticJSONHopLoader{json: `[{"name":"dyn1","addr":"127.0.0.1:9001"}]`}),
	).(*chainHop)
	defer h.Close()

	ctx := context.Background()
	if err := h.reload(ctx); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if backing[1] != sentinel {
		t.Fatalf("hop.reload mutated caller backing array slot 1: got %v, want sentinel", backing[1])
	}

	// Concurrent Nodes()/Select() + reload() must be data-race-free.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = h.Nodes()
					_ = h.Select(ctx)
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		_ = h.reload(ctx)
	}
	close(stop)
	wg.Wait()

	// Zero-value Close must not panic on nil cancelFunc.
	if err := (&chainHop{}).Close(); err != nil {
		t.Fatalf("zero-value chainHop.Close returned error: %v", err)
	}
}
