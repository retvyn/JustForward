package hosts

import (
	"context"
	"net"
	"sync"
	"testing"
)

func TestHostMapperNilLoggerAndSyncStaticInit(t *testing.T) {
	// Omit LoggerOption to ensure Lookup never panics on nil h.options.logger,
	// and verify static mappings are available immediately without sleeping.
	hm := NewHostMapper(
		MappingsOption([]Mapping{
			{Hostname: "app.local", IP: net.ParseIP("127.0.0.2")},
		}),
	)
	defer hm.(*hostMapper).Close()

	ips, ok := hm.Lookup(context.Background(), "ip4", "app.local")
	if !ok || len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.2")) {
		t.Fatalf("unexpected immediate static Lookup: ips=%v ok=%v", ips, ok)
	}
}

func TestHostMapperConcurrentLookupAndReloadRaceFree(t *testing.T) {
	hm := NewHostMapper(
		MappingsOption([]Mapping{
			{Hostname: "svc.internal", IP: net.ParseIP("10.0.0.10")},
			{Hostname: ".wild.internal", IP: net.ParseIP("10.0.0.20")},
		}),
	).(*hostMapper)
	defer hm.Close()

	ctx := context.Background()
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					hm.Lookup(ctx, "ip4", "svc.internal")
					hm.Lookup(ctx, "ip4", "a.wild.internal")
					hm.Lookup(ctx, "ip4", "missing.example")
				}
			}
		}()
	}

	for i := 0; i < 200; i++ {
		if err := hm.reload(ctx); err != nil {
			t.Fatalf("reload %d failed: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
}
