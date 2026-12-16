package resolver

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	resolver_util "github.com/go-gost/x/internal/util/resolver"
	"github.com/miekg/dns"
)

func TestNewResolverNilLoggerNoPanicAndBoundedCache(t *testing.T) {
	// Omit LoggerOption and include an invalid nameserver address to exercise
	// the warning path as well as Resolve without panicking on nil logger.
	res, err := NewResolver([]NameServer{
		{Addr: "://invalid-nameserver"},
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	lr, ok := res.(*localResolver)
	if !ok {
		t.Fatalf("expected *localResolver, got %T", res)
	}

	ctx := context.Background()
	ips, err := res.Resolve(ctx, "ip", "127.0.0.1")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("unexpected Resolve result for literal IP: ips=%v err=%v", ips, err)
	}

	// Populate the resolver cache well beyond defaultResolverCacheMaxSize and
	// verify entries stay strictly bounded.
	for i := 0; i < defaultResolverCacheMaxSize+2000; i++ {
		host := fmt.Sprintf("host-%d.example.test.", i)
		mq := new(dns.Msg)
		mq.SetQuestion(host, dns.TypeA)
		mr := new(dns.Msg)
		mr.SetReply(mq)
		mr.Answer = append(mr.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   host,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    120,
			},
			A: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)),
		})
		key := resolver_util.NewCacheKey(&mq.Question[0])
		lr.cache.Store(ctx, key, mr, 2*time.Minute)
	}

	if n := lr.cache.Len(); n > defaultResolverCacheMaxSize {
		t.Fatalf("resolver cache grew to %d, exceeding default cap %d", n, defaultResolverCacheMaxSize)
	}
}

func TestResolverCacheNilLoggerAndUpdateAtCap(t *testing.T) {
	ctx := context.Background()
	// Nil logger must not panic on Store or Load.
	c := resolver_util.NewCache().WithMaxSize(4)

	makeMsg := func(name string) (resolver_util.CacheKey, *dns.Msg) {
		mq := new(dns.Msg)
		mq.SetQuestion(name, dns.TypeA)
		mr := new(dns.Msg)
		mr.SetReply(mq)
		mr.Answer = append(mr.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 1),
		})
		return resolver_util.NewCacheKey(&mq.Question[0]), mr
	}

	keys := make([]resolver_util.CacheKey, 5)
	for i := 0; i < 4; i++ {
		k, m := makeMsg(fmt.Sprintf("k%d.test.", i))
		keys[i] = k
		c.Store(ctx, k, m, time.Minute)
		time.Sleep(time.Millisecond)
	}
	if c.Len() != 4 {
		t.Fatalf("expected Len=4, got %d", c.Len())
	}

	// Updating an existing key at capacity must not evict another entry.
	k0, m0 := makeMsg("k0.test.")
	c.Store(ctx, k0, m0, time.Minute)
	if c.Len() != 4 {
		t.Fatalf("updating existing key at capacity changed Len to %d, want 4", c.Len())
	}
	for i := 0; i < 4; i++ {
		if msg, ttl := c.Load(ctx, keys[i]); msg == nil || ttl <= 0 {
			t.Fatalf("key %d unexpectedly evicted on existing-key update", i)
		}
	}

	// Inserting a 5th distinct key must evict the oldest (k1, since k0 was refreshed).
	k4, m4 := makeMsg("k4.test.")
	keys[4] = k4
	c.Store(ctx, k4, m4, time.Minute)
	if c.Len() != 4 {
		t.Fatalf("expected Len=4 after 5th insert, got %d", c.Len())
	}
	if msg, _ := c.Load(ctx, keys[1]); msg != nil {
		t.Fatalf("expected oldest key k1 to be evicted")
	}
	if msg, _ := c.Load(ctx, keys[4]); msg == nil {
		t.Fatalf("expected newest key k4 to be cached")
	}
}
