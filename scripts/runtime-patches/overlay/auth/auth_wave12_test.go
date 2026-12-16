package auth

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
)

type countingAuthLoader struct {
	content string
	closes  atomic.Int32
}

func (l *countingAuthLoader) Load(ctx context.Context) (io.Reader, error) {
	return strings.NewReader(l.content), nil
}

func (l *countingAuthLoader) Close() error {
	l.closes.Add(1)
	return nil
}

func TestAuthenticatorSyncStaticInitAndIdempotentClose(t *testing.T) {
	ctx := context.Background()

	// Static credentials must be available immediately without sleeping.
	au := NewAuthenticator(
		AuthsOption(map[string]string{"alice": "secret123"}),
	).(*authenticator)
	if id, ok := au.Authenticate(ctx, "alice", "secret123"); !ok || id != "alice" {
		t.Fatalf("expected immediate static auth success, got id=%q ok=%v", id, ok)
	}
	if _, ok := au.Authenticate(ctx, "alice", "wrong"); ok {
		t.Fatal("expected wrong password to fail")
	}

	// Close clears credentials and is idempotent.
	_ = au.Close()
	_ = au.Close()
	if _, ok := au.Authenticate(ctx, "alice", "secret123"); ok {
		t.Fatal("expected Authenticate to fail after Close cleared kvs")
	}

	ldr := &countingAuthLoader{content: "bob pass456\n"}
	dyn := NewAuthenticator(FileLoaderOption(ldr)).(*authenticator)
	_ = dyn.Close()
	_ = dyn.Close()
	if got := ldr.closes.Load(); got != 1 {
		t.Fatalf("expected fileLoader.Close once, got %d", got)
	}
}
