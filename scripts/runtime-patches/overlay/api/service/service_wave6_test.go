package service

import (
	"testing"
)

func TestAPIServiceHardeningAndIsClosed(t *testing.T) {
	svc, err := NewService("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	s := svc.(*server)
	if s.s.ReadHeaderTimeout != defaultReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", s.s.ReadHeaderTimeout, defaultReadHeaderTimeout)
	}
	if s.s.IdleTimeout != defaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", s.s.IdleTimeout, defaultIdleTimeout)
	}
	if s.s.MaxHeaderBytes != defaultMaxHeaderBytes {
		t.Fatalf("MaxHeaderBytes = %d, want %d", s.s.MaxHeaderBytes, defaultMaxHeaderBytes)
	}
	if s.IsClosed() {
		t.Fatalf("IsClosed() = true before Close()")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !s.IsClosed() {
		t.Fatalf("IsClosed() = false after Close()")
	}
	// Idempotent second Close() must not panic on already-closed cclose channel.
	_ = s.Close()
}
