package main

import (
	"testing"

	"github.com/go-gost/x/registry"
)

func TestJustForwardRequiredRegistrations(t *testing.T) {
	for _, name := range []string{"direct", "virtual", "forward", "http", "relay", "sni", "socks4", "socks4a", "socks5", "socks", "tcp", "tunnel"} {
		if registry.ConnectorRegistry().Get(name) == nil {
			t.Errorf("missing connector: %s", name)
		}
	}
	for _, name := range []string{"direct", "virtual", "mtcp", "mtls", "mws", "mwss", "tcp", "tls", "udp", "ws", "wss"} {
		if registry.DialerRegistry().Get(name) == nil {
			t.Errorf("missing dialer: %s", name)
		}
	}
	for _, name := range []string{"api", "auto", "tcp", "udp", "forward", "rtcp", "rudp", "http", "relay", "sni", "socks4", "socks4a", "socks5", "socks", "tunnel"} {
		if registry.HandlerRegistry().Get(name) == nil {
			t.Errorf("missing handler: %s", name)
		}
	}
	for _, name := range []string{"mtcp", "mtls", "mws", "mwss", "rtcp", "rudp", "tcp", "tls", "udp", "ws", "wss"} {
		if registry.ListenerRegistry().Get(name) == nil {
			t.Errorf("missing listener: %s", name)
		}
	}
	for _, name := range []string{"tun", "tap", "tungo", "sshd", "kcp", "quic", "dtls", "grpc"} {
		if registry.ListenerRegistry().Get(name) != nil {
			t.Errorf("expected trimmed listener unregistered: %s", name)
		}
	}
}
