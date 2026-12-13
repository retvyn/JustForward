package ctx

import (
	"context"

	"github.com/go-gost/core/bypass"
)

type dialBypassKey struct{}

type dialBypass struct {
	bypass  bypass.Bypass
	service string
	host    string
}

// ContextWithDialBypass stores the service's bypass for resolved-address checks
// before an outbound dial or a direct UDP relay write.
func ContextWithDialBypass(ctx context.Context, bp bypass.Bypass, service string) context.Context {
	return ContextWithDialBypassTarget(ctx, bp, service, "")
}

// ContextWithDialBypassTarget stores the service's bypass, service name, and
// original requested destination host/address for resolved-address checks.
func ContextWithDialBypassTarget(ctx context.Context, bp bypass.Bypass, service, host string) context.Context {
	if bp == nil {
		return ctx
	}
	return context.WithValue(ctx, dialBypassKey{}, dialBypass{
		bypass:  bp,
		service: service,
		host:    host,
	})
}

// ContextWithoutDialBypass drops a dial bypass stored on ctx. Service resolver
// lookups and proxy chain hop connections use it so a nameserver or chain hop
// dial is not refused by the destination bypass.
func ContextWithoutDialBypass(ctx context.Context) context.Context {
	if _, ok := ctx.Value(dialBypassKey{}).(dialBypass); !ok {
		return ctx
	}
	return context.WithValue(ctx, dialBypassKey{}, dialBypass{})
}

// DialBypassFromContext returns the bypass and service name stored by
// ContextWithDialBypass / ContextWithDialBypassTarget, or a nil bypass.
func DialBypassFromContext(ctx context.Context) (bypass.Bypass, string) {
	v, _ := ctx.Value(dialBypassKey{}).(dialBypass)
	return v.bypass, v.service
}

// DialBypassHostFromContext returns the original requested destination
// host/address stored by ContextWithDialBypassTarget, or "".
func DialBypassHostFromContext(ctx context.Context) string {
	v, _ := ctx.Value(dialBypassKey{}).(dialBypass)
	return v.host
}
