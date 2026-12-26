package ctx

import "context"

type mptcpKey struct{}

// ContextWithMPTCP returns a copy of ctx carrying the explicit Multipath TCP
// opt-in flag for outbound TCP dials (default off to preserve CVE-2026-98432 safety).
func ContextWithMPTCP(ctx context.Context, enabled bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, mptcpKey{}, enabled)
}

// MPTCPFromContext reports whether ctx explicitly opted into Multipath TCP for
// outbound TCP dials. It returns false when unset.
func MPTCPFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(mptcpKey{}).(bool)
	return v
}
