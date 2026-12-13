package auth

import (
	"context"

	"github.com/go-gost/core/auth"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) auth.Authenticator { return &grpcPlugin{} }
func (*grpcPlugin) Authenticate(context.Context, string, string, ...auth.Option) (string, bool) {
	return "", false
}
func (*grpcPlugin) Close() error { return nil }
