package ingress

import (
	"context"

	"github.com/go-gost/core/ingress"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) ingress.Ingress { return &grpcPlugin{} }
func (*grpcPlugin) GetRule(context.Context, string, ...ingress.Option) *ingress.Rule {
	return nil
}
func (*grpcPlugin) SetRule(context.Context, *ingress.Rule, ...ingress.Option) bool { return false }
func (*grpcPlugin) Close() error                                                   { return nil }
