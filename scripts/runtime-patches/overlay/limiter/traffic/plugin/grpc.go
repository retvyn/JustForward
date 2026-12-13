package traffic

import (
	"context"

	"github.com/go-gost/core/limiter"
	"github.com/go-gost/core/limiter/traffic"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) traffic.TrafficLimiter {
	return &grpcPlugin{}
}
func (*grpcPlugin) In(context.Context, string, ...limiter.Option) traffic.Limiter  { return nil }
func (*grpcPlugin) Out(context.Context, string, ...limiter.Option) traffic.Limiter { return nil }
func (*grpcPlugin) Close() error                                                   { return nil }
