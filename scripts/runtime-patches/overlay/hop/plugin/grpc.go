package hop

import (
	"context"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/hop"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) hop.Hop              { return &grpcPlugin{} }
func (*grpcPlugin) Select(context.Context, ...hop.SelectOption) *chain.Node    { return nil }
func (*grpcPlugin) Close() error                                                { return nil }
