package router

import (
	"context"

	"github.com/go-gost/core/router"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) router.Router        { return &grpcPlugin{} }
func (*grpcPlugin) GetRoute(context.Context, string, ...router.Option) *router.Route { return nil }
func (*grpcPlugin) Close() error                                                { return nil }
