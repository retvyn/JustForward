package observer

import (
	"context"
	"errors"

	"github.com/go-gost/core/observer"
	"github.com/go-gost/x/internal/plugin"
)

var errGRPCPluginDisabled = errors.New("grpc observer plugin is disabled in justforward-runtime")

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) observer.Observer { return &grpcPlugin{} }
func (*grpcPlugin) Observe(context.Context, []observer.Event, ...observer.Option) error {
	return errGRPCPluginDisabled
}
func (*grpcPlugin) Close() error { return nil }
