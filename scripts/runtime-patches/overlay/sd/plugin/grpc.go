package sd

import (
	"context"
	"errors"

	"github.com/go-gost/core/sd"
	"github.com/go-gost/x/internal/plugin"
)

var errGRPCPluginDisabled = errors.New("grpc sd plugin is disabled in justforward-runtime")

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) sd.SD { return &grpcPlugin{} }
func (*grpcPlugin) Register(context.Context, *sd.Service, ...sd.Option) error {
	return errGRPCPluginDisabled
}
func (*grpcPlugin) Deregister(context.Context, *sd.Service) error {
	return errGRPCPluginDisabled
}
func (*grpcPlugin) Renew(context.Context, *sd.Service) error {
	return errGRPCPluginDisabled
}
func (*grpcPlugin) Get(context.Context, string) ([]*sd.Service, error) {
	return nil, errGRPCPluginDisabled
}
func (*grpcPlugin) Close() error { return nil }
