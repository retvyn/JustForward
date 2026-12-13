package plugin

import (
	"context"
	"errors"
	"net"

	"github.com/go-gost/x/internal/plugin"
	xp2p "github.com/go-gost/x/p2p"
)

var errGRPCPluginDisabled = errors.New("grpc p2p plugin is disabled in justforward-runtime")

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) xp2p.Tunnel { return &grpcPlugin{} }
func (*grpcPlugin) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, errGRPCPluginDisabled
}
func (*grpcPlugin) Close() error { return nil }
