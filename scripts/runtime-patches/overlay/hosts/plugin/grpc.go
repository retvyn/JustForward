package hosts

import (
	"context"
	"net"

	"github.com/go-gost/core/hosts"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) hosts.HostMapper { return &grpcPlugin{} }
func (*grpcPlugin) Lookup(context.Context, string, string, ...hosts.Option) ([]net.IP, bool) {
	return nil, false
}
func (*grpcPlugin) Close() error { return nil }
