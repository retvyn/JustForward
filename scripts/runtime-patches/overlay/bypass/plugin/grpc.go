package bypass

import (
	"context"

	"github.com/go-gost/core/bypass"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct {
	whitelist bool
}

func NewGRPCPlugin(_ string, _ string, opts ...plugin.Option) bypass.Bypass {
	var options plugin.Options
	for _, opt := range opts {
		opt(&options)
	}
	return &grpcPlugin{whitelist: options.Whitelist}
}

func (p *grpcPlugin) Contains(context.Context, string, string, ...bypass.Option) bool {
	return p.whitelist
}

func (p *grpcPlugin) IsWhitelist() bool { return p.whitelist }
func (*grpcPlugin) Close() error        { return nil }
