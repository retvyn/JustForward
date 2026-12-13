package rewriter

import (
	"context"
	"errors"

	"github.com/go-gost/core/rewriter"
	"github.com/go-gost/x/internal/plugin"
)

var errGRPCPluginDisabled = errors.New("grpc rewriter plugin is disabled in justforward-runtime")

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) rewriter.Rewriter { return &grpcPlugin{} }
func (*grpcPlugin) Rewrite(_ context.Context, _ []byte, _ ...rewriter.RewriteOption) ([]byte, error) {
	return nil, errGRPCPluginDisabled
}
func (*grpcPlugin) Close() error { return nil }
