package recorder

import (
	"context"
	"errors"

	"github.com/go-gost/core/recorder"
	"github.com/go-gost/x/internal/plugin"
)

var errGRPCPluginDisabled = errors.New("grpc recorder plugin is disabled in justforward-runtime")

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) recorder.Recorder { return &grpcPlugin{} }
func (*grpcPlugin) Record(context.Context, []byte, ...recorder.RecordOption) error {
	return errGRPCPluginDisabled
}
func (*grpcPlugin) Close() error { return nil }
