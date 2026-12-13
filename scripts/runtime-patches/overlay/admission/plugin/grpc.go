package admission

import (
	"context"

	"github.com/go-gost/core/admission"
	"github.com/go-gost/x/internal/plugin"
)

type grpcPlugin struct{}

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) admission.Admission { return &grpcPlugin{} }
func (*grpcPlugin) Admit(context.Context, string, string, ...admission.Option) bool { return false }
func (*grpcPlugin) Close() error                                                    { return nil }
