package resolver

import (
	"errors"

	"github.com/go-gost/core/resolver"
	"github.com/go-gost/x/internal/plugin"
)

var errGRPCPluginDisabled = errors.New("grpc resolver plugin is disabled in justforward-runtime")

func NewGRPCPlugin(_ string, _ string, _ ...plugin.Option) (resolver.Resolver, error) {
	return nil, errGRPCPluginDisabled
}
