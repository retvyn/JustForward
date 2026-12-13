package cache

import (
	"context"
	"errors"
	"time"

	"github.com/go-gost/core/cache"
	"github.com/go-gost/core/logger"
)

var errRedisDisabled = errors.New("redis cache is disabled in justforward-runtime")

type RedisOptions struct {
	Addr       string
	DB         int
	Username   string
	Password   string
	DefaultTTL time.Duration
	KeyPrefix  string
	Logger     logger.Logger
}

type redisCache struct{}

func NewRedisCache(_ RedisOptions) cache.Cache                                    { return &redisCache{} }
func (*redisCache) Get(context.Context, string) (*cache.Entry, error)             { return nil, errRedisDisabled }
func (*redisCache) Set(context.Context, string, []byte, ...cache.SetOption) error { return errRedisDisabled }
func (*redisCache) Delete(context.Context, string) error                          { return errRedisDisabled }
func (*redisCache) Close() error                                                  { return nil }
