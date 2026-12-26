package loader

import (
	"context"
	"errors"
	"io"
)

const DefaultRedisKey = "gost"

var errRedisDisabled = errors.New("redis loader is disabled in justforward-runtime")

type redisLoaderOptions struct {
	db                       int
	username, password, key  string
}

type RedisLoaderOption func(opts *redisLoaderOptions)

func DBRedisLoaderOption(db int) RedisLoaderOption           { return func(o *redisLoaderOptions) { o.db = db } }
func UsernameRedisLoaderOption(u string) RedisLoaderOption   { return func(o *redisLoaderOptions) { o.username = u } }
func PasswordRedisLoaderOption(p string) RedisLoaderOption   { return func(o *redisLoaderOptions) { o.password = p } }
func KeyRedisLoaderOption(k string) RedisLoaderOption        { return func(o *redisLoaderOptions) { o.key = k } }

type redisStringLoader struct{}
type redisSetLoader struct{}
type redisListLoader struct{}
type redisHashLoader struct{}

func applyRedisOpts(opts []RedisLoaderOption) {
	var o redisLoaderOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
}

func RedisStringLoader(_ string, opts ...RedisLoaderOption) Loader { applyRedisOpts(opts); return &redisStringLoader{} }
func RedisSetLoader(_ string, opts ...RedisLoaderOption) Loader    { applyRedisOpts(opts); return &redisSetLoader{} }
func RedisListLoader(_ string, opts ...RedisLoaderOption) Loader   { applyRedisOpts(opts); return &redisListLoader{} }
func RedisHashLoader(_ string, opts ...RedisLoaderOption) Loader   { applyRedisOpts(opts); return &redisHashLoader{} }

func (*redisStringLoader) Load(context.Context) (io.Reader, error)      { return nil, errRedisDisabled }
func (*redisStringLoader) Close() error                                 { return nil }
func (*redisSetLoader) Load(context.Context) (io.Reader, error)         { return nil, errRedisDisabled }
func (*redisSetLoader) List(context.Context) ([]string, error)          { return nil, errRedisDisabled }
func (*redisSetLoader) Close() error                                    { return nil }
func (*redisListLoader) Load(context.Context) (io.Reader, error)        { return nil, errRedisDisabled }
func (*redisListLoader) List(context.Context) ([]string, error)         { return nil, errRedisDisabled }
func (*redisListLoader) Close() error                                   { return nil }
func (*redisHashLoader) Load(context.Context) (io.Reader, error)        { return nil, errRedisDisabled }
func (*redisHashLoader) List(context.Context) ([]string, error)         { return nil, errRedisDisabled }
func (*redisHashLoader) Map(context.Context) (map[string]string, error) { return nil, errRedisDisabled }
func (*redisHashLoader) Close() error                                   { return nil }
