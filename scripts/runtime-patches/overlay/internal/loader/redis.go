package loader

import (
	"context"
	"errors"
	"io"
)

const (
	// DefaultRedisKey is the default Redis key used by loaders.
	DefaultRedisKey = "gost"
)

var errRedisDisabled = errors.New("redis loader is disabled in justforward-runtime")

type redisLoaderOptions struct {
	db       int
	username string
	password string
	key      string
}

// RedisLoaderOption configures a Redis loader.
type RedisLoaderOption func(opts *redisLoaderOptions)

// DBRedisLoaderOption sets the Redis database number.
func DBRedisLoaderOption(db int) RedisLoaderOption {
	return func(opts *redisLoaderOptions) { opts.db = db }
}

// UsernameRedisLoaderOption sets the Redis username.
func UsernameRedisLoaderOption(username string) RedisLoaderOption {
	return func(opts *redisLoaderOptions) { opts.username = username }
}

// PasswordRedisLoaderOption sets the Redis password.
func PasswordRedisLoaderOption(password string) RedisLoaderOption {
	return func(opts *redisLoaderOptions) { opts.password = password }
}

// KeyRedisLoaderOption sets the Redis key.
func KeyRedisLoaderOption(key string) RedisLoaderOption {
	return func(opts *redisLoaderOptions) { opts.key = key }
}

type redisStringLoader struct{}

func RedisStringLoader(_ string, opts ...RedisLoaderOption) Loader {
	var options redisLoaderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	return &redisStringLoader{}
}

func (*redisStringLoader) Load(context.Context) (io.Reader, error) { return nil, errRedisDisabled }
func (*redisStringLoader) Close() error                            { return nil }

type redisSetLoader struct{}

func RedisSetLoader(_ string, opts ...RedisLoaderOption) Loader {
	var options redisLoaderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	return &redisSetLoader{}
}

func (*redisSetLoader) Load(context.Context) (io.Reader, error) { return nil, errRedisDisabled }
func (*redisSetLoader) List(context.Context) ([]string, error)  { return nil, errRedisDisabled }
func (*redisSetLoader) Close() error                            { return nil }

type redisListLoader struct{}

func RedisListLoader(_ string, opts ...RedisLoaderOption) Loader {
	var options redisLoaderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	return &redisListLoader{}
}

func (*redisListLoader) Load(context.Context) (io.Reader, error) { return nil, errRedisDisabled }
func (*redisListLoader) List(context.Context) ([]string, error)  { return nil, errRedisDisabled }
func (*redisListLoader) Close() error                            { return nil }

type redisHashLoader struct{}

func RedisHashLoader(_ string, opts ...RedisLoaderOption) Loader {
	var options redisLoaderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	return &redisHashLoader{}
}

func (*redisHashLoader) Load(context.Context) (io.Reader, error)        { return nil, errRedisDisabled }
func (*redisHashLoader) List(context.Context) ([]string, error)         { return nil, errRedisDisabled }
func (*redisHashLoader) Map(context.Context) (map[string]string, error) { return nil, errRedisDisabled }
func (*redisHashLoader) Close() error                                   { return nil }
