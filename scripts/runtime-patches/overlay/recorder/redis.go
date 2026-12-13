package recorder

import (
	"context"
	"errors"

	"github.com/go-gost/core/recorder"
)

var errRedisDisabled = errors.New("redis recorder is disabled in justforward-runtime")

type redisRecorderOptions struct {
	recorder string
	db       int
	username string
	password string
	key      string
}

type RedisRecorderOption func(opts *redisRecorderOptions)

func RecorderRedisRecorderOption(r string) RedisRecorderOption {
	return func(opts *redisRecorderOptions) { opts.recorder = r }
}

func DBRedisRecorderOption(db int) RedisRecorderOption {
	return func(opts *redisRecorderOptions) { opts.db = db }
}

func UsernameRedisRecorderOption(u string) RedisRecorderOption {
	return func(opts *redisRecorderOptions) { opts.username = u }
}

func PasswordRedisRecorderOption(p string) RedisRecorderOption {
	return func(opts *redisRecorderOptions) { opts.password = p }
}

func KeyRedisRecorderOption(k string) RedisRecorderOption {
	return func(opts *redisRecorderOptions) { opts.key = k }
}

type redisSetRecorder struct{}
type redisListRecorder struct{}
type redisSortedSetRecorder struct{}

func RedisSetRecorder(_ string, opts ...RedisRecorderOption) recorder.Recorder {
	var o redisRecorderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return &redisSetRecorder{}
}

func (*redisSetRecorder) Record(context.Context, []byte, ...recorder.RecordOption) error {
	return errRedisDisabled
}
func (*redisSetRecorder) Close() error { return nil }

func RedisListRecorder(_ string, opts ...RedisRecorderOption) recorder.Recorder {
	var o redisRecorderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return &redisListRecorder{}
}

func (*redisListRecorder) Record(context.Context, []byte, ...recorder.RecordOption) error {
	return errRedisDisabled
}
func (*redisListRecorder) Close() error { return nil }

func RedisSortedSetRecorder(_ string, opts ...RedisRecorderOption) recorder.Recorder {
	var o redisRecorderOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return &redisSortedSetRecorder{}
}

func (*redisSortedSetRecorder) Record(context.Context, []byte, ...recorder.RecordOption) error {
	return errRedisDisabled
}
func (*redisSortedSetRecorder) Close() error { return nil }
