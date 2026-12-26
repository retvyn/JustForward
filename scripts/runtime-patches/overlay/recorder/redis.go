package recorder

import (
	"context"
	"errors"

	"github.com/go-gost/core/recorder"
)

var errRedisDisabled = errors.New("redis recorder is disabled in justforward-runtime")

type RedisRecorderOption func(*struct{})

func RecorderRedisRecorderOption(string) RedisRecorderOption { return nil }
func DBRedisRecorderOption(int) RedisRecorderOption          { return nil }
func UsernameRedisRecorderOption(string) RedisRecorderOption { return nil }
func PasswordRedisRecorderOption(string) RedisRecorderOption { return nil }
func KeyRedisRecorderOption(string) RedisRecorderOption      { return nil }

type redisDisabledRecorder struct{}

func RedisSetRecorder(string, ...RedisRecorderOption) recorder.Recorder       { return redisDisabledRecorder{} }
func RedisListRecorder(string, ...RedisRecorderOption) recorder.Recorder      { return redisDisabledRecorder{} }
func RedisSortedSetRecorder(string, ...RedisRecorderOption) recorder.Recorder { return redisDisabledRecorder{} }

func (redisDisabledRecorder) Record(context.Context, []byte, ...recorder.RecordOption) error {
	return errRedisDisabled
}
func (redisDisabledRecorder) Close() error { return nil }
