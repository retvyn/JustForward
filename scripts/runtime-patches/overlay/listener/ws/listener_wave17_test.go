package ws

import (
	"errors"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	xmd "github.com/go-gost/x/metadata"
	"github.com/gorilla/websocket"
)

type spyWSListenerLogger struct {
	level      logger.LogLevel
	withFields atomic.Int32
}

func (l *spyWSListenerLogger) WithFields(map[string]any) logger.Logger {
	l.withFields.Add(1)
	return l
}
func (l *spyWSListenerLogger) Trace(...any)          {}
func (l *spyWSListenerLogger) Tracef(string, ...any) {}
func (l *spyWSListenerLogger) Debug(...any)          {}
func (l *spyWSListenerLogger) Debugf(string, ...any) {}
func (l *spyWSListenerLogger) Info(...any)           {}
func (l *spyWSListenerLogger) Infof(string, ...any)  {}
func (l *spyWSListenerLogger) Warn(...any)           {}
func (l *spyWSListenerLogger) Warnf(string, ...any)  {}
func (l *spyWSListenerLogger) Error(...any)          {}
func (l *spyWSListenerLogger) Errorf(string, ...any) {}
func (l *spyWSListenerLogger) Fatal(...any)          {}
func (l *spyWSListenerLogger) Fatalf(string, ...any) {}
func (l *spyWSListenerLogger) GetLevel() logger.LogLevel {
	return l.level
}
func (l *spyWSListenerLogger) IsLevelEnabled(lv logger.LogLevel) bool {
	if l.level == logger.TraceLevel {
		return true
	}
	return lv != logger.TraceLevel && lv != logger.DebugLevel
}

func TestWSListenerWave17NilSafetyIdempotentCloseAndHotPathUpgradeLogging(t *testing.T) {
	var nilLn *wsListener
	if nilLn.Addr() != nil {
		t.Fatalf("nil Addr must be nil")
	}
	if _, err := nilLn.Accept(); !errors.Is(err, listener.ErrClosed) {
		t.Fatalf("nil Accept = %v, want ErrClosed", err)
	}
	if err := nilLn.Close(); err != nil {
		t.Fatalf("nil Close = %v", err)
	}

	// Nil logger & nil option must not panic even with keepalive enabled.
	nilLogLn := NewListener(nil, listener.AddrOption("127.0.0.1:0"))
	if err := nilLogLn.Init(xmd.NewMetadata(map[string]any{"keepalive": true})); err != nil {
		t.Fatalf("init nil-logger ws listener: %v", err)
	}
	if err := nilLogLn.Close(); err != nil {
		t.Fatalf("close nil-logger ws listener: %v", err)
	}
	if err := nilLogLn.Close(); err != nil {
		t.Fatalf("second close nil-logger ws listener: %v", err)
	}

	// Successful WS upgrade at InfoLevel must not allocate WithFields map.
	spy := &spyWSListenerLogger{level: logger.InfoLevel}
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(spy),
	)
	if err := ln.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init spy ws listener: %v", err)
	}
	defer ln.Close()

	u := url.URL{Scheme: "ws", Host: ln.Addr().String(), Path: defaultPath}
	cli, resp, err := websocket.DefaultDialer.Dial(u.String(), nil)
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	defer cli.Close()

	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("ws accept failed: %v", err)
	}
	_ = srvConn.Close()

	if got := spy.withFields.Load(); got != 0 {
		t.Fatalf("WithFields called %d times on successful upgrade at InfoLevel, want 0", got)
	}
}
