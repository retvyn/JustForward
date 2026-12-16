package mws

import (
	"errors"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/x/internal/util/mux"
	ws_util "github.com/go-gost/x/internal/util/ws"
	xmd "github.com/go-gost/x/metadata"
	"github.com/gorilla/websocket"
)

type spyMWSListenerLogger struct {
	level      logger.LogLevel
	withFields atomic.Int32
}

func (l *spyMWSListenerLogger) WithFields(map[string]any) logger.Logger {
	l.withFields.Add(1)
	return l
}
func (l *spyMWSListenerLogger) Trace(...any)          {}
func (l *spyMWSListenerLogger) Tracef(string, ...any) {}
func (l *spyMWSListenerLogger) Debug(...any)          {}
func (l *spyMWSListenerLogger) Debugf(string, ...any) {}
func (l *spyMWSListenerLogger) Info(...any)           {}
func (l *spyMWSListenerLogger) Infof(string, ...any)  {}
func (l *spyMWSListenerLogger) Warn(...any)           {}
func (l *spyMWSListenerLogger) Warnf(string, ...any)  {}
func (l *spyMWSListenerLogger) Error(...any)          {}
func (l *spyMWSListenerLogger) Errorf(string, ...any) {}
func (l *spyMWSListenerLogger) Fatal(...any)          {}
func (l *spyMWSListenerLogger) Fatalf(string, ...any) {}
func (l *spyMWSListenerLogger) GetLevel() logger.LogLevel {
	return l.level
}
func (l *spyMWSListenerLogger) IsLevelEnabled(lv logger.LogLevel) bool {
	if l.level == logger.TraceLevel {
		return true
	}
	return lv != logger.TraceLevel && lv != logger.DebugLevel
}

func TestMWSListenerWave18NilSafetyIdempotentCloseAndHotPathUpgradeLogging(t *testing.T) {
	var nilLn *mwsListener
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
		t.Fatalf("init nil-logger mws listener: %v", err)
	}
	if err := nilLogLn.Close(); err != nil {
		t.Fatalf("first close nil-logger mws listener: %v", err)
	}
	if err := nilLogLn.Close(); err != nil {
		t.Fatalf("second close nil-logger mws listener: %v", err)
	}

	// Successful MWS upgrade + stream accept at InfoLevel must not allocate WithFields map.
	spy := &spyMWSListenerLogger{level: logger.InfoLevel}
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.LoggerOption(spy),
	)
	if err := ln.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init spy mws listener: %v", err)
	}
	defer ln.Close()

	u := url.URL{Scheme: "ws", Host: ln.Addr().String(), Path: defaultPath}
	cli, resp, err := websocket.DefaultDialer.Dial(u.String(), nil)
	if err != nil {
		t.Fatalf("mws dial failed: %v", err)
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	sess, err := mux.ClientSession(ws_util.Conn(cli), nil)
	if err != nil {
		cli.Close()
		t.Fatalf("mux client session failed: %v", err)
	}
	defer sess.Close()

	stream, err := sess.GetConn()
	if err != nil {
		t.Fatalf("open stream failed: %v", err)
	}
	defer stream.Close()

	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("mws accept failed: %v", err)
	}
	if got := spy.withFields.Load(); got != 0 {
		t.Fatalf("WithFields called %d times on healthy MWS upgrade/accept at InfoLevel, want 0", got)
	}
	_ = srvConn.Close()
}
