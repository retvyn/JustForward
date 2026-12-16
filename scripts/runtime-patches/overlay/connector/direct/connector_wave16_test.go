package direct

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/logger"
	mdx "github.com/go-gost/x/metadata"
)

type spyDirectLogger struct {
	level      logger.LogLevel
	withFields atomic.Int32
}

func (l *spyDirectLogger) WithFields(map[string]any) logger.Logger {
	l.withFields.Add(1)
	return l
}
func (l *spyDirectLogger) Trace(...any)          {}
func (l *spyDirectLogger) Tracef(string, ...any) {}
func (l *spyDirectLogger) Debug(...any)          {}
func (l *spyDirectLogger) Debugf(string, ...any) {}
func (l *spyDirectLogger) Info(...any)           {}
func (l *spyDirectLogger) Infof(string, ...any)  {}
func (l *spyDirectLogger) Warn(...any)           {}
func (l *spyDirectLogger) Warnf(string, ...any)  {}
func (l *spyDirectLogger) Error(...any)          {}
func (l *spyDirectLogger) Errorf(string, ...any) {}
func (l *spyDirectLogger) Fatal(...any)          {}
func (l *spyDirectLogger) Fatalf(string, ...any) {}
func (l *spyDirectLogger) GetLevel() logger.LogLevel {
	return l.level
}
func (l *spyDirectLogger) IsLevelEnabled(lv logger.LogLevel) bool {
	return lv >= l.level
}

func TestDirectConnectorWave16HotPathLogGatingAndNilSafety(t *testing.T) {
	infoSpy := &spyDirectLogger{level: logger.InfoLevel}
	c := NewConnector(nil, connector.LoggerOption(infoSpy))
	if err := c.Init(mdx.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}

	// Dialer returning nil conn must fail cleanly without panicking.
	if _, err := c.Connect(context.Background(), nil, "tcp", "127.0.0.1:80",
		nil,
		connector.DialerConnectOption(&testDialer{conn: nil, err: nil}),
	); err == nil {
		t.Fatalf("expected error when dialer returns nil conn")
	}

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	cc, err := c.Connect(context.Background(), nil, "tcp", "127.0.0.1:80",
		connector.DialerConnectOption(&testDialer{conn: p1}),
	)
	if err != nil || cc != p1 {
		t.Fatalf("Connect infoSpy = (%v, %v)", cc, err)
	}
	if got := infoSpy.withFields.Load(); got != 0 {
		t.Fatalf("WithFields called %d times at InfoLevel, want 0", got)
	}

	debugSpy := &spyDirectLogger{level: logger.DebugLevel}
	cDebug := NewConnector(connector.LoggerOption(debugSpy))
	if _, err := cDebug.Connect(context.Background(), nil, "tcp", "127.0.0.1:80",
		connector.DialerConnectOption(&testDialer{conn: p1}),
	); err != nil {
		t.Fatalf("Connect debugSpy failed: %v", err)
	}
	if got := debugSpy.withFields.Load(); got != 1 {
		t.Fatalf("WithFields called %d times at DebugLevel, want 1", got)
	}
}
