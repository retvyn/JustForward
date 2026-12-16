package relay

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/logger"
	xmd "github.com/go-gost/x/metadata"
)

type spyRelayLogger struct {
	level      logger.LogLevel
	withFields atomic.Int32
}

func (l *spyRelayLogger) WithFields(map[string]any) logger.Logger {
	l.withFields.Add(1)
	return l
}
func (l *spyRelayLogger) Trace(...any)          {}
func (l *spyRelayLogger) Tracef(string, ...any) {}
func (l *spyRelayLogger) Debug(...any)          {}
func (l *spyRelayLogger) Debugf(string, ...any) {}
func (l *spyRelayLogger) Info(...any)           {}
func (l *spyRelayLogger) Infof(string, ...any)  {}
func (l *spyRelayLogger) Warn(...any)           {}
func (l *spyRelayLogger) Warnf(string, ...any)  {}
func (l *spyRelayLogger) Error(...any)          {}
func (l *spyRelayLogger) Errorf(string, ...any) {}
func (l *spyRelayLogger) Fatal(...any)          {}
func (l *spyRelayLogger) Fatalf(string, ...any) {}
func (l *spyRelayLogger) GetLevel() logger.LogLevel {
	return l.level
}
func (l *spyRelayLogger) IsLevelEnabled(lv logger.LogLevel) bool {
	return lv >= l.level
}

func TestRelayConnectorWave16NilSafetyAndHotPathLogGating(t *testing.T) {
	// Nil option and nil logger must not panic.
	c := NewConnector(nil)
	if err := c.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	rc := c.(*relayConnector)

	if _, err := rc.Connect(context.Background(), nil, "tcp", "127.0.0.1:80"); err == nil {
		t.Fatalf("expected error on nil conn")
	}
	if _, err := rc.Bind(context.Background(), nil, "tcp", "127.0.0.1:0"); err == nil {
		t.Fatalf("expected error on nil bind conn")
	}

	// Info-level logger must skip WithFields map allocation on hot Connect path.
	spy := &spyRelayLogger{level: logger.InfoLevel}
	c2 := NewConnector(connector.LoggerOption(spy))
	if err := c2.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init spy: %v", err)
	}
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	cc, err := c2.Connect(context.Background(), p2, "tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatalf("Connect delayed failed: %v", err)
	}
	if cc == nil {
		t.Fatalf("expected non-nil conn")
	}
	if got := spy.withFields.Load(); got != 0 {
		t.Fatalf("WithFields called %d times at InfoLevel, want 0", got)
	}

	// Nil/empty bindListener safety.
	var nilLn *bindListener
	if _, err := nilLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil bindListener Accept = %v, want net.ErrClosed", err)
	}
	if err := nilLn.Close(); err != nil {
		t.Fatalf("nil bindListener Close = %v", err)
	}
	emptyLn := &bindListener{}
	if _, err := emptyLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("empty bindListener Accept = %v, want net.ErrClosed", err)
	}
	if err := emptyLn.Close(); err != nil {
		t.Fatalf("empty bindListener Close = %v", err)
	}
}
