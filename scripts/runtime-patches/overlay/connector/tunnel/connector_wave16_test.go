package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/logger"
	"github.com/go-gost/relay"
	xmd "github.com/go-gost/x/metadata"
)

type spyTunnelLogger struct {
	level      logger.LogLevel
	withFields atomic.Int32
}

func (l *spyTunnelLogger) WithFields(map[string]any) logger.Logger {
	l.withFields.Add(1)
	return l
}
func (l *spyTunnelLogger) Trace(...any)          {}
func (l *spyTunnelLogger) Tracef(string, ...any) {}
func (l *spyTunnelLogger) Debug(...any)          {}
func (l *spyTunnelLogger) Debugf(string, ...any) {}
func (l *spyTunnelLogger) Info(...any)           {}
func (l *spyTunnelLogger) Infof(string, ...any)  {}
func (l *spyTunnelLogger) Warn(...any)           {}
func (l *spyTunnelLogger) Warnf(string, ...any)  {}
func (l *spyTunnelLogger) Error(...any)          {}
func (l *spyTunnelLogger) Errorf(string, ...any) {}
func (l *spyTunnelLogger) Fatal(...any)          {}
func (l *spyTunnelLogger) Fatalf(string, ...any) {}
func (l *spyTunnelLogger) GetLevel() logger.LogLevel {
	return l.level
}
func (l *spyTunnelLogger) IsLevelEnabled(lv logger.LogLevel) bool {
	return lv >= l.level
}

func TestTunnelConnectorWave16NilSafetyDeadlinesAndMissingBindAddr(t *testing.T) {
	c := NewConnector(nil)
	if err := c.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init: %v", err)
	}
	tc := c.(*tunnelConnector)
	if tc.md.connectTimeout != defaultConnectTimeout {
		t.Fatalf("default connectTimeout = %v, want %v", tc.md.connectTimeout, defaultConnectTimeout)
	}

	if _, err := tc.Connect(context.Background(), nil, "tcp", "127.0.0.1:80"); err == nil {
		t.Fatalf("expected error on nil Connect conn")
	}
	if _, err := tc.Bind(context.Background(), nil, "tcp", "127.0.0.1:0"); err == nil {
		t.Fatalf("expected error on nil Bind conn")
	}

	// Tighter ctx.Deadline must bound Connect against a silent peer.
	spy := &spyTunnelLogger{level: logger.InfoLevel}
	tc2 := NewConnector(connector.LoggerOption(spy)).(*tunnelConnector)
	if err := tc2.Init(xmd.NewMetadata(nil)); err != nil {
		t.Fatalf("init spy: %v", err)
	}

	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	go func() {
		_, _ = io.Copy(io.Discard, p1)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := tc2.Connect(ctx, p2, "tcp", "127.0.0.1:80")
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Connect silent peer err = %v, want timeout", err)
	}
	if got := spy.withFields.Load(); got != 0 {
		t.Fatalf("WithFields called %d times at InfoLevel, want 0", got)
	}

	// Tighter ctx.Deadline must also bound Bind against a silent peer.
	b1, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	go func() {
		_, _ = io.Copy(io.Discard, b1)
	}()
	bctx, bcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer bcancel()
	_, err = tc2.Bind(bctx, b2, "tcp", "127.0.0.1:0")
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Bind silent peer err = %v, want timeout", err)
	}

	// Server StatusOK without FeatureAddr must return error instead of panicking.
	m1, m2 := net.Pipe()
	defer m1.Close()
	defer m2.Close()
	go func() {
		req := relay.Request{}
		_, _ = req.ReadFrom(m1)
		resp := relay.Response{
			Version: relay.Version1,
			Status:  relay.StatusOK,
		}
		_, _ = resp.WriteTo(m1)
	}()
	if _, err := tc2.Bind(context.Background(), m2, "tcp", "127.0.0.1:0"); err == nil {
		t.Fatalf("expected error when server omits FeatureAddr")
	}

	// Nil/empty bindListener safety.
	var nilLn *bindListener
	if _, err := nilLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil bindListener Accept = %v, want net.ErrClosed", err)
	}
	if err := nilLn.Close(); err != nil {
		t.Fatalf("nil bindListener Close = %v", err)
	}
}
