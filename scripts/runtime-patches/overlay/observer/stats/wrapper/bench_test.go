package wrapper

import (
	"net"
	"testing"
	"time"

	xstats "github.com/go-gost/x/observer/stats"
)

type nopConn struct{}

func (nopConn) Read(b []byte) (int, error)         { return len(b), nil }
func (nopConn) Write(b []byte) (int, error)        { return len(b), nil }
func (nopConn) Close() error                       { return nil }
func (nopConn) LocalAddr() net.Addr                { return nil }
func (nopConn) RemoteAddr() net.Addr               { return nil }
func (nopConn) SetDeadline(time.Time) error        { return nil }
func (nopConn) SetReadDeadline(time.Time) error    { return nil }
func (nopConn) SetWriteDeadline(time.Time) error   { return nil }

func BenchmarkStatsWrapper_WrapAndClose(b *testing.B) {
	s := xstats.NewStats(false)
	raw := nopConn{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := WrapConn(raw, s)
		_ = c.Close()
	}
}
