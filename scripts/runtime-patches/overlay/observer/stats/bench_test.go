package stats

import (
	"testing"

	"github.com/go-gost/core/observer/stats"
)

func BenchmarkStats_AddParallel(b *testing.B) {
	s := NewStats(false)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			switch i & 3 {
			case 0:
				s.Add(stats.KindInputBytes, 4096)
			case 1:
				s.Add(stats.KindOutputBytes, 4096)
			case 2:
				s.Add(stats.KindTotalConns, 1)
			default:
				s.Add(stats.KindTotalErrs, 1)
			}
			i++
		}
	})
}
