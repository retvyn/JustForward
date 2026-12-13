package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"testing"
)

// Deterministic xorshift64* PRNG with shrinking property-test harness.
type propRNG struct{ state uint64 }

func newPropRNG(name string) *propRNG {
	var seed uint64
	if raw := os.Getenv("JUSTFORWARD_PROP_SEED"); raw != "" {
		if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
			seed = v
		}
	}
	if seed == 0 {
		seed = fnv64aAddString(fnv64aOffset, name)
	}
	if seed == 0 {
		seed = 0x9e3779b97f4a7c15
	}
	return &propRNG{state: seed}
}
func (r *propRNG) Uint64() uint64 {
	x := r.state
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.state = x
	return x * 2685821657736338717
}
func (r *propRNG) Intn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(r.Uint64() % uint64(n))
}
func (r *propRNG) IntRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + r.Intn(hi-lo+1)
}
func (r *propRNG) Bool() bool { return r.Uint64()&1 == 1 }
func (r *propRNG) Bytes(minLen, maxLen int) []byte {
	n := r.IntRange(minLen, maxLen)
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint64())
	}
	return b
}
func (r *propRNG) PickString(xs ...string) string { return xs[r.Intn(len(xs))] }

func (r *propRNG) Addr4() netip.Addr {
	switch r.Intn(8) {
	case 0:
		return netip.AddrFrom4([4]byte{127, 0, 0, byte(1 + r.Intn(4))})
	case 1:
		return netip.AddrFrom4([4]byte{10, byte(r.Intn(4)), byte(r.Intn(256)), byte(r.Intn(256))})
	case 2:
		return netip.AddrFrom4([4]byte{192, 168, byte(r.Intn(8)), byte(r.Intn(256))})
	default:
		return netip.AddrFrom4([4]byte{byte(1 + r.Intn(222)), byte(r.Intn(256)), byte(r.Intn(256)), byte(1 + r.Intn(254))})
	}
}
func (r *propRNG) Addr6() netip.Addr {
	var b [16]byte
	switch r.Intn(6) {
	case 0:
		return netip.MustParseAddr("::1")
	case 1:
		b[0], b[1], b[15] = 0x20, 0x01, byte(1+r.Intn(254))
		b[2], b[3] = 0x0d, 0xb8
		b[14] = byte(r.Intn(256))
	case 2:
		b[0], b[1], b[15] = 0xfc, 0x00, byte(1+r.Intn(254))
	default:
		binary.BigEndian.PutUint64(b[:8], r.Uint64())
		binary.BigEndian.PutUint64(b[8:], r.Uint64())
		b[0] = 0x20 | (b[0] & 0x0f)
	}
	return netip.AddrFrom16(b)
}
func (r *propRNG) Addr() netip.Addr {
	if r.Bool() {
		return r.Addr4()
	}
	return r.Addr6()
}
func (r *propRNG) Prefix() netip.Prefix {
	if r.Bool() {
		return netip.PrefixFrom(r.Addr4(), r.IntRange(0, 32)).Masked()
	}
	return netip.PrefixFrom(r.Addr6(), r.IntRange(0, 128)).Masked()
}
func (r *propRNG) ProtocolPayload() (string, []byte) {
	switch r.Intn(7) {
	case 0:
		m := r.PickString("GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "TRACE")
		return "http", []byte(fmt.Sprintf("%s /p/%d HTTP/1.%d\r\nHost: ex.com\r\n\r\n", m, r.Intn(999), r.Intn(2)))
	case 1:
		return "http", append([]byte(nil), http2Preface...)
	case 2:
		recLen := r.IntRange(protocolGuardTLSMinRecordSize, 512)
		hsLen := recLen - 4
		b := make([]byte, 9+hsLen)
		b[0], b[1], b[2] = 0x16, 0x03, byte(r.IntRange(1, 4))
		binary.BigEndian.PutUint16(b[3:5], uint16(recLen))
		b[5] = 0x01
		b[6], b[7], b[8] = byte(hsLen>>16), byte(hsLen>>8), byte(hsLen)
		return "tls", b
	case 3:
		n := r.IntRange(1, 4)
		b := make([]byte, 2+n)
		b[0], b[1] = 0x05, byte(n)
		for i := range n {
			b[2+i] = byte(i)
		}
		return "socks5", b
	case 4:
		b := []byte{0x04, 0x01, 0x00, 0x50, 1, 2, 3, 4, 'u', 0x00}
		if r.Bool() {
			b = []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00, 'e', 'x', '.', 'c', 'o', 'm', 0x00}
		}
		return "socks4", b
	case 5:
		return "ssh", []byte("SSH-2.0-OpenSSH_9.6\r\n")
	default:
		b := append([]byte{0x13}, []byte("BitTorrent protocol")...)
		return "bittorrent", append(b, make([]byte, 48)...)
	}
}

func shrinkSlice[T any](xs []T) [][]T {
	if len(xs) <= 1 {
		return nil
	}
	out := make([][]T, 0, len(xs)+2)
	half := len(xs) / 2
	out = append(out, append([]T(nil), xs[:half]...), append([]T(nil), xs[half:]...))
	for i := range xs {
		c := make([]T, 0, len(xs)-1)
		c = append(c, xs[:i]...)
		c = append(c, xs[i+1:]...)
		out = append(out, c)
	}
	return out
}
func shrinkInt(v int) []int {
	if v == 0 {
		return nil
	}
	out := []int{0, v / 2}
	if v > 0 {
		out = append(out, v-1)
	} else {
		out = append(out, v+1)
	}
	return out
}

func propCheck[T any](t *testing.T, name string, trials int, gen func(*propRNG) T, shrink func(T) []T, pred func(T) error) {
	t.Helper()
	rng := newPropRNG(name)
	seed := rng.state
	for i := range trials {
		val := gen(rng)
		err := pred(val)
		if err == nil {
			continue
		}
		best, bestErr := val, err
		if shrink != nil {
			for range 64 {
				improved := false
				for _, cand := range shrink(best) {
					if cerr := pred(cand); cerr != nil {
						best, bestErr, improved = cand, cerr, true
						break
					}
				}
				if !improved {
					break
				}
			}
		}
		t.Fatalf("property %q failed on trial %d (seed=%d): %v\nshrunk input: %#v", name, i, seed, bestErr, best)
	}
}
