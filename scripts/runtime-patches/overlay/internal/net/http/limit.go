package http

import (
	"errors"
	"io"
)

const (
	// DefaultMaxHeaderBytes caps raw HTTP request/response header reads
	// outside net/http.Server (proxy handlers, sniffers, HTTP CONNECT
	// connectors, and tunnel entrypoints) at 64 KiB to prevent slow-loris
	// and header-flood OOM.
	DefaultMaxHeaderBytes = 64 << 10
)

// ErrHeaderTooLarge is returned by HeaderLimitReader when an HTTP header
// exceeds its configured byte budget before terminating.
var ErrHeaderTooLarge = errors.New("http: header exceeds maximum size")

// HeaderLimitReader wraps an io.Reader and enforces a byte cap while limited
// mode is active (during http.ReadRequest / http.ReadResponse header parsing).
// Call SetUnlimited immediately after header parsing completes so request/
// response bodies and upgraded streams transfer without artificial caps, and
// ResetLimit before reading the next keep-alive request header.
type HeaderLimitReader struct {
	r         io.Reader
	remaining int64
	limited   bool
}

// NewHeaderLimitReader returns a HeaderLimitReader armed with maxBytes.
// Non-positive maxBytes defaults to DefaultMaxHeaderBytes.
func NewHeaderLimitReader(r io.Reader, maxBytes int64) *HeaderLimitReader {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHeaderBytes
	}
	return &HeaderLimitReader{
		r:         r,
		remaining: maxBytes,
		limited:   true,
	}
}

// ResetLimit re-arms the header byte budget for the next keep-alive request.
func (l *HeaderLimitReader) ResetLimit(maxBytes int64) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHeaderBytes
	}
	l.remaining = maxBytes
	l.limited = true
}

// SetUnlimited disables the header byte cap so bodies and tunneled payloads
// pass through directly.
func (l *HeaderLimitReader) SetUnlimited() {
	l.limited = false
}

func (l *HeaderLimitReader) Read(p []byte) (int, error) {
	if !l.limited {
		return l.r.Read(p)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if l.remaining <= 0 {
		return 0, ErrHeaderTooLarge
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}
