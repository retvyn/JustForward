// Package plugin provides shared HTTP plugin client utilities.
// External gRPC plugin clients are disabled in justforward-runtime.
package plugin

import (
	"crypto/tls"
	"net/http"
	"time"
)

const (
	GRPC string = "grpc"
	HTTP string = "http"
)

type Options struct {
	Token     string
	TLSConfig *tls.Config
	Header    http.Header
	Timeout   time.Duration
	Whitelist bool
}

type Option func(opts *Options)

func TokenOption(token string) Option {
	return func(opts *Options) { opts.Token = token }
}

func TLSConfigOption(cfg *tls.Config) Option {
	return func(opts *Options) { opts.TLSConfig = cfg }
}

func HeaderOption(header http.Header) Option {
	return func(opts *Options) { opts.Header = header }
}

func TimeoutOption(timeout time.Duration) Option {
	return func(opts *Options) { opts.Timeout = timeout }
}

// WhitelistOption sets whether a bypass plugin operates in whitelist mode.
func WhitelistOption(whitelist bool) Option {
	return func(opts *Options) { opts.Whitelist = whitelist }
}

func NewHTTPClient(opts *Options) *http.Client {
	if opts == nil {
		return &http.Client{}
	}
	var transport http.RoundTripper = &http.Transport{
		TLSClientConfig: opts.TLSConfig,
	}
	if opts.Token != "" {
		transport = &tokenTransport{base: transport, token: opts.Token}
	}
	return &http.Client{
		Timeout:   opts.Timeout,
		Transport: transport,
	}
}

type tokenTransport struct {
	base  http.RoundTripper
	token string
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") != "" {
		return t.base.RoundTrip(req)
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(r)
}

func (t *tokenTransport) CloseIdleConnections() {
	type closeIdler interface {
		CloseIdleConnections()
	}
	if tr, ok := t.base.(closeIdler); ok {
		tr.CloseIdleConnections()
	}
}

func HTTPClientTransport(c *http.Client) *http.Transport {
	if c == nil {
		return nil
	}
	rt := c.Transport
	if tt, ok := rt.(*tokenTransport); ok {
		rt = tt.base
	}
	tr, _ := rt.(*http.Transport)
	return tr
}
