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

func TokenOption(token string) Option          { return func(o *Options) { o.Token = token } }
func TLSConfigOption(cfg *tls.Config) Option   { return func(o *Options) { o.TLSConfig = cfg } }
func HeaderOption(header http.Header) Option   { return func(o *Options) { o.Header = header } }
func TimeoutOption(d time.Duration) Option     { return func(o *Options) { o.Timeout = d } }
func WhitelistOption(whitelist bool) Option    { return func(o *Options) { o.Whitelist = whitelist } }

func NewHTTPClient(opts *Options) *http.Client {
	if opts == nil {
		return &http.Client{}
	}
	var rt http.RoundTripper = &http.Transport{TLSClientConfig: opts.TLSConfig}
	if opts.Token != "" {
		rt = &tokenTransport{base: rt, token: opts.Token}
	}
	return &http.Client{Timeout: opts.Timeout, Transport: rt}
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
	if tr, ok := t.base.(interface{ CloseIdleConnections() }); ok {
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
