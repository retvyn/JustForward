package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-gost/core/connector"
	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	md "github.com/go-gost/core/metadata"
	cstats "github.com/go-gost/core/observer/stats"
	crecorder "github.com/go-gost/core/recorder"
	admplugin "github.com/go-gost/x/admission/plugin"
	"github.com/go-gost/x/api"
	apisvc "github.com/go-gost/x/api/service"
	"github.com/go-gost/x/auth"
	authplugin "github.com/go-gost/x/auth/plugin"
	bpplugin "github.com/go-gost/x/bypass/plugin"
	"github.com/go-gost/x/cache"
	"github.com/go-gost/x/config"
	conn_relay "github.com/go-gost/x/connector/relay"
	d_tls "github.com/go-gost/x/dialer/tls"
	d_ws "github.com/go-gost/x/dialer/ws"
	h_relay "github.com/go-gost/x/handler/relay"
	hopplugin "github.com/go-gost/x/hop/plugin"
	hostsplugin "github.com/go-gost/x/hosts/plugin"
	ingplugin "github.com/go-gost/x/ingress/plugin"
	"github.com/go-gost/x/internal/loader"
	"github.com/go-gost/x/internal/plugin"
	xtls "github.com/go-gost/x/internal/util/tls"
	xws "github.com/go-gost/x/internal/util/ws"
	tlplugin "github.com/go-gost/x/limiter/traffic/plugin"
	l_mtcp "github.com/go-gost/x/listener/mtcp"
	l_mtls "github.com/go-gost/x/listener/mtls"
	l_mws "github.com/go-gost/x/listener/mws"
	l_ws "github.com/go-gost/x/listener/ws"
	xlogger "github.com/go-gost/x/logger"
	xmd "github.com/go-gost/x/metadata"
	obsplugin "github.com/go-gost/x/observer/plugin"
	"github.com/go-gost/x/observer/stats"
	p2pplugin "github.com/go-gost/x/p2p/plugin"
	"github.com/go-gost/x/recorder"
	recplugin "github.com/go-gost/x/recorder/plugin"
	"github.com/go-gost/x/registry"
	resplugin "github.com/go-gost/x/resolver/plugin"
	rewplugin "github.com/go-gost/x/rewriter/plugin"
	rtplugin "github.com/go-gost/x/router/plugin"
	sdplugin "github.com/go-gost/x/sd/plugin"
	xservice "github.com/go-gost/x/service"
)

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "temp" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

type tempErrListener struct{ closed chan struct{} }

func (l *tempErrListener) Init(md.Metadata) error { return nil }
func (l *tempErrListener) Addr() net.Addr         { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (l *tempErrListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
		return nil, &net.OpError{Op: "accept", Err: timeoutNetErr{}}
	}
}
func (l *tempErrListener) Close() error {
	select { case <-l.closed: default: close(l.closed) }
	return nil
}

type nilStatusSvc struct{}

func (nilStatusSvc) Addr() net.Addr           { return nil }
func (nilStatusSvc) Serve() error             { return nil }
func (nilStatusSvc) Close() error             { return nil }
func (nilStatusSvc) Status() *xservice.Status { return nil }

func TestFailClosedPluginAndRedisStubs(t *testing.T) {
	ctx := context.Background()
	_, authOK := authplugin.NewGRPCPlugin("a", "127.0.0.1:1").Authenticate(ctx, "u", "p")
	_, hostOK := hostsplugin.NewGRPCPlugin("h", "127.0.0.1:1").Lookup(ctx, "ip4", "a.com")
	_, p2pErr := p2pplugin.NewGRPCPlugin("p", "127.0.0.1:1").Dial(ctx, "a", "b")
	_, resErr := resplugin.NewGRPCPlugin("r", "127.0.0.1:1")
	_, rewErr := rewplugin.NewGRPCPlugin("r", "127.0.0.1:1").Rewrite(ctx, nil)
	_, sdErr := sdplugin.NewGRPCPlugin("s", "127.0.0.1:1").Get(ctx, "svc")
	tl := tlplugin.NewGRPCPlugin("t", "127.0.0.1:1")
	if admplugin.NewGRPCPlugin("a", "127.0.0.1:1").Admit(ctx, "tcp", "1.2.3.4") || authOK || hostOK ||
		bpplugin.NewGRPCPlugin("b", "127.0.0.1:1").Contains(ctx, "tcp", "1.1.1.1:80") ||
		!bpplugin.NewGRPCPlugin("b", "127.0.0.1:1", plugin.WhitelistOption(true)).Contains(ctx, "tcp", "1.1.1.1:80") ||
		hopplugin.NewGRPCPlugin("h", "127.0.0.1:1").Select(ctx) != nil ||
		ingplugin.NewGRPCPlugin("i", "127.0.0.1:1").GetRule(ctx, "a.com") != nil ||
		ingplugin.NewGRPCPlugin("i", "127.0.0.1:1").SetRule(ctx, nil) ||
		tl.In(ctx, "k") != nil || tl.Out(ctx, "k") != nil ||
		obsplugin.NewGRPCPlugin("o", "127.0.0.1:1").Observe(ctx, nil) == nil || p2pErr == nil ||
		recplugin.NewGRPCPlugin("r", "127.0.0.1:1").Record(ctx, nil) == nil || resErr == nil || rewErr == nil ||
		rtplugin.NewGRPCPlugin("r", "127.0.0.1:1").GetRoute(ctx, "1.1.1.1") != nil || sdErr == nil {
		t.Fatal("gRPC plugin stub fail-closed check failed")
	}
	rc := cache.NewRedisCache(cache.RedisOptions{})
	if _, err := rc.Get(ctx, "k"); err == nil || rc.Set(ctx, "k", nil) == nil || rc.Delete(ctx, "k") == nil {
		t.Fatal("redis cache stub must return error")
	}
	for _, l := range []loader.Loader{loader.RedisStringLoader("127.0.0.1:6379"), loader.RedisSetLoader("127.0.0.1:6379"), loader.RedisListLoader("127.0.0.1:6379"), loader.RedisHashLoader("127.0.0.1:6379")} {
		if _, err := l.Load(ctx); err == nil {
			t.Fatal("redis loader stub must return error")
		}
		_ = l.Close()
	}
	for _, rec := range []crecorder.Recorder{recorder.RedisSetRecorder("127.0.0.1:6379"), recorder.RedisListRecorder("127.0.0.1:6379"), recorder.RedisSortedSetRecorder("127.0.0.1:6379")} {
		if err := rec.Record(ctx, nil); err == nil {
			t.Fatal("redis recorder stub must return error")
		}
		_ = rec.(io.Closer).Close()
	}
}

func TestActiveRuntimeHardeningAndServiceStatsAPI(t *testing.T) {
	logger.SetDefault(xlogger.Nop())
	ctx := context.Background()
	for _, ln := range []listener.Listener{l_mtcp.NewListener(), l_mtls.NewListener(), l_ws.NewListener(), l_mws.NewListener()} {
		_ = ln.Close()
		_ = ln.Close()
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	rawLn, _ := net.Listen("tcp", "127.0.0.1:0")
	tlsLn := xtls.NewListenerWithTimeout(rawLn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, 80*time.Millisecond)
	defer tlsLn.Close()
	cli, _ := net.Dial("tcp", tlsLn.Addr().String())
	defer cli.Close()
	srv, _ := tlsLn.Accept()
	defer srv.Close()
	if _, err := srv.Read(make([]byte, 1)); err == nil {
		t.Fatal("TLS slow-loris timeout failed")
	}

	stallLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer stallLn.Close()
	go func() {
		for {
			c, e := stallLn.Accept()
			if e != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	for _, d := range []dialer.Dialer{d_tls.NewDialer(dialer.TLSConfigOption(&tls.Config{InsecureSkipVerify: true})), d_ws.NewDialer()} {
		_ = d.Init(xmd.NewMetadata(map[string]any{"handshakeTimeout": "80ms"}))
		raw, _ := net.Dial("tcp", stallLn.Addr().String())
		_, err := d.(dialer.Handshaker).Handshake(ctx, raw, dialer.AddrHandshakeOption(stallLn.Addr().String()))
		_ = raw.Close()
		if err == nil {
			t.Fatalf("%T handshake timeout failed", d)
		}
	}
	rc := conn_relay.NewConnector(connector.LoggerOption(xlogger.Nop()))
	_ = rc.Init(xmd.NewMetadata(map[string]any{"connectTimeout": "60ms"}))
	p1, p2 := net.Pipe()
	tCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	_, _ = rc.Connect(tCtx, p1, "tcp", "127.0.0.1:80")
	cancel()
	_ = p1.Close()
	_ = p2.Close()

	rh := h_relay.NewHandler(nil)
	_ = rh.Init(xmd.NewMetadata(map[string]any{"readTimeout": "50ms"}))
	_ = rh.Handle(ctx, nil)
	svc := xservice.NewService("test-svc", &tempErrListener{closed: make(chan struct{})}, rh, xservice.LoggerOption(xlogger.Nop()))
	done := make(chan error, 1)
	go func() { done <- svc.Serve() }()
	time.Sleep(20 * time.Millisecond)
	_ = svc.Close()
	_ = svc.Close()
	<-done

	au := auth.NewAuthenticator(auth.AuthsOption(map[string]string{"u": "p"}))
	st := stats.NewStats(false)
	st.Add(cstats.KindInputBytes, 100)
	st.Add(cstats.KindInputBytes, -50)
	apiS, err := apisvc.NewService("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = apiS.Close()
	if _, ok := au.Authenticate(ctx, "u", "p"); !ok || st.Get(cstats.KindInputBytes) != 100 || xws.DefaultReadBufferSize != 64*1024 || xws.WriteBufferPool(64*1024) == nil || !apiS.(interface{ IsClosed() bool }).IsClosed() {
		t.Fatal("auth/stats/ws/api invariant failed")
	}
	_ = au.(io.Closer).Close()

	gin.SetMode(gin.TestMode)
	prev := config.Global()
	t.Cleanup(func() { config.Set(prev); registry.ServiceRegistry().Unregister("svc-nil-status") })
	_ = registry.ServiceRegistry().Register("svc-nil-status", nilStatusSvc{})
	config.Set(&config.Config{Services: []*config.ServiceConfig{{Name: "svc-nil-status", Addr: ":18080", Listener: &config.ListenerConfig{Type: "tcp"}, Metadata: map[string]any{"enableStats": true}}}})
	r := gin.New()
	api.Register(r, nil)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 24 {
			_ = config.OnUpdate(func(c *config.Config) error {
				c.Services[0] = &config.ServiceConfig{Name: "svc-nil-status", Addr: ":18080", Listener: &config.ListenerConfig{Type: "tcp"}, Metadata: map[string]any{"enableStats": i%2 == 0}}
				return nil
			})
		}
	}()
	go func() {
		defer wg.Done()
		for range 24 {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/config/service-stats", nil))
			var payload map[string]any
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &payload) != nil {
				t.Errorf("service-stats status=%d", w.Code)
				return
			}
		}
	}()
	wg.Wait()
}
