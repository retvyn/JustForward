package mux

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/go-gost/core/dialer"
	"github.com/go-gost/core/logger"
	xctx "github.com/go-gost/x/ctx"
	ictx "github.com/go-gost/x/internal/ctx"
	xnet "github.com/go-gost/x/internal/net"
	"github.com/go-gost/x/internal/net/proxyproto"
	"github.com/go-gost/x/internal/util/sessionretire"
)

const MaxDialerSessions = 1024

type DialConfig struct {
	Protocol        string
	MPTCP           bool
	Keepalive       bool
	KeepaliveConfig net.KeepAliveConfig
	ProxyProtocol   int
}

type SharedConn struct{ net.Conn }

func (SharedConn) Close() error { return nil }

func unwrapSharedConn(conn net.Conn) (net.Conn, bool) {
	if s, ok := conn.(SharedConn); ok {
		return s.Conn, true
	}
	if s, ok := conn.(*SharedConn); ok && s != nil {
		return s.Conn, true
	}
	return conn, false
}

type pooledSession struct {
	mu      sync.Mutex
	closed  bool
	conn    net.Conn
	session Session
}

func (s *pooledSession) GetConn() (net.Conn, error) {
	if s == nil || s.session == nil {
		return nil, net.ErrClosed
	}
	return s.session.GetConn()
}
func (s *pooledSession) GetConnContext(ctx context.Context) (net.Conn, error) {
	if s == nil || s.session == nil {
		return nil, net.ErrClosed
	}
	return s.session.GetConnContext(ctx)
}
func (s *pooledSession) Accept() (net.Conn, error) {
	if s == nil || s.session == nil {
		return nil, net.ErrClosed
	}
	return s.session.Accept()
}
func (s *pooledSession) IsClosed() bool { return s == nil || s.session == nil || s.session.IsClosed() }
func (s *pooledSession) NumStreams() int {
	if s == nil || s.session == nil {
		return 0
	}
	return s.session.NumStreams()
}
func (s *pooledSession) Close() error {
	if s == nil {
		return nil
	}
	if s.session != nil {
		return s.session.Close()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conn := s.conn
	s.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

type sessionBuilder struct {
	mu   sync.Mutex
	refs int
}

type DialerPool struct {
	sessions map[string]*pooledSession
	builders map[string]*sessionBuilder
	mu       sync.Mutex
	retired  bool
	logger   logger.Logger
}

func NewDialerPool(log logger.Logger) *DialerPool {
	return &DialerPool{sessions: make(map[string]*pooledSession), builders: make(map[string]*sessionBuilder), logger: log}
}

func closeConnPair(s *pooledSession) {
	if s == nil {
		return
	}
	_ = s.Close()
	if s.conn != nil {
		_ = s.conn.Close()
	}
}

func (p *DialerPool) Dial(ctx context.Context, addr string, cfg DialConfig, opts ...dialer.DialOption) (net.Conn, error) {
	if p == nil {
		return nil, net.ErrClosed
	}
	var options dialer.DialOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	key := options.Host
	if key == "" {
		key = addr
	}
	if conn, err := p.sessionConn(key); err != nil || conn != nil {
		return conn, err
	}
	if options.Dialer == nil {
		return nil, errors.New(cfg.Protocol + ": missing dialer")
	}
	conn, err := options.Dialer.Dial(ictx.ContextWithMPTCP(ctx, cfg.MPTCP), "tcp", addr)
	if err != nil {
		return nil, err
	}
	xnet.ApplyNoDelay(conn)
	if cfg.Keepalive {
		xnet.ApplyKeepalive(conn, cfg.KeepaliveConfig)
	}
	conn = proxyproto.WrapClientConn(cfg.ProxyProtocol, xctx.SrcAddrFromContext(ctx), xctx.DstAddrFromContext(ctx), conn)

	p.mu.Lock()
	if p.retired {
		p.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if session, ok := p.sessions[key]; ok && !session.IsClosed() {
		shared := SharedConn{Conn: session.conn}
		p.mu.Unlock()
		_ = conn.Close()
		return shared, nil
	}
	evicted := p.pruneSessionsLocked(key)
	p.sessions[key] = &pooledSession{conn: conn}
	p.mu.Unlock()
	closePooledSessions(evicted)
	return conn, nil
}

func (p *DialerPool) sessionConn(addr string) (net.Conn, error) {
	p.mu.Lock()
	if p.retired {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	session, ok := p.sessions[addr]
	if ok && session.IsClosed() {
		delete(p.sessions, addr)
	}
	p.mu.Unlock()
	if !ok {
		return nil, nil
	}
	if session.IsClosed() {
		if session.session != nil {
			closeConnPair(session)
		}
		return nil, nil
	}
	return SharedConn{Conn: session.conn}, nil
}

type SessionInitFunc func(ctx context.Context, baseConn net.Conn, opts *dialer.HandshakeOptions) (net.Conn, Session, error)

func (p *DialerPool) Handshake(ctx context.Context, conn net.Conn, protocol string, connDeadline time.Duration, initFn SessionInitFunc, options ...dialer.HandshakeOption) (net.Conn, error) {
	if p == nil {
		return nil, net.ErrClosed
	}
	opts := &dialer.HandshakeOptions{}
	for _, o := range options {
		if o != nil {
			o(opts)
		}
	}
	baseConn, isShared := unwrapSharedConn(conn)
	if !isShared && baseConn == nil {
		return nil, errors.New(protocol + ": nil connection")
	}
	if err := ctx.Err(); err != nil {
		if !isShared && baseConn != nil {
			p.forgetPlaceholder(opts.Addr, baseConn)
			_ = baseConn.Close()
		}
		return nil, err
	}
	session, built, err := p.sessionForHandshake(ctx, opts, baseConn, isShared, connDeadline, initFn)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		if built {
			p.dropSession(opts.Addr, session, true)
		}
		return nil, err
	}
	cc, err := session.GetConnContext(ctx)
	if err != nil {
		isCtx := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if !isCtx || built {
			p.dropSession(opts.Addr, session, isCtx || (!built && IsGracefulDrainError(err)))
		}
		return nil, err
	}
	return cc, nil
}

func (p *DialerPool) sessionForHandshake(ctx context.Context, opts *dialer.HandshakeOptions, baseConn net.Conn, isShared bool, connDeadline time.Duration, initFn SessionInitFunc) (*pooledSession, bool, error) {
	addr := opts.Addr
	if isShared {
		p.mu.Lock()
		session, ok := p.sessions[addr]
		retired := p.retired
		p.mu.Unlock()
		if retired || !ok || session == nil || session.session == nil || session.IsClosed() {
			return nil, false, net.ErrClosed
		}
		return session, false, nil
	}
	b, err := p.builderFor(addr)
	if err != nil {
		if baseConn != nil {
			_ = baseConn.Close()
		}
		return nil, false, err
	}
	b.mu.Lock()
	defer p.releaseBuilder(addr, b)
	if err := ctx.Err(); err != nil {
		p.forgetPlaceholder(addr, baseConn)
		_ = baseConn.Close()
		return nil, false, err
	}
	p.mu.Lock()
	retired := p.retired
	session, ok := p.sessions[addr]
	p.mu.Unlock()
	if retired {
		_ = baseConn.Close()
		return nil, false, net.ErrClosed
	}
	if session != nil && session.conn != baseConn {
		if session.IsClosed() {
			ok = false
		} else {
			_ = baseConn.Close()
		}
	}
	if !ok || session.session == nil {
		if connDeadline > 0 {
			_ = baseConn.SetDeadline(time.Now().Add(connDeadline))
			defer baseConn.SetDeadline(time.Time{})
		}
		sessConn, sess, err := initFn(ctx, baseConn, opts)
		if err != nil {
			if p.logger != nil {
				p.logger.Error(err)
			}
			_ = baseConn.Close()
			p.forgetSession(addr, session)
			return nil, false, err
		}
		s := &pooledSession{conn: sessConn, session: sess}
		if err := ctx.Err(); err != nil {
			closeConnPair(s)
			_ = baseConn.Close()
			p.forgetPlaceholder(addr, baseConn)
			return nil, false, err
		}
		p.mu.Lock()
		if p.retired {
			p.mu.Unlock()
			closeConnPair(s)
			return nil, false, net.ErrClosed
		}
		evicted := p.pruneSessionsLocked(addr)
		p.sessions[addr] = s
		p.mu.Unlock()
		closePooledSessions(evicted)
		return s, true, nil
	}
	return session, false, nil
}

func (p *DialerPool) pruneSessionsLocked(excludeAddr string) []*pooledSession {
	var evicted []*pooledSession
	for k, s := range p.sessions {
		if k == excludeAddr {
			continue
		}
		if s == nil {
			delete(p.sessions, k)
		} else if s.session != nil && s.IsClosed() {
			delete(p.sessions, k)
			evicted = append(evicted, s)
		}
	}
	if len(p.sessions) >= MaxDialerSessions {
		for k, s := range p.sessions {
			if k != excludeAddr && s != nil && s.session != nil {
				delete(p.sessions, k)
				evicted = append(evicted, s)
				break
			}
		}
	}
	return evicted
}

func closePooledSessions(sessions []*pooledSession) {
	for _, s := range sessions {
		if s == nil {
			continue
		}
		if !s.IsClosed() && s.NumStreams() > 0 {
			sessionretire.Gracefully(s)
		} else {
			closeConnPair(s)
		}
	}
}

func (p *DialerPool) builderFor(addr string) (*sessionBuilder, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.retired {
		return nil, net.ErrClosed
	}
	b := p.builders[addr]
	if b == nil {
		b = &sessionBuilder{}
		p.builders[addr] = b
	}
	b.refs++
	return b, nil
}

func (p *DialerPool) releaseBuilder(addr string, b *sessionBuilder) {
	b.mu.Unlock()
	p.mu.Lock()
	if b.refs--; b.refs == 0 {
		delete(p.builders, addr)
	}
	p.mu.Unlock()
}

func (p *DialerPool) forgetSession(addr string, session *pooledSession) {
	p.mu.Lock()
	if p.sessions[addr] == session {
		delete(p.sessions, addr)
	}
	p.mu.Unlock()
}

func (p *DialerPool) forgetPlaceholder(addr string, baseConn net.Conn) {
	p.mu.Lock()
	if cur := p.sessions[addr]; cur != nil && cur.session == nil && cur.conn == baseConn {
		delete(p.sessions, addr)
	}
	p.mu.Unlock()
}

func (p *DialerPool) ForgetByConn(addr string, conn net.Conn) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if cur := p.sessions[addr]; cur != nil && cur.conn == conn {
		delete(p.sessions, addr)
	}
	p.mu.Unlock()
}

func (p *DialerPool) dropSession(addr string, session *pooledSession, graceful bool) {
	p.mu.Lock()
	owned := p.sessions[addr] == session
	if owned {
		delete(p.sessions, addr)
	}
	retired := p.retired
	p.mu.Unlock()
	if retired && !owned {
		return
	}
	if graceful && !session.IsClosed() && session.NumStreams() > 0 {
		if owned {
			sessionretire.Gracefully(session)
		}
		return
	}
	closeConnPair(session)
}

func (p *DialerPool) Retire() {
	for _, s := range p.detachSessions() {
		sessionretire.Gracefully(s)
	}
}

func (p *DialerPool) Close() error {
	var errs []error
	for _, s := range p.detachSessions() {
		errs = append(errs, s.Close())
	}
	return errors.Join(errs...)
}

func (p *DialerPool) detachSessions() []*pooledSession {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	p.retired = true
	sessions := make([]*pooledSession, 0, len(p.sessions))
	for _, s := range p.sessions {
		if s != nil {
			sessions = append(sessions, s)
		}
	}
	p.sessions = make(map[string]*pooledSession)
	p.mu.Unlock()
	return sessions
}

func ServeServerConn(conn net.Conn, cfg *Config, cqueue chan net.Conn, closed <-chan struct{}, logFn func() logger.Logger) {
	isClosed := func() bool {
		if closed == nil {
			return false
		}
		select { case <-closed: return true; default: return false }
	}
	if isClosed() {
		return
	}
	session, err := ServerSession(conn, cfg)
	if err != nil {
		if logFn != nil && logFn() != nil {
			logFn().Error(err)
		}
		return
	}
	defer session.Close()
	muxDone := make(chan struct{})
	defer close(muxDone)
	if closed != nil {
		go func() {
			select {
			case <-closed:
				sessionretire.Gracefully(session)
			case <-muxDone:
			}
		}()
	}
	for {
		stream, err := session.Accept()
		if err != nil {
			if logFn != nil && logFn() != nil {
				logFn().Error("accept stream: ", err)
			}
			return
		}
		select {
		case <-closed:
			_ = stream.Close()
			return
		case cqueue <- stream:
			if isClosed() {
				xnet.DrainConnQueue(cqueue)
				return
			}
		default:
			_ = stream.Close()
			if logFn != nil && logFn() != nil {
				logFn().Warnf("connection queue is full, client %s discarded", stream.RemoteAddr())
			}
		}
	}
}
