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
	xio "github.com/go-gost/x/internal/io"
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

type dialFlight struct {
	done chan struct{}
	once sync.Once
	conn net.Conn
	err  error
}

func (f *dialFlight) finish(conn net.Conn, err error) {
	if f == nil {
		return
	}
	f.once.Do(func() {
		f.conn = conn
		f.err = err
		close(f.done)
	})
}

// pendingConn wraps the raw TCP conn handed back by Dial so that if the caller
// aborts and calls Close() before reaching Handshake(), the pending pooledSession
// placeholder is promptly invalidated instead of staying stuck in p.sessions.
type pendingConn struct {
	net.Conn
	pool      *DialerPool
	key       string
	ps        *pooledSession
	mu        sync.Mutex
	handedOff bool
}

func (c *pendingConn) take() net.Conn {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.handedOff = true
	raw := c.Conn
	c.mu.Unlock()
	return raw
}

func (c *pendingConn) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	handed := c.handedOff
	raw := c.Conn
	c.mu.Unlock()
	if handed {
		return nil
	}
	if c.pool != nil && c.ps != nil {
		c.pool.abortPending(c.key, c.ps, net.ErrClosed)
	}
	if raw != nil {
		return raw.Close()
	}
	return nil
}

// pooledStreamConn wraps a mux stream with a callback allowing route.go to
// immediately evict a dead mux session when relay Connect fails or times out,
// avoiding waiting for the 45s smux keepalive timeout on host poweroff.
type pooledStreamConn struct {
	net.Conn
	pool    *DialerPool
	addr    string
	session *pooledSession
}

func (c *pooledStreamConn) InvalidateSession() {
	if c == nil || c.pool == nil || c.session == nil {
		return
	}
	c.pool.dropSession(c.addr, c.session, false)
}

func (c *pooledStreamConn) CloseRead() error {
	if c == nil || c.Conn == nil {
		return xio.ErrUnsupported
	}
	if cr, ok := c.Conn.(xio.CloseRead); ok {
		return cr.CloseRead()
	}
	return xio.ErrUnsupported
}

func (c *pooledStreamConn) CloseWrite() error {
	if c == nil || c.Conn == nil {
		return xio.ErrUnsupported
	}
	if cw, ok := c.Conn.(xio.CloseWrite); ok {
		return cw.CloseWrite()
	}
	return xio.ErrUnsupported
}

type pooledSession struct {
	mu       sync.Mutex
	closed   bool
	initErr  error
	conn     net.Conn
	baseConn net.Conn
	session  Session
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
func (s *pooledSession) isPending() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	pending := !s.closed && s.session == nil && s.conn != nil
	s.mu.Unlock()
	return pending
}
func (s *pooledSession) isAborted() (bool, error) {
	if s == nil {
		return true, net.ErrClosed
	}
	s.mu.Lock()
	closed, err := s.closed, s.initErr
	s.mu.Unlock()
	return closed, err
}
func (s *pooledSession) markAborted(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		if err != nil {
			s.initErr = err
		}
	}
	s.mu.Unlock()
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
	dialing  map[string]*dialFlight
	mu       sync.Mutex
	retired  bool
	logger   logger.Logger
}

func NewDialerPool(log logger.Logger) *DialerPool {
	return &DialerPool{
		sessions: make(map[string]*pooledSession),
		builders: make(map[string]*sessionBuilder),
		dialing:  make(map[string]*dialFlight),
		logger:   log,
	}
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

func (p *DialerPool) finishDial(key string, f *dialFlight, conn net.Conn, err error) {
	if p == nil || f == nil {
		return
	}
	p.mu.Lock()
	if p.dialing[key] == f {
		delete(p.dialing, key)
	}
	p.mu.Unlock()
	f.finish(conn, err)
}

func (p *DialerPool) abortPending(key string, ps *pooledSession, err error) {
	if p == nil || ps == nil {
		return
	}
	ps.markAborted(err)
	p.mu.Lock()
	if p.sessions[key] == ps && ps.session == nil {
		delete(p.sessions, key)
	}
	p.mu.Unlock()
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

	var f *dialFlight
	for {
		p.mu.Lock()
		if p.retired {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		var dead *pooledSession
		if session, ok := p.sessions[key]; ok {
			if session == nil {
				delete(p.sessions, key)
			} else if session.session != nil {
				if !session.IsClosed() {
					shared := SharedConn{Conn: session.conn}
					p.mu.Unlock()
					return shared, nil
				}
				delete(p.sessions, key)
				dead = session
			} else if session.isPending() {
				// Reuse the pending TCP connection instead of dialing a duplicate socket;
				// Handshake serializes session initialization via builderFor(addr).
				shared := SharedConn{Conn: session.conn}
				p.mu.Unlock()
				return shared, nil
			} else {
				delete(p.sessions, key)
			}
		}
		if existing := p.dialing[key]; existing != nil {
			p.mu.Unlock()
			if dead != nil {
				closeConnPair(dead)
			}
			select {
			case <-existing.done:
				if existing.err == nil && existing.conn != nil {
					if conn, err := p.sessionConn(key); err != nil || conn != nil {
						return conn, err
					}
					return SharedConn{Conn: existing.conn}, nil
				}
				if existing.err != nil && (!errors.Is(existing.err, context.Canceled) || ctx.Err() != nil) {
					return nil, existing.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if options.Dialer == nil {
			p.mu.Unlock()
			if dead != nil {
				closeConnPair(dead)
			}
			return nil, errors.New(cfg.Protocol + ": missing dialer")
		}
		if p.dialing == nil {
			p.dialing = make(map[string]*dialFlight)
		}
		f = &dialFlight{done: make(chan struct{})}
		p.dialing[key] = f
		p.mu.Unlock()
		if dead != nil {
			closeConnPair(dead)
		}
		break
	}

	conn, err := options.Dialer.Dial(ictx.ContextWithMPTCP(ctx, cfg.MPTCP), "tcp", addr)
	if err != nil {
		p.finishDial(key, f, nil, err)
		return nil, err
	}
	xnet.ApplyNoDelay(conn)
	if cfg.Keepalive {
		xnet.ApplyKeepalive(conn, cfg.KeepaliveConfig)
	}
	conn = proxyproto.WrapClientConn(cfg.ProxyProtocol, xctx.SrcAddrFromContext(ctx), xctx.DstAddrFromContext(ctx), conn)

	p.mu.Lock()
	if p.retired {
		if p.dialing[key] == f {
			delete(p.dialing, key)
		}
		p.mu.Unlock()
		f.finish(nil, net.ErrClosed)
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if session, ok := p.sessions[key]; ok && session != nil && ((session.session != nil && !session.IsClosed()) || session.isPending()) {
		shared := SharedConn{Conn: session.conn}
		if p.dialing[key] == f {
			delete(p.dialing, key)
		}
		p.mu.Unlock()
		f.finish(session.conn, nil)
		_ = conn.Close()
		return shared, nil
	}
	evicted := p.pruneSessionsLocked(key)
	ps := &pooledSession{conn: conn}
	p.sessions[key] = ps
	if p.dialing[key] == f {
		delete(p.dialing, key)
	}
	p.mu.Unlock()
	f.finish(conn, nil)
	closePooledSessions(evicted)
	return &pendingConn{Conn: conn, pool: p, key: key, ps: ps}, nil
}

func (p *DialerPool) sessionConn(addr string) (net.Conn, error) {
	p.mu.Lock()
	if p.retired {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	session, ok := p.sessions[addr]
	var dead *pooledSession
	if ok && (session == nil || (session.session != nil && session.IsClosed()) || (session.session == nil && !session.isPending())) {
		delete(p.sessions, addr)
		dead = session
		ok = false
	}
	var shared net.Conn
	if ok && session != nil && ((session.session != nil && !session.IsClosed()) || session.isPending()) {
		shared = SharedConn{Conn: session.conn}
	}
	p.mu.Unlock()
	if dead != nil && dead.session != nil {
		closeConnPair(dead)
	}
	return shared, nil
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
	if pc, ok := conn.(*pendingConn); ok {
		if opts.Addr == "" {
			opts.Addr = pc.key
		}
		conn = pc.take()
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
	return &pooledStreamConn{Conn: cc, pool: p, addr: opts.Addr, session: session}, nil
}

func (p *DialerPool) sessionForHandshake(ctx context.Context, opts *dialer.HandshakeOptions, baseConn net.Conn, isShared bool, connDeadline time.Duration, initFn SessionInitFunc) (*pooledSession, bool, error) {
	addr := opts.Addr
	if isShared {
		p.mu.Lock()
		session, ok := p.sessions[addr]
		retired := p.retired
		p.mu.Unlock()
		if retired || !ok || session == nil {
			return nil, false, net.ErrClosed
		}
		if session.session != nil && !session.IsClosed() {
			return session, false, nil
		}
		if !session.isPending() {
			if _, err := session.isAborted(); err != nil {
				return nil, false, err
			}
			return nil, false, net.ErrClosed
		}
		// Pending handshake on shared placeholder: serialize via builderFor(addr) so
		// whichever goroutine arrives first initializes the session and waiters reuse it.
		b, err := p.builderFor(addr)
		if err != nil {
			return nil, false, err
		}
		b.mu.Lock()
		defer p.releaseBuilder(addr, b)
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		p.mu.Lock()
		retired = p.retired
		cur, ok := p.sessions[addr]
		p.mu.Unlock()
		if retired || !ok || cur == nil {
			if _, err := session.isAborted(); err != nil {
				return nil, false, err
			}
			return nil, false, net.ErrClosed
		}
		if cur.session != nil && !cur.IsClosed() {
			return cur, false, nil
		}
		if !cur.isPending() {
			if _, err := cur.isAborted(); err != nil {
				return nil, false, err
			}
			return nil, false, net.ErrClosed
		}
		return p.initPendingLocked(ctx, addr, cur, cur.conn, opts, connDeadline, initFn)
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
	if session != nil && session.conn != baseConn && session.baseConn != baseConn {
		if session.session != nil && !session.IsClosed() {
			_ = baseConn.Close()
			return session, false, nil
		}
		if session.isPending() {
			_ = baseConn.Close()
			return p.initPendingLocked(ctx, addr, session, session.conn, opts, connDeadline, initFn)
		}
		ok = false
	}
	if !ok || session == nil || session.session == nil {
		return p.initPendingLocked(ctx, addr, session, baseConn, opts, connDeadline, initFn)
	}
	if session.IsClosed() {
		return p.initPendingLocked(ctx, addr, session, baseConn, opts, connDeadline, initFn)
	}
	return session, false, nil
}

func (p *DialerPool) initPendingLocked(ctx context.Context, addr string, placeholder *pooledSession, baseConn net.Conn, opts *dialer.HandshakeOptions, connDeadline time.Duration, initFn SessionInitFunc) (*pooledSession, bool, error) {
	if baseConn == nil {
		return nil, false, net.ErrClosed
	}
	if connDeadline > 0 {
		_ = baseConn.SetDeadline(time.Now().Add(connDeadline))
		defer baseConn.SetDeadline(time.Time{})
	}
	sessConn, sess, err := initFn(ctx, baseConn, opts)
	if err != nil {
		if p.logger != nil {
			p.logger.Error(err)
		}
		if placeholder != nil {
			placeholder.markAborted(err)
		}
		_ = baseConn.Close()
		p.forgetSession(addr, placeholder)
		return nil, false, err
	}
	s := &pooledSession{conn: sessConn, baseConn: baseConn, session: sess}
	if err := ctx.Err(); err != nil {
		if placeholder != nil {
			placeholder.markAborted(err)
		}
		closeConnPair(s)
		_ = baseConn.Close()
		p.forgetPlaceholder(addr, baseConn)
		return nil, false, err
	}
	p.mu.Lock()
	if p.retired {
		p.mu.Unlock()
		if placeholder != nil {
			placeholder.markAborted(net.ErrClosed)
		}
		closeConnPair(s)
		return nil, false, net.ErrClosed
	}
	evicted := p.pruneSessionsLocked(addr)
	p.sessions[addr] = s
	p.mu.Unlock()
	closePooledSessions(evicted)
	return s, true, nil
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
		cur.markAborted(net.ErrClosed)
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
			s.markAborted(net.ErrClosed)
			sessions = append(sessions, s)
		}
	}
	flights := make([]*dialFlight, 0, len(p.dialing))
	for _, f := range p.dialing {
		if f != nil {
			flights = append(flights, f)
		}
	}
	p.sessions = make(map[string]*pooledSession)
	p.dialing = make(map[string]*dialFlight)
	p.mu.Unlock()
	for _, f := range flights {
		f.finish(nil, net.ErrClosed)
	}
	return sessions
}

func ServeServerConn(conn net.Conn, cfg *Config, cqueue chan net.Conn, closed <-chan struct{}, logFn func() logger.Logger) {
	isClosed := func() bool {
		if closed == nil {
			return false
		}
		select {
		case <-closed:
			return true
		default:
			return false
		}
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
