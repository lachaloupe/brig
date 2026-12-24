// Package proxy serves the connections brig inspects: it asks the sandbox's decider about each request on them, and makes the allowed ones itself.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/gateway"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/internal/vault"
	"golang.org/x/net/http/httpguts"
)

// maxRequests is how many requests a sandbox may have at once: brig answers more with 503.
const maxRequests = 4096

// HTTP serves a sandbox's connections as HTTP or HTTPS.
type HTTP struct {
	CA      *CA
	Decider *policy.Session
	Log     *slog.Logger
	// Dial connects to the servers, with a context that says whether it may be at a local address: gateway.Dial.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Roots are the CAs brig trusts for the servers: the host's if nil.
	Roots *x509.CertPool
	// Sockets are the hosts that are Unix sockets, whose requests may switch to TCP too, as Docker's do.
	Sockets gateway.Sockets
	// Plugins tell the decider what the requests are, and sign the allowed ones.
	Plugins plugins.Set
	// Vault, if there is one, keeps OAuth tokens out of the sandbox.
	Vault *vault.Vault
	// ReadJSON has brig read the requests' bodies, as JSON, for the decider.
	ReadJSON bool

	requests atomic.Int64
	once     sync.Once
	bodies   chan struct{}
}

// places are those of the requests whose bodies brig may keep in memory at once.
func (p *HTTP) places() chan struct{} {
	p.once.Do(func() { p.bodies = make(chan struct{}, 256) })
	return p.bodies
}

// Serve serves conn, a connection from the sandbox to host on port, until it ends or ctx does.
// With secure, conn is TLS, and otherwise plain HTTP.
func (p *HTTP) Serve(ctx context.Context, conn net.Conn, host string, port uint16, secure bool) {
	h := &handler{HTTP: p, scheme: "http", host: host, port: port, authority: host}
	standard := uint16(80)
	if secure {
		h.scheme, standard = "https", 443
		tc, err := p.handshake(ctx, conn, host)
		if err != nil {
			p.Log.Info("https", "host", host, "port", port, "error", err)
			return
		}
		conn = tc
	}
	if port != standard {
		h.authority = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	h.serve(ctx, conn)
}

func (p *HTTP) handshake(ctx context.Context, conn net.Conn, host string) (net.Conn, error) {
	cert, err := p.CA.leaf(host)
	if err != nil {
		return nil, err
	}
	tc := tls.Server(conn, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && !strings.EqualFold(hello.ServerName, host) {
				return nil, fmt.Errorf("server name %q on a connection to %s", hello.ServerName, host)
			}
			return cert, nil
		},
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return tc, tc.HandshakeContext(ctx)
}

// handler serves the requests on a connection.
type handler struct {
	*HTTP
	scheme string
	host   string
	port   uint16
	// authority is the host and port, as a URL has them.
	authority string
	// public and local make the allowed requests: a request that may not go to a local address must not use the connection of one that may.
	public, local *httputil.ReverseProxy

	mu     sync.Mutex
	ended  bool
	active sync.WaitGroup
}

func (h *handler) serve(ctx context.Context, conn net.Conn) {
	// The connection's own, so that no request goes on a connection made for another decision on its host.
	public, local := h.transport(false), h.transport(true)
	defer public.CloseIdleConnections()
	defer local.CloseIdleConnections()
	h.public, h.local = h.reverse(signing{h.vault(public)}), h.reverse(signing{h.vault(local)})

	ServeHandler(ctx, conn, h)

	// A request may outlive the server: an upgraded connection's does.
	h.mu.Lock()
	h.ended = true
	h.mu.Unlock()
	h.active.Wait()
}

// ServeHandler serves conn, a connection from the sandbox, with h, until it ends or ctx does.
func ServeHandler(ctx context.Context, conn net.Conn, h http.Handler) {
	l := newOneConn(conn)
	srv := &http.Server{
		Handler:           h,
		ConnState:         l.connState,
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       5 * time.Minute,
		MaxHeaderBytes:    256 << 10,
		// The handler refuses OPTIONS * itself, and logs it.
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     log.New(io.Discard, "", 0),
		BaseContext:                  func(net.Listener) context.Context { return ctx },
	}
	defer context.AfterFunc(ctx, func() { srv.Close() })()
	srv.Serve(l)
}

func (h *handler) transport(local bool) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if local {
				ctx = gateway.WithLocal(ctx)
			}
			return h.Dial(ctx, network, address)
		},
		TLSClientConfig:       &tls.Config{RootCAs: h.Roots},
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

func (h *handler) vault(t *http.Transport) http.RoundTripper {
	if h.Vault == nil {
		return t
	}
	return h.Vault.Transport(t)
}

func (h *handler) reverse(t http.RoundTripper) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = h.scheme
			r.Out.URL.Host = h.authority
			r.Out.Host = h.authority
			// As the sandbox sent it: ReverseProxy drops the parameters it can't parse.
			r.Out.URL.RawQuery = r.In.URL.RawQuery
		},
		Transport: t,
		// Responses stream as they come.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.(*recorder).err = err
			// Not the error, which may have the server's address.
			why := "no response from " + h.authority
			if _, ok := errors.AsType[*signError](err); ok {
				why = "can't sign this request"
			}
			http.Error(w, "brig: "+why, http.StatusBadGateway)
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// signature is who signs a request, and what the decider saw of it: the context of a request to sign has it.
type signature struct {
	signer plugins.Plugin
	api    *decide.APIOp
}

type signatureKey struct{}

type signError struct{ error }

func (e *signError) Unwrap() error { return e.error }

// signing signs the requests, as they go to the server.
type signing struct{ http.RoundTripper }

func (s signing) RoundTrip(r *http.Request) (*http.Response, error) {
	if sig, ok := r.Context().Value(signatureKey{}).(signature); ok {
		r = r.Clone(r.Context())
		if err := sig.signer.Sign(r.Context(), r, sig.api); err != nil {
			if r.Body != nil {
				r.Body.Close()
			}
			return nil, &signError{fmt.Errorf("%s: %w", sig.signer.Name(), err)}
		}
	}
	return s.RoundTripper.RoundTrip(r)
}

func withAPI(log *slog.Logger, api *decide.APIOp) *slog.Logger {
	if api.Plugin == "" {
		return log
	}
	return log.With("plugin", api.Plugin, "service", api.Service, "action", api.Action, "resource", api.Resource)
}

// begin reports whether the connection still takes requests, and counts one more if so.
func (h *handler) begin() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.ended {
		h.active.Add(1)
	}
	return !h.ended
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.begin() {
		return
	}
	defer h.active.Done()

	start := time.Now()
	log := h.Log.With("method", r.Method, "url", h.scheme+"://"+h.authority+r.URL.RequestURI())
	refuse := func(status int, reason string) {
		log.Info("http", "decision", "deny", "reason", reason, "status", status)
		http.Error(w, "brig: "+reason, status)
	}

	defer h.requests.Add(-1)
	if h.requests.Add(1) > maxRequests {
		refuse(http.StatusServiceUnavailable, "too many requests at once")
		return
	}
	// A request goes where its connection goes: to the name the sandbox resolved.
	if !h.isFor(r.Host) {
		refuse(http.StatusMisdirectedRequest, fmt.Sprintf("this connection is to %s, not %s", h.authority, r.Host))
		return
	}
	if err := clean(r, h.Sockets.Has(h.host, h.port)); err != nil {
		refuse(http.StatusBadRequest, err.Error())
		return
	}
	// As the decider and the server see it.
	url := h.scheme + "://" + h.authority + r.URL.RequestURI()
	log = h.Log.With("method", r.Method, "url", url)
	if (h.ReadJSON || len(h.Plugins) > 0) && r.Body != http.NoBody {
		select {
		case h.places() <- struct{}{}:
			defer func() { <-h.places() }()
		case <-r.Context().Done():
			return
		}
	}
	api, signer, err := h.Plugins.Classify(r, h.host, h.port, url)
	if err != nil {
		refuse(http.StatusBadRequest, err.Error())
		return
	}
	log = withAPI(log, api)
	if signer != nil {
		log = log.With("signer", api.Signer)
	}

	q := &decide.HTTPOp{Method: r.Method, Scheme: h.scheme, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Header: r.Header}
	if h.ReadJSON {
		if q.JSON, err = readJSON(r); err != nil {
			q.JSONError = err.Error()
		}
	}
	op, d := h.Decider.Decide(r.Context(), decide.Op{Kind: decide.KindHTTP, Host: h.host, Port: h.port, HTTP: q, API: api})
	log = log.With("op", op.ID)
	if !d.Allow {
		log.Info("http", "decision", "deny", "reason", d.Reason, "status", http.StatusForbidden)
		http.Error(w, fmt.Sprintf("brig: %s %s://%s%s is not allowed: %s", r.Method, h.scheme, h.authority, op.HTTP.Path, d.Reason), http.StatusForbidden)
		return
	}

	if signer != nil {
		r = r.WithContext(context.WithValue(r.Context(), signatureKey{}, signature{signer, api}))
	}
	rec := &recorder{ResponseWriter: w}
	if r.Body != http.NoBody {
		r.Body = &countBody{r.Body, &rec.sent}
	}
	// Over HTTP/1, a server may answer before it has the whole body, which net/http would otherwise close then, and the answer with it.
	http.NewResponseController(w).EnableFullDuplex()
	whole := false
	// Deferred, as ReverseProxy panics to end a response cut short.
	defer func() {
		res := decide.Result{Status: rec.status, Sent: rec.sent.Load(), Received: rec.received.Load(), Duration: decide.Since(start)}
		if rec.err != nil {
			res.Error = rec.err.Error()
		} else if !whole {
			res.Error = "the response was cut short"
		}
		log.Info("http", "decision", "allow", "reason", d.Reason, "status", res.Status, "sent", res.Sent, "received", res.Received,
			"duration", time.Since(start).Round(time.Millisecond), "error", res.Error)
		h.Decider.Done(op, res)
	}()
	if d.Local {
		h.local.ServeHTTP(rec, r)
	} else {
		h.public.ServeHTTP(rec, r)
	}
	whole = true
}

// isFor reports whether hostport, a request's Host, is the connection's.
func (h *handler) isFor(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, map[string]string{"http": "80", "https": "443"}[h.scheme]
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), h.host) && port == strconv.Itoa(int(h.port))
}

// overrideRE matches the headers that have some servers take a request for one with another method or path than the decider sees.
// Some take _ for -.
var overrideRE = regexp.MustCompile(`(?i)^X[-_](HTTP[-_]Method([-_]Override)?|Method[-_]Override|(Envoy[-_])?Original[-_](URL|URI|Path)|Rewrite[-_]UR[LI]|Forwarded[-_](URI|Prefix|Path))$`)

// clean has the decider and the server see the same request, or returns why they may not.
func clean(r *http.Request, socket bool) error {
	// CONNECT asks for another server, and TRACE for the request back, with brig's credentials.
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace {
		return errors.New(r.Method + " is not allowed")
	}
	for _, header := range []http.Header{r.Header, r.Trailer} {
		for name := range header {
			if overrideRE.MatchString(name) {
				return errors.New("the header " + name + " is not allowed")
			}
		}
	}
	path, err := policy.CleanPath(r.URL.EscapedPath())
	if err != nil {
		return err
	}
	if r.URL.Path, err = url.PathUnescape(path); err != nil {
		return err
	}
	r.URL.RawPath = path
	if r.URL.EscapedPath() != path || strings.Contains(r.URL.RawQuery, " ") {
		return errors.New("a URL must be escaped")
	}
	// After a protocol switch brig sees no request: only WebSocket's, whose messages are no requests, goes through.
	// A server may always ignore an upgrade, as brig does the others.
	for _, up := range r.Header.Values("Upgrade") {
		if !strings.EqualFold(up, "websocket") && !(socket && up == "tcp") {
			r.Header.Del("Upgrade")
			break
		}
	}
	// ReverseProxy doesn't send these: the decider must not see them.
	for _, v := range r.Header.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.TrimSpace(name); !strings.EqualFold(name, "Upgrade") {
				r.Header.Del(name)
			}
		}
	}
	// gRPC wants this one of TE's.
	if httpguts.HeaderValuesContainsToken(r.Header["Te"], "trailers") {
		r.Header.Set("Te", "trailers")
	} else {
		r.Header.Del("Te")
	}
	for _, name := range []string{"Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		r.Header.Del(name)
	}
	return nil
}

// recorder keeps what came of a request.
type recorder struct {
	http.ResponseWriter
	status         int
	err            error
	sent, received atomic.Int64
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(p []byte) (int, error) {
	n, err := r.ResponseWriter.Write(p)
	r.received.Add(int64(n))
	return n, err
}

// Unwrap lets http.ResponseController flush the response.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Hijack is for ReverseProxy to upgrade the connection, whose bytes then count.
func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	r.status = http.StatusSwitchingProtocols
	return &countConn{conn, r}, rw, nil
}

type countConn struct {
	net.Conn
	r *recorder
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.r.sent.Add(int64(n))
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.r.received.Add(int64(n))
	return n, err
}

// countBody counts the bytes read from a request's body.
type countBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (c *countBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// oneConn is a listener with one connection: Accept returns it, then waits until it is closed or taken over.
type oneConn struct {
	conn   chan net.Conn
	closed chan struct{}
	once   sync.Once
	addr   net.Addr
}

func newOneConn(c net.Conn) *oneConn {
	l := &oneConn{conn: make(chan net.Conn, 1), closed: make(chan struct{}), addr: c.LocalAddr()}
	l.conn <- c
	return l
}

func (l *oneConn) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *oneConn) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConn) Addr() net.Addr { return l.addr }

func (l *oneConn) connState(_ net.Conn, state http.ConnState) {
	if state == http.StateClosed || state == http.StateHijacked {
		l.Close()
	}
}
