package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/api/plugin"
	"github.com/lachaloupe/brig/internal/gateway"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
)

// decider is a Policy that keeps what it is told.
type decider struct {
	*policy.Policy
	done chan decide.Result
	// ops, if set, gets the requests it is asked about.
	ops chan decide.Op
}

func (d *decider) Decide(ctx context.Context, op decide.Op) (decide.Decision, error) {
	if d.ops != nil {
		d.ops <- op
	}
	return d.Policy.Decide(ctx, op)
}

func (d *decider) Done(_ decide.Op, r decide.Result) { d.done <- r }

type buffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// sandbox is a client whose connections, to example.com, a proxy serves, for a server at a local address.
type sandbox struct {
	*http.Client
	proxy *HTTP
	*decider
	log *buffer
	// dialed are the servers' addresses the proxy asked for.
	dialed chan string
	// end ends the proxy's connections.
	end context.CancelFunc
	// serving counts them.
	serving sync.WaitGroup
}

func newSandbox(t *testing.T, server http.HandlerFunc, rules ...string) *sandbox {
	t.Helper()
	upstream := httptest.NewUnstartedServer(server)
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	plain := httptest.NewServer(server)
	t.Cleanup(plain.Close)

	p := &policy.Policy{}
	for _, s := range rules {
		r, err := policy.ParseHTTPRule(s)
		if err != nil {
			t.Fatal(err)
		}
		p.HTTP = append(p.HTTP, r)
	}
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	s := &sandbox{decider: &decider{Policy: p, done: make(chan decide.Result, 100)}, log: &buffer{}, dialed: make(chan string, 100)}
	s.proxy = &HTTP{
		CA:      ca,
		Decider: policy.NewSession(s.decider, "test"),
		Log:     slog.New(slog.NewTextHandler(s.log, nil)),
		Roots:   x509.NewCertPool(),
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			s.dialed <- address
			to := upstream.Listener.Addr()
			if strings.HasSuffix(address, ":80") {
				to = plain.Listener.Addr()
			}
			return gateway.Dial(ctx, network, to.String())
		},
	}
	// The test server's certificate is for example.com.
	s.proxy.Roots.AddCert(upstream.Certificate())

	ctx, cancel := context.WithCancel(context.Background())
	s.end = cancel
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM())
	s.Client = &http.Client{Transport: &http.Transport{
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			c, conn := net.Pipe()
			s.serving.Go(func() {
				defer conn.Close()
				if strings.HasSuffix(addr, ":80") {
					s.proxy.Serve(ctx, conn, "example.com", 80, false)
				} else {
					s.proxy.Serve(ctx, conn, "example.com", 443, true)
				}
			})
			return c, nil
		},
		TLSClientConfig:    &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
	}}
	t.Cleanup(func() {
		cancel()
		s.serving.Wait()
	})
	return s
}

// get makes a request, with header's names and values, and returns its response's status and body.
func (s *sandbox) get(t *testing.T, method, url string, header ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	req.Host = req.Header.Get("Host")
	resp, err := s.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// echo answers with what the server saw.
func echo(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "%s %s %s host=%s", r.Proto, r.Method, r.RequestURI, r.Host)
}

func TestRequests(t *testing.T) {
	s := newSandbox(t, echo, "GET https://example.com/a/**", "POST https://example.com/a/post")
	for _, c := range []struct {
		method, url string
		status      int
		// want is what the server saw, or a part of what brig says.
		want   string
		header []string
	}{
		{"GET", "/a/b?q=1", 200, "HTTP/2.0 GET /a/b?q=1 host=example.com", nil},
		{"POST", "/a/post", 200, "POST /a/post", nil},
		{"POST", "/a/b", 403, "brig: POST https://example.com/a/b is not allowed", nil},
		{"GET", "/other", 403, "not allowed", nil},
		// The decider and the server see the same path, method and host.
		{"GET", "/a/../other", 400, "dot segments", nil},
		{"GET", "/a/%2e%2e/other", 400, "dot segments", nil},
		{"GET", "/a/b%2F..%2Fother", 400, "dot segments", nil},
		{"GET", "/a/b%5c..%5cother", 400, "dot segments", nil},
		{"GET", "/a/..;x=1/other", 400, "dot segments", nil},
		{"GET", "/%61/b%2fc%7e", 200, "GET /a/b%2Fc~ host", nil},
		{"GET", "/%6Fther", 403, "https://example.com/other", nil},
		{"GET", "/a/b?x=%zz;y&z", 200, "GET /a/b?x=%zz;y&z host", nil},
		{"POST", "/a/post", 400, "X-Http-Method-Override", []string{"X-HTTP-Method-Override", "DELETE"}},
		{"POST", "/a/post", 400, "is not allowed", []string{"X_HTTP_Method_Override", "DELETE"}},
		{"GET", "/a/b", 400, "X-Original-Url", []string{"X-Original-URL", "/other"}},
		{"GET", "/a/b", 421, "to example.com, not evil.test", []string{"Host", "evil.test"}},
		{"GET", "/a/b", 421, "not example.com:8443", []string{"Host", "example.com:8443"}},
		{"GET", "/a/b", 200, "host=example.com", []string{"Host", "EXAMPLE.com.:443"}},
	} {
		if status, got := s.get(t, c.method, "https://example.com"+c.url, c.header...); status != c.status || !strings.Contains(got, c.want) {
			t.Errorf("%s %s %v: %d %q, want %d %q", c.method, c.url, c.header, status, got, c.status, c.want)
		}
	}
}

// TestAnotherPort checks HTTP/1.1 over TLS, on a port that isn't the scheme's.
func TestAnotherPort(t *testing.T) {
	s := newSandbox(t, echo, "GET https://example.com:8443")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.proxy.CA.PEM())
	c, conn := net.Pipe()
	go func() {
		defer conn.Close()
		s.proxy.Serve(t.Context(), conn, "example.com", 8443, true)
	}()
	tc := tls.Client(c, &tls.Config{ServerName: "example.com", RootCAs: roots, NextProtos: []string{"http/1.1"}})
	defer tc.Close()
	io.WriteString(tc, "GET /a HTTP/1.1\r\nHost: example.com:8443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(resp.Body); !strings.Contains(string(got), "GET /a host=example.com:8443") {
		t.Errorf("%s %q", resp.Status, got)
	}
	if got := <-s.dialed; got != "example.com:8443" {
		t.Errorf("dialed %s", got)
	}
}

// TestLocal checks that a request allowed by no rule that names its host reaches no local address, even after one that may, on the same connection.
func TestLocal(t *testing.T) {
	s := newSandbox(t, echo, "GET https://example.com/named", "GET https://*/**")
	if status, got := s.get(t, "GET", "https://example.com/named"); status != 200 {
		t.Errorf("named: %d %s", status, got)
	}
	if status, got := s.get(t, "GET", "https://example.com/other"); status != 502 || got != "brig: no response from example.com\n" {
		t.Errorf("not named: %d %q", status, got)
	}
	<-s.done
	if r := <-s.done; r.Status != 502 || !strings.Contains(r.Error, "is a local address") {
		t.Errorf("done: %+v", r)
	}
	if log := s.log.String(); !strings.Contains(log, "is a local address") {
		t.Errorf("log: %s", log)
	}
}

// TestOp checks that the decider sees what the server gets.
func TestOp(t *testing.T) {
	var got http.Header
	var body []byte
	s := newSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header
		body, _ = io.ReadAll(r.Body)
	}, "POST http://example.com")
	s.proxy.ReadJSON = true
	s.ops = make(chan decide.Op, 10)
	post := func(content string) *decide.HTTPOp {
		t.Helper()
		req, _ := http.NewRequest("POST", "http://example.com/a?q=1", strings.NewReader(content))
		req.Header = http.Header{"X-Dry-Run": {"1"}, "X-Other": {"a", "b"}, "Te": {"trailers, gzip"}, "Keep-Alive": {"5"}, "Connection": {"X-Dry-Run"}, "X-Forwarded-For": {"1.2.3.4"}, "User-Agent": {"x"}}
		resp, err := s.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%+v, %v", resp, err)
		}
		resp.Body.Close()
		if string(body) != content {
			t.Errorf("the server got %q", body)
		}
		return (<-s.ops).HTTP
	}
	q := post(`{"a": 1}`)
	if q.Query != "q=1" || len(q.Header["X-Other"]) != 2 || q.JSONError != "" || string(q.JSON) != `{"a": 1}` {
		t.Errorf("op %+v", q)
	}
	for _, name := range []string{"X-Dry-Run", "Keep-Alive", "X-Forwarded-For"} {
		if q.Header[name] != nil || got[name] != nil {
			t.Errorf("%s: the decider saw %q, the server %q", name, q.Header[name], got[name])
		}
	}
	if te := got["Te"]; len(te) != 1 || te[0] != "trailers" {
		t.Errorf("TE: %q", te)
	}
	if q := post("a=b"); q.JSON != nil || !strings.Contains(q.JSONError, "isn't JSON") {
		t.Errorf("op %+v", q)
	}
}

// signer is a plugin that signs requests with what it said they are, or fails to.
type signer struct{ classify, sign error }

func (signer) Name() string        { return "signer" }
func (signer) Matches(string) bool { return true }
func (signer) Signs() bool         { return true }

func (signer) SSH() bool { return true }

func (s signer) Classify(_ context.Context, c *plugin.Classify) (*plugin.Classification, error) {
	if c.SSH != nil {
		// A command's action is the line on its input.
		line, _, ok := strings.Cut(string(c.Body), "\n")
		if !ok && c.EOF {
			return nil, errors.New("no line")
		}
		return &plugin.Classification{Action: line, More: !ok}, s.classify
	}
	return &plugin.Classification{Action: c.HTTP.Method + " " + c.HTTP.URL}, s.classify
}

func (s signer) Sign(_ context.Context, r *http.Request, api *decide.APIOp) error {
	r.Header.Set("Authorization", "signed "+api.Action)
	return s.sign
}

func TestSigner(t *testing.T) {
	s := newSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("Authorization"))
	}, "GET https://example.com/a")
	s.ops = make(chan decide.Op, 10)
	for _, c := range []struct {
		signer signer
		path   string
		status int
		want   string
	}{
		{signer{}, "/%61?q", 200, "signed GET https://example.com/a?q"},
		{signer{}, "/b", 403, "not allowed"},
		{signer{classify: errors.New("no idea")}, "/a", 400, "brig: signer: no idea"},
		// Its error may have something of its credentials.
		{signer{sign: errors.New("no key")}, "/a", 502, "brig: can't sign this request\n"},
	} {
		s.proxy.Plugins = plugins.Set{c.signer}
		if status, got := s.get(t, "GET", "https://example.com"+c.path, "Authorization", "sandbox"); status != c.status || !strings.HasPrefix(strings.TrimPrefix(got, "brig: GET https://example.com/b is "), c.want) {
			t.Errorf("%+v %s: %d %q", c.signer, c.path, status, got)
		}
	}
	if op := <-s.ops; op.API == nil || op.API.Plugin != "signer" || op.API.Signer != "signer" || op.API.Action != "GET https://example.com/a?q" {
		t.Errorf("op: %+v", op.API)
	}
	if log := s.log.String(); !strings.Contains(log, "signer: no key") || !strings.Contains(log, "signer=signer") {
		t.Errorf("log: %s", log)
	}
}

func TestPlain(t *testing.T) {
	s := newSandbox(t, echo, "GET http://example.com")
	if status, got := s.get(t, "GET", "http://example.com/a"); status != 200 || got != "HTTP/1.1 GET /a host=example.com" {
		t.Errorf("%d %q", status, got)
	}
	// A client that offers HTTP/2 gets HTTP/1.1, and only a socket switches to TCP.
	for _, up := range []string{"h2c", "tcp"} {
		if status, got := s.get(t, "GET", "http://example.com/a", "Connection", "Upgrade", "Upgrade", up); status != 200 {
			t.Errorf("%s: %d %q", up, status, got)
		}
	}
}

// TestRaw checks requests that Go's client doesn't make.
func TestRaw(t *testing.T) {
	s := newSandbox(t, echo, "* http://example.com")
	for request, want := range map[string]string{
		"GET http://evil.test/ HTTP/1.1\r\nHost: example.com":  "421",
		"GET http://example.com/x HTTP/1.1\r\nHost: evil.test": "200",
		"GET //evil.test/x HTTP/1.1\r\nHost: example.com":      "200",
		"GET / HTTP/1.0": "421",
		"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443":            "421",
		"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80":          "400",
		"CONNECT /x HTTP/1.1\r\nHost: example.com":                         "400",
		"TRACE / HTTP/1.1\r\nHost: example.com":                            "400",
		"OPTIONS * HTTP/1.1\r\nHost: example.com":                          "400",
		"GET example.com:x HTTP/1.1\r\nHost: example.com":                  "400",
		"GET / HTTP/1.1\r\nHost: user@example.com":                         "400",
		"GET / HTTP/1.1\r\nHost: example.com\r\nHost: evil.test":           "400",
		"GET / HTTP/1.1\r\nHost: example.com\r\nX-Rewrite-Url: /":          "400",
		"GET / HTTP/1.1\r\nHost: example.com\r\nX-Http-Method: DELETE\r\n": "400",
	} {
		c, conn := net.Pipe()
		go func() {
			defer conn.Close()
			s.proxy.Serve(t.Context(), conn, "example.com", 80, false)
		}()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		go io.WriteString(c, strings.TrimSuffix(request, "\r\n")+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Errorf("%q: %v", request, err)
		} else if !strings.HasPrefix(resp.Status, want) {
			t.Errorf("%q: %s, want %s", request, resp.Status, want)
		}
		c.Close()
	}
}

// TestEarly checks a server that answers before it has the request's body.
func TestEarly(t *testing.T) {
	s := newSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		control := http.NewResponseController(w)
		control.EnableFullDuplex()
		control.Flush()
		b, err := io.ReadAll(r.Body)
		fmt.Fprintf(w, "got %s, %v", b, err)
	}, "POST http://example.com", "POST https://example.com")
	for _, url := range []string{"http://example.com", "https://example.com"} {
		body, send := io.Pipe()
		defer send.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "POST", url, body)
		if err != nil {
			t.Fatal(err)
		}
		go io.WriteString(send, "a")
		resp, err := s.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", url, err)
		}
		go func() {
			io.WriteString(send, "b")
			send.Close()
		}()
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "got ab, <nil>" || err != nil {
			t.Errorf("%s: %q, %v", url, b, err)
		}
	}
}

func TestStream(t *testing.T) {
	next := make(chan bool)
	s := newSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "one")
		w.(http.Flusher).Flush()
		if <-next {
			fmt.Fprintln(w, "two")
			return
		}
		panic(http.ErrAbortHandler)
	}, "GET https://example.com")

	for _, whole := range []bool{true, false} {
		resp, err := s.Get("https://example.com/")
		if err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(resp.Body)
		// The first line comes before the response ends.
		if line, err := r.ReadString('\n'); err != nil || line != "one\n" {
			t.Fatalf("first line %q, %v", line, err)
		}
		next <- whole
		rest, err := io.ReadAll(r)
		if whole && (err != nil || string(rest) != "two\n") || !whole && err == nil {
			t.Errorf("whole %v: rest %q, %v", whole, rest, err)
		}
		resp.Body.Close()
		// The decider hears of a response cut short too.
		want := map[bool]int64{true: 8, false: 4}[whole]
		if done := <-s.done; done.Status != 200 || done.Received != want || (done.Error == "") != whole {
			t.Errorf("whole %v: done %+v, want %d bytes", whole, done, want)
		}
	}
}

func TestUpgrade(t *testing.T) {
	t.Run("websocket", func(t *testing.T) { testUpgrade(t, "websocket", nil) })
	t.Run("tcp", func(t *testing.T) { testUpgrade(t, "tcp", gateway.Sockets{"example.com:80": "/sock"}) })
}

func testUpgrade(t *testing.T, protocol string, sockets gateway.Sockets) {
	s := newSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", r.Header.Get("Upgrade"))
		rw.Flush()
		io.Copy(conn, rw)
	}, "GET http://example.com")
	s.proxy.Sockets = sockets
	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", protocol)
	resp, err := s.Do(req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%+v, %v", resp, err)
	}
	up := resp.Body.(io.ReadWriteCloser)
	defer up.Close()
	io.WriteString(up, "hello")
	got := make([]byte, 5)
	if _, err := io.ReadFull(up, got); err != nil || string(got) != "hello" {
		t.Errorf("%q, %v", got, err)
	}

	// The upgraded connection ends with the sandbox.
	s.end()
	s.serving.Wait()
	if done := <-s.done; done.Status != 101 || done.Sent != 5 || done.Received != 5 {
		t.Errorf("done: %+v", done)
	}
}

func TestLimit(t *testing.T) {
	s := newSandbox(t, echo, "GET https://example.com")
	s.proxy.requests.Store(maxRequests)
	if status, _ := s.get(t, "GET", "https://example.com/"); status != 503 {
		t.Errorf("one too many: %d", status)
	}
	s.proxy.requests.Store(maxRequests - 1)
	if status, _ := s.get(t, "GET", "https://example.com/"); status != 200 {
		t.Errorf("the last: %d", status)
	}
	if n := s.proxy.requests.Load(); n != maxRequests-1 {
		t.Errorf("%d requests left", n)
	}
}

func TestServerName(t *testing.T) {
	s := newSandbox(t, echo)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.proxy.CA.PEM())
	for _, c := range []struct {
		host, name string
		ok         bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "EXAMPLE.com", true},
		{"example.com", "evil.test", false},
		{"192.0.2.1", "192.0.2.1", true},
	} {
		client, conn := net.Pipe()
		go func() {
			defer conn.Close()
			s.proxy.Serve(t.Context(), conn, c.host, 443, true)
		}()
		// On another name, brig ends the handshake before the client checks the certificate.
		tc := tls.Client(client, &tls.Config{ServerName: c.name, RootCAs: roots})
		if err := tc.Handshake(); (err == nil) != c.ok || !c.ok && !strings.Contains(err.Error(), "remote error") {
			t.Errorf("%s on a connection to %s: %v", c.name, c.host, err)
		}
		client.Close()
	}
	if log := s.log.String(); !strings.Contains(log, "evil.test") {
		t.Errorf("log: %s", log)
	}
}
