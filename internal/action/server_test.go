package action

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
	"golang.org/x/crypto/ssh"
)

// decider allows the actions but no, and keeps what came of them.
type decider struct{ done []decide.Result }

func (d *decider) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	return decide.Decision{Allow: op.Action.Name != "no", Reason: op.Host}, nil
}

func (d *decider) Done(_ decide.Op, r decide.Result) { d.done = append(d.done, r) }

func newServer(t *testing.T, yaml string) (*Server, *decider, *strings.Builder) {
	d, log := &decider{}, &strings.Builder{}
	return &Server{
		Actions: mustParse(t, yaml),
		Runner:  &Runner{HTTP: http.DefaultTransport},
		Decider: policy.NewSession(d, "test"),
		Log:     slog.New(slog.NewTextHandler(log, nil)),
	}, d, log
}

func send(s *Server, method, path, body string) (int, string) {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w.Code, w.Body.String()
}

func TestServer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			t.Errorf("header %v", r.Header)
		}
		switch r.URL.Path {
		case "/json":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/problem+json")
			io.WriteString(w, `{"n":12345678901234567890,"body":`+string(b)+`}`)
		case "/text":
			io.WriteString(w, "a <b>")
		case "/binary":
			w.Write([]byte{0xff, 0xfe})
		case "/large":
			io.WriteString(w, strings.Repeat("x", maxOutput+1))
		case "/redirect":
			http.Redirect(w, r, "/text", http.StatusFound)
		}
	}))
	defer upstream.Close()
	t.Setenv("TOKEN", "s3cret")
	h, err := plugins.ParseHeader("http://127.0.0.1 Authorization: Bearer $TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	s, d, log := newServer(t, `
actions:
  get: {description: Get it., params: {path: {}}, http: {url: "`+upstream.URL+`/{path}"}}
  json: {params: {a: {}}, http: {url: "`+upstream.URL+`/json", json: "{a}"}}
  no: {http: {url: "`+upstream.URL+`"}}
  down: {http: {url: "http://127.0.0.1:1"}}
`)
	s.Runner.Plugins = plugins.Set{plugins.Headers{h}}
	for _, c := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"GET", "/", "", 200, "get: Get it."},
		{"GET", "/actions", "", 200, `"input_schema"`},
		{"GET", "/x", "", 404, ""},
		{"DELETE", "/actions/get", "", 405, ""},
		{"GET", "/mcp", "", 405, ""},
		{"POST", "/actions/json", `{"a":"b"}`, 200, `"n": 12345678901234567890`},
		{"POST", "/actions/json", `{"a":"b"}`, 200, `"body": "b"`},
		{"POST", "/actions/get", `{"path":"text"}`, 200, `"body": "a <b>"`},
		{"POST", "/actions/get", `{"path":"binary"}`, 200, `"body_base64": true`},
		{"POST", "/actions/get", `{"path":"large"}`, 200, `"truncated": true`},
		{"POST", "/actions/get", `{"path":"redirect"}`, 200, `"ok": false`},
		{"POST", "/actions/get", ``, 400, "path: missing"},
		{"POST", "/actions/get", `{`, 400, "arguments: "},
		{"POST", "/actions/get", `[]`, 400, "arguments: "},
		{"POST", "/actions/get", `{"path":"` + strings.Repeat("x", maxRequest) + `"}`, 400, "too large"},
		{"POST", "/actions/none", `{}`, 404, "no such action"},
		{"POST", "/actions/no", `{}`, 403, "no is not allowed: 127.0.0.1"},
		{"POST", "/actions/down", `{}`, 502, "down: it failed"},
	} {
		if status, got := send(s, c.method, c.path, c.body); status != c.status || !strings.Contains(got, c.want) {
			t.Errorf("%s %s %.50s: %d %.300s", c.method, c.path, c.body, status, got)
		}
	}
	if len(d.done) != 7 || d.done[0].Status != 200 || d.done[0].Sent != 3 || d.done[5].Status != 302 || d.done[6].Error == "" {
		t.Errorf("done: %+v", d.done)
	}
	if len(s.places()) != 0 {
		t.Errorf("%d are still served", len(s.places()))
	}
	for _, want := range []string{`action=get decision=deny reason="path: missing"`, `does="GET ` + upstream.URL + `/text"`, `args="{\"path\":\"text\"}"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("no %s in the log", want)
		}
	}
	if strings.Contains(log.String(), "s3cret") {
		t.Error("the log has the credential")
	}
}

func TestGranted(t *testing.T) {
	s, _, _ := newServer(t, `actions: {a: {ssh: {to: a@b, argv: [c]}}, b: {ssh: {to: a@b, argv: [c]}}}`)
	s.Granted = func(name string) bool { return name == "a" }
	if got := toJSON(s.list("x")); !strings.Contains(got, `"name":"a"`) || strings.Contains(got, `"name":"b"`) {
		t.Errorf("%s", got)
	}
	// One that isn't granted is as one that isn't there, whatever its arguments.
	_, none := send(s, "POST", "/actions/none", `{"x":1}`)
	if status, got := send(s, "POST", "/actions/b", `{"x":1}`); status != 404 || got != none {
		t.Errorf("not granted: %d %s", status, got)
	}
}

func TestMCP(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ok" {
			http.Error(w, "no", http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	s, _, _ := newServer(t, `actions: {get: {params: {path: {}}, http: {url: "`+upstream.URL+`/{path}"}}}`)
	for _, c := range []struct {
		body, want string
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, `"protocolVersion":"2025-06-18"`},
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`, `"protocolVersion":"2025-11-25"`},
		{`{"jsonrpc":"2.0","id":"a","method":"ping"}`, `"id":"a","jsonrpc":"2.0","result":{}`},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `"inputSchema"`},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","arguments":{"path":"ok"}}}`, `"isError":false,"structuredContent":{"ok":true,"status":200}`},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","arguments":{"path":"x"}}}`, `"isError":true,"structuredContent":{"body":"no\n"`},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get"}}`, `[{"text":"brig: get: path: missing","type":"text"}],"isError":true`},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`, `no such action`},
		{`{"jsonrpc":"2.0","id":1,"method":"x"}`, `"code":-32601`},
		{`{"id":1,"method":"ping"}`, `"code":-32700`},
		{`[]`, `"code":-32700`},
	} {
		status, got := send(s, "POST", "/mcp", c.body)
		var v any
		if err := json.Unmarshal([]byte(got), &v); err != nil || status != 200 || !strings.Contains(toJSON(v), c.want) {
			t.Errorf("%s: %d %s, %v", c.body, status, got, err)
		}
	}
	if status, got := send(s, "POST", "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); status != 202 || got != "" {
		t.Errorf("a notification: %d %s", status, got)
	}
}

// TestServing checks that calls wait for a place, no longer than they are wanted, and that an action has its time.
func TestServing(t *testing.T) {
	s, d, _ := newServer(t, `actions: {x: {timeout: 20ms, ssh: {to: a@b, argv: [c]}}}`)
	s.Runner.SSH = func(ctx context.Context, _, _ string, _ uint16) (*ssh.Client, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if status, got := send(s, "POST", "/actions/x", ""); status != 502 || !strings.Contains(got, "longer than 20ms") || len(d.done) != 1 {
		t.Errorf("%d %s, done %+v", status, got, d.done)
	}
	for range cap(s.places()) {
		s.places() <- struct{}{}
	}
	defer func() {
		for range cap(s.places()) {
			<-s.places()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, err := s.receive(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "POST", "/", strings.NewReader("")), nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no place: %v", err)
	}
}

func TestOutput(t *testing.T) {
	var o output
	for range 3 {
		if n, err := o.Write(make([]byte, maxOutput/2+1)); n != maxOutput/2+1 || err != nil {
			t.Errorf("%d, %v", n, err)
		}
	}
	if o.Len() != maxOutput || !o.truncated() || o.n != 3*(maxOutput/2+1) {
		t.Errorf("%d of %d", o.Len(), o.n)
	}
}

func TestSandboxAction(t *testing.T) {
	s, d, log := newServer(t, `
actions:
  report:
    params: {month: {}, level: {optional: true, enum: [-v]}}
    sandbox: {profile: sales, args: ["{month}", "{level}", "of {month}"]}
  later:
    sandbox: {profile: sales, background: true}
`)
	var ran []string
	failure := error(nil)
	s.Runner.Sandbox = func(_ context.Context, profile string, args []string, background bool) (*Result, error) {
		// It gave its place back: a sandbox's own calls need one.
		if len(s.places()) != 0 {
			t.Error("it keeps its place among those served")
		}
		ran = append([]string{profile}, args...)
		if background {
			return &Result{OK: true, Sandbox: "brig-1"}, nil
		}
		return &Result{Stdout: "out"}, failure
	}
	if code, body := send(s, "POST", "/actions/report", `{"month": "--; x", "level": "-v"}`); code != 400 {
		t.Errorf("an option: %d %s", code, body)
	}
	if code, body := send(s, "POST", "/actions/report", `{"month": "May 1", "level": "-v"}`); code != 200 || !strings.Contains(body, `"stdout": "out"`) {
		t.Errorf("%d %s", code, body)
	}
	if strings.Join(ran, "|") != "sales|May 1|-v|of May 1" {
		t.Errorf("ran %q", ran)
	}
	if !strings.Contains(log.String(), `does="brig run sales 'May 1' -v 'of May 1'"`) {
		t.Error(log)
	}
	if code, body := send(s, "POST", "/actions/later", ``); code != 200 || !strings.Contains(body, `"sandbox": "brig-1"`) {
		t.Errorf("%d %s", code, body)
	}
	failure = &Refusal{http.StatusTooManyRequests, "too many"}
	if code, body := send(s, "POST", "/actions/report", `{"month": "May"}`); code != 429 || !strings.Contains(body, "too many") {
		t.Errorf("%d %s", code, body)
	}
	failure = errors.New("at /run/brig")
	if code, body := send(s, "POST", "/actions/report", `{"month": "May"}`); code != 502 || strings.Contains(body, "/run/brig") {
		t.Errorf("%d %s", code, body)
	}
	if len(d.done) != 4 {
		t.Errorf("told of %d", len(d.done))
	}
}
