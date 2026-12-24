package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/api/decide"
)

func mustExpr(t *testing.T, next decide.Decider, rules string) *Expr {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := LoadExpr(path, next)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func httpOp(host, method, path string) decide.Op {
	return decide.Op{Kind: decide.KindHTTP, Host: host, Port: 443, HTTP: &decide.HTTPOp{Method: method, Scheme: "https", Path: path}}
}

func TestExpr(t *testing.T) {
	e := mustExpr(t, &Policy{}, `
rules:
  - name: prod reads
    when: op.kind == "http" && op.host == "prod.test"
    allow: op.http.method in ["GET", "HEAD"] && op.http.query == ""
  - name: db
    when: op.kind in ["dns", "tcp"] && op.host == "db.test" && op.port in [0, 5432]
    local: true
  - name: prod
    when: op.kind == "tcp" && op.host == "prod.test"
  - name: pinned
    when: op.kind == "tcp" && op.host == "pinned.test"
    inspect: pass
  - name: git
    when: op.kind == "tcp" && op.port == 22
    inspect: ssh
  - name: uptime
    when: op.kind == "ssh"
    allow: op.ssh.request == "exec" && op.ssh.argv == ["uptime"]
  - name: no kind
    when: op.http.method == "GET"
`)
	if e.UsesJSON() || !e.UsesSSH() {
		t.Errorf("uses JSON %v, SSH %v", e.UsesJSON(), e.UsesSSH())
	}
	for _, c := range []struct {
		op   decide.Op
		want decide.Decision
	}{
		{httpOp("prod.test", "GET", "/"), decide.Decision{Allow: true, Reason: "prod reads"}},
		{httpOp("prod.test", "POST", "/"), decide.Decision{Reason: "prod reads"}},
		{httpOp("other.test", "GET", "/"), decide.Decision{Allow: true, Reason: "no kind"}},
		{httpOp("other.test", "POST", "/"), decide.Decision{Reason: "default"}},
		{decide.Op{Kind: decide.KindDNS, Host: "db.test"}, decide.Decision{Allow: true, Reason: "db", Local: true}},
		{decide.Op{Kind: decide.KindTCP, Host: "db.test", Port: 5432}, decide.Decision{Allow: true, Reason: "db", Local: true}},
		{decide.Op{Kind: decide.KindTCP, Host: "prod.test", Port: 443}, decide.Decision{Allow: true, Reason: "prod", Inspect: "https"}},
		{decide.Op{Kind: decide.KindTCP, Host: "prod.test", Port: 8080}, decide.Decision{Allow: true, Reason: "prod"}},
		{decide.Op{Kind: decide.KindTCP, Host: "pinned.test", Port: 443}, decide.Decision{Allow: true, Reason: "pinned"}},
		{decide.Op{Kind: decide.KindTCP, Host: "github.test", Port: 22}, decide.Decision{Allow: true, Reason: "git", Inspect: "ssh"}},
		{decide.Op{Kind: decide.KindSSH, SSH: &decide.SSHOp{Request: "exec", Argv: []string{"uptime"}}}, decide.Decision{Allow: true, Reason: "uptime"}},
		{decide.Op{Kind: decide.KindSSH, SSH: &decide.SSHOp{Request: "exec"}}, decide.Decision{Reason: "uptime"}},
		// A when that fails refuses, rather than leave op to the next rules.
		{decide.Op{Kind: decide.KindDNS, Host: "other.test"}, decide.Decision{Reason: "no kind: when: no such key: http"}},
	} {
		if got, err := e.Decide(t.Context(), c.op); err != nil || got != c.want {
			t.Errorf("%+v: %+v, %v, want %+v", c.op, got, err, c.want)
		}
	}

	// The next decider hears what comes of what it allowed only.
	f := &fakeDecider{}
	e = mustExpr(t, f, "rules: [{name: a, when: op.host == 'a.test'}]")
	for _, op := range []decide.Op{{ID: "1", Host: "a.test"}, {ID: "2", Host: "b.test"}} {
		if d, err := e.Decide(t.Context(), op); err != nil || !d.Allow {
			t.Errorf("%s: %+v, %v", op.Host, d, err)
		}
		e.Done(op, decide.Result{})
	}
	if len(f.done) != 1 || f.done[0].ID != "2" {
		t.Errorf("the next decider heard of %+v", f.done)
	}
}

// TestExprBody checks that a sandbox can't get around a rule about a request's body with one that the rule fails on.
func TestExprBody(t *testing.T) {
	e := mustExpr(t, &Policy{AllowByDefault: true}, `
rules:
  - name: no force
    when: op.kind == "http" && op.host == "git.test" && op.http.?json.?refs.orValue([]).exists(r, r.force)
    allow: "false"
  - name: small
    when: op.kind == "http" && op.host == "n.test" && op.http.json.n > 5
    allow: "false"
`)
	if !e.UsesJSON() {
		t.Error("doesn't use JSON")
	}
	const refused = "when: "
	for _, c := range []struct {
		host, body, why string
		// want is a part of the reason, or empty if the default allows it.
		want string
	}{
		{"git.test", "", "", ""},
		{"git.test", `{"refs": [{"force": false}]}`, "", ""},
		{"git.test", `{"refs": [{"force": true}]}`, "", "no force"},
		{"git.test", `{"refs": [{"force": "x"}]}`, "", refused},
		{"git.test", `{"refs": [{}]}`, "", refused},
		{"git.test", `{"refs": [` + strings.Repeat(`{"force": false},`, 400000) + `{"force": true}]}`, "", refused + "operation cancelled"},
		{"git.test", "", "over 1 MiB", refused + "op.http.json: over 1 MiB"},
		{"n.test", `{"n": 6}`, "", "small"},
		{"n.test", `{"n": 6.5}`, "", "small"},
		{"n.test", `{"n": 1e30}`, "", "small"},
		{"n.test", `{"n": 5}`, "", ""},
		{"n.test", `{"n": "99"}`, "", refused},
		{"n.test", `{}`, "", refused},
		{"n.test", "", "not JSON", refused + "op.http.json: not JSON"},
		// The rules aren't about this one.
		{"other.test", "", "not JSON", ""},
	} {
		op := httpOp(c.host, "POST", "/")
		op.HTTP.JSONError = c.why
		if c.body != "" {
			op.HTTP.JSON = json.RawMessage(c.body)
		}
		d, err := e.Decide(t.Context(), op)
		if err != nil || d.Allow != (c.want == "") || !strings.Contains(d.Reason, c.want) {
			t.Errorf("%s %.40s %s: %+v, %v, want %q", c.host, c.body, c.why, d, err, c.want)
		}
	}
}

func TestParseExpr(t *testing.T) {
	for _, s := range []string{
		"", "rules: [{}]", "rules: [null]", "rules: [{name: a}]", "rules: [{when: 'true'}]",
		"rules: [{name: a, when: 'op.kind =='}]", "rules: [{name: a, when: '1'}]", "rules: [{name: a, when: other}]",
		"rules: [{name: a, when: 'true', allow: '\"x\"'}]", "rules: [{name: a, when: 'true', inspect: tls}]",
		"rules: [{name: a, when: 'true', allow: }]", "rules: [{name: a, when: 'true', allow: ''}]", "rules: [{name: a, when: 'true', allow: [a]}]",
		"rules: [{name: a, when: 'true', nope: 1}]", "rules: []\nrules: []", "rules: []\n---\nrules: []",
	} {
		if _, err := parseExpr([]byte(s), nil); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
	if _, err := LoadExpr("/nonexistent", nil); err == nil {
		t.Error("no file: no error")
	}
}
