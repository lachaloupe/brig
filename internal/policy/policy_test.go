package policy

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/lachaloupe/brig/api/decide"
)

func mustPolicy(t *testing.T, tcp ...string) *Policy {
	t.Helper()
	p := &Policy{}
	for _, s := range tcp {
		r, err := ParseTCPRule(s)
		if err != nil {
			t.Fatal(err)
		}
		p.TCP = append(p.TCP, r)
	}
	return p
}

func TestDecide(t *testing.T) {
	p := mustPolicy(t, "example.com:443", "*.github.com:*", "10.1.2.3:22", "[::1]:80", "*:2222", "Named.test.:2222")
	refused := decide.Decision{Reason: "default"}
	allowed := decide.Decision{Allow: true, Reason: "default"}
	rule := decide.Decision{Allow: true, Reason: "rule"}
	local := decide.Decision{Allow: true, Reason: "rule", Local: true}

	for _, c := range []struct {
		host string
		port uint16
		want decide.Decision
	}{
		{"example.com", 443, local},
		{"EXAMPLE.com", 443, local},
		{"example.com", 80, refused},
		{"www.example.com", 443, refused},
		// Only a rule that names the host itself allows a local address.
		{"a.b.github.com", 22, rule},
		{"github.com", 443, refused},
		{".github.com", 443, refused},
		{"evilgithub.com", 443, refused},
		{"10.1.2.3", 22, local},
		{"10.1.2.4", 22, refused},
		{"::1", 80, local},
		{"127.0.0.1", 2222, rule},
		// Whatever the rules' order.
		{"named.test", 2222, local},
	} {
		op := decide.Op{Kind: decide.KindTCP, Host: c.host, Port: c.port}
		p.AllowByDefault = false
		if got, err := p.Decide(t.Context(), op); err != nil || got != c.want {
			t.Errorf("%s:%d: %+v, %v, want %+v", c.host, c.port, got, err, c.want)
		}
		p.AllowByDefault = true
		if c.want == refused {
			c.want = allowed
			c.want.Inspect = map[uint16]string{443: decide.InspectHTTPS, 80: decide.InspectHTTP}[c.port]
		}
		if got, err := p.Decide(t.Context(), op); err != nil || got != c.want {
			t.Errorf("%s:%d, allowed by default: %+v, %v, want %+v", c.host, c.port, got, err, c.want)
		}
	}

	p = mustPolicy(t, "example.com:443", "*.github.com:22")
	for name, want := range map[string]decide.Decision{
		"example.com": rule, "API.github.com": rule, "github.com": refused, "other.org": refused,
	} {
		if got, err := p.Decide(t.Context(), decide.Op{Kind: decide.KindDNS, Host: name}); err != nil || got != want {
			t.Errorf("look up %s: %+v, %v, want %+v", name, got, err, want)
		}
	}

	p.AllowByDefault = true
	if got, err := p.Decide(t.Context(), decide.Op{Kind: "other", Host: "example.com"}); err != nil || got.Allow {
		t.Errorf("another kind: %+v, %v", got, err)
	}
}

func TestParseTCPRule(t *testing.T) {
	for _, s := range []string{
		"example.com", ":443", "example.com:", "example.com:0", "example.com:65536", "example.com:http", "ex*mple.com:1", "*example.com:1",
		"*.*.com:1", "*.a*.com:1", "*.:1", "**:1", "a..b:1", "a b:1", "-a.com:1", "[fe80::1%eth0]:1", "http://example.com:80",
		"127.1:1", "2130706433:1", "0x7f000001:1", "0x7f.1:1", "010.0.0.1:1", "a.099:1", "99999999999999999999:1", "*.1:1",
	} {
		if r, err := ParseTCPRule(s); err == nil {
			t.Errorf("%q: got %+v, want an error", s, r)
		}
	}
	for s, want := range map[string]TCPRule{
		"Example.com.:443":    {"example.com", 443},
		"*:*":                 {"*", 0},
		"*.a_b.com:1":         {"*.a_b.com", 1},
		"[::FFFF:10.0.0.1]:1": {"10.0.0.1", 1},
		"[2001:DB8:0::1]:1":   {"2001:db8::1", 1},
	} {
		if r, err := ParseTCPRule(s); err != nil || r != want {
			t.Errorf("%q: got %+v, %v, want %+v", s, r, err, want)
		}
	}
}

func FuzzParseTCPRule(f *testing.F) {
	for _, s := range []string{"example.com:443", "*.a:1", "*:*", "[::1]:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseTCPRule(s)
		if err != nil {
			return
		}
		// A rule that isn't of any host never matches a host it doesn't name.
		if r.Host != "*" && r.matches("other.invalid", r.Port) && r.Host != "other.invalid" && r.Host != "*.invalid" {
			t.Errorf("%q matches other.invalid", s)
		}
	})
}

type fakeDecider struct {
	ops  []decide.Op
	done []decide.Op
	err  error
}

func (f *fakeDecider) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	f.ops = append(f.ops, op)
	return decide.Decision{Allow: true}, f.err
}

func (f *fakeDecider) Done(op decide.Op, _ decide.Result) { f.done = append(f.done, op) }

func TestSession(t *testing.T) {
	f := &fakeDecider{}
	s := NewSession(f, "box")
	a, d := s.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, ID: "x", Sandbox: "y"})
	if !d.Allow || a.ID == "x" || a.Sandbox != "box" || !reflect.DeepEqual(f.ops[0], a) {
		t.Errorf("got %+v, %+v, asked %+v", a, d, f.ops)
	}
	s.Done(a, decide.Result{})
	if len(f.done) != 1 || !reflect.DeepEqual(f.done[0], a) {
		t.Errorf("done: %+v", f.done)
	}
	f.err = errors.New("broken")
	b, d := s.Decide(t.Context(), decide.Op{Kind: decide.KindTCP})
	if d.Allow || d.Reason != "decider: broken" || b.ID == a.ID {
		t.Errorf("a decider that fails: %+v, %+v", b, d)
	}
}

func TestAction(t *testing.T) {
	d, err := (&Policy{}).Decide(t.Context(), decide.Op{Kind: decide.KindAction, Action: &decide.ActionOp{Name: "x"}})
	if err != nil || !d.Allow {
		t.Errorf("%+v, %v", d, err)
	}
	e := mustExpr(t, &Policy{}, `
rules:
  - name: push
    when: op.kind == "action" && op.action.name == "push"
    allow: op.action.args.branch.startsWith("agent/")
`)
	for branch, want := range map[string]bool{"agent/x": true, "main": false} {
		d, err := e.Decide(t.Context(), decide.Op{Kind: decide.KindAction, Action: &decide.ActionOp{Name: "push", Args: map[string]any{"branch": branch}}})
		if err != nil || d.Allow != want {
			t.Errorf("%s: %+v, %v", branch, d, err)
		}
	}
}
