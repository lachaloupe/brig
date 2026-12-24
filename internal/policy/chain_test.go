package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/api/decide"
)

// asked allows what allow says, and keeps what it is asked about and told of.
type asked struct {
	allow     func(decide.Op) decide.Decision
	ops, done []decide.Op
}

func (a *asked) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	a.ops = append(a.ops, op)
	if op.Host == "fails.test" {
		return decide.Decision{Allow: true}, errors.New("failed")
	}
	return a.allow(op), nil
}

func (a *asked) Done(op decide.Op, _ decide.Result) { a.done = append(a.done, op) }

func mustRules(t *testing.T, allow bool, rules ...string) *Policy {
	t.Helper()
	p := &Policy{AllowByDefault: allow}
	for _, s := range rules {
		switch {
		case strings.Contains(s, "://"):
			r, err := ParseHTTPRule(s)
			if err != nil {
				t.Fatal(err)
			}
			p.HTTP = append(p.HTTP, r)
		case strings.Contains(s, " "):
			r, err := ParseSSHRule(s)
			if err != nil {
				t.Fatal(err)
			}
			p.SSH = append(p.SSH, r)
		default:
			r, err := ParseTCPRule(s)
			if err != nil {
				t.Fatal(err)
			}
			p.TCP = append(p.TCP, r)
		}
	}
	return p
}

// TestChain checks that a child does only what its own rules and its parent's decider both allow, on connections taken as the parent's say.
func TestChain(t *testing.T) {
	parent := func(op decide.Op) decide.Decision {
		d := decide.Decision{Allow: true, Reason: "parent"}
		switch op.Host {
		case "web.test":
			if op.Kind == decide.KindTCP {
				d.Inspect = decide.InspectHTTPS
			}
		case "db.test":
			d.Local = true
		case "raw.test":
		case "ssh.test":
			if op.Kind == decide.KindTCP {
				d.Inspect = decide.InspectSSH
			}
		case "":
		default:
			return decide.Decision{Reason: "not the parent"}
		}
		return d
	}
	none := (*Policy)(nil)
	byDefault := mustRules(t, true, "x.test:1")
	deny := mustRules(t, false)
	raw := mustRules(t, false, "web.test:443", "ssh.test:22", "db.test:5432")
	web := mustRules(t, false, "GET https://web.test/a/**", "GET https://raw.test/**", "GET http://db.test:5432/**")
	shell := mustRules(t, false, "me@ssh.test exec ls")

	tcp := func(host string, port uint16) decide.Op {
		return decide.Op{Kind: decide.KindTCP, Host: host, Port: port}
	}
	get := func(host, path string) decide.Op {
		return decide.Op{Kind: decide.KindHTTP, Host: host, Port: 443, HTTP: &decide.HTTPOp{Method: "GET", Scheme: "https", Path: path}}
	}
	exec := func(command string) decide.Op {
		return decide.Op{Kind: decide.KindSSH, Host: "ssh.test", Port: 22, SSH: &decide.SSHOp{User: "me", Request: decide.SSHExec, Command: command, Argv: []string{command}}}
	}
	https := decide.Decision{Allow: true, Reason: "parent", Inspect: decide.InspectHTTPS}
	pass := decide.Decision{Allow: true, Reason: "parent"}
	local := decide.Decision{Allow: true, Reason: "parent", Local: true}
	no := decide.Decision{}

	for _, c := range []struct {
		name string
		own  *Policy
		op   decide.Op
		want decide.Decision
	}{
		{"none", none, tcp("web.test", 443), https},
		{"none", none, tcp("db.test", 5432), local},
		{"none", none, tcp("no.test", 443), no},
		{"none", none, tcp("fails.test", 443), no},
		{"none", none, decide.Op{Kind: decide.KindAction}, pass},

		// What its own rules don't name is the parent's, but for a local address.
		{"byDefault", byDefault, tcp("web.test", 443), https},
		{"byDefault", byDefault, tcp("db.test", 5432), pass},
		{"byDefault", byDefault, tcp("raw.test", 443), pass},
		{"byDefault", byDefault, tcp("no.test", 443), no},
		{"byDefault", byDefault, tcp("fails.test", 443), no},
		{"byDefault", byDefault, exec("ls"), pass},
		{"byDefault", byDefault, decide.Op{Kind: decide.KindAction}, pass},
		{"byDefault", byDefault, decide.Op{Kind: decide.KindSandbox}, pass},

		{"deny", deny, tcp("web.test", 443), no},
		{"deny", deny, decide.Op{Kind: decide.KindDNS, Host: "web.test"}, no},
		{"deny", deny, get("web.test", "/"), no},
		{"deny", deny, exec("ls"), no},
		{"deny", deny, decide.Op{Kind: decide.KindAction}, no},
		{"deny", deny, decide.Op{Kind: decide.KindSandbox}, no},

		// The parent inspects what its own rules let through: they allow the requests on it.
		{"raw", raw, tcp("web.test", 443), https},
		{"raw", raw, get("web.test", "/"), pass},
		{"raw", raw, get("no.test", "/"), no},
		{"raw", raw, exec("ls"), pass},
		{"raw", raw, tcp("db.test", 5432), local},

		{"web", web, tcp("web.test", 443), https},
		{"web", web, get("web.test", "/a/b"), pass},
		{"web", web, get("web.test", "/b"), no},
		// The parent doesn't inspect it, or inspects it otherwise: its own rules on requests couldn't hold.
		{"web", web, tcp("raw.test", 443), no},
		{"web", web, tcp("db.test", 5432), no},

		{"shell", shell, exec("ls"), pass},
		{"shell", shell, exec("id"), no},
	} {
		a := &asked{allow: parent}
		s := NewSession(a, "parent").Child("child", c.own)
		op, d := s.Decide(t.Context(), c.op)
		if d.Allow != c.want.Allow || d.Allow && d != c.want {
			t.Errorf("%s: %s %s:%d: %+v, want %+v", c.name, c.op.Kind, c.op.Host, c.op.Port, d, c.want)
		}
		if op.Sandbox != "child" || !slices.Equal(op.Parents, []string{"parent"}) {
			t.Errorf("%s: %+v", c.name, op)
		}
		// The parent's decider hears of all that it allowed, once.
		if d.Allow {
			s.Done(op, decide.Result{})
		}
		allowed := 0
		for _, op := range a.ops {
			if op.Host != "fails.test" && parent(op).Allow {
				allowed++
			}
		}
		if len(a.done) != allowed {
			t.Errorf("%s: %s %s:%d: allowed %d, told of %d", c.name, c.op.Kind, c.op.Host, c.op.Port, allowed, len(a.done))
		}
	}
}

func TestGrandchild(t *testing.T) {
	a := &asked{allow: func(decide.Op) decide.Decision { return decide.Decision{Allow: true, Local: true} }}
	root := NewSession(a, "root")
	child := root.Child("child", mustRules(t, false, "a.test:1", "b.test:1"))
	grand := child.Child("grand", mustRules(t, false, "a.test:1", "c.test:1"))
	if !slices.Equal(grand.Parents(), []string{"child", "root"}) {
		t.Errorf("parents %q", grand.Parents())
	}
	for host, want := range map[string]bool{"a.test": true, "b.test": false, "c.test": false} {
		if _, d := grand.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, Host: host, Port: 1}); d.Allow != want || d.Local != want {
			t.Errorf("%s: %+v", host, d)
		}
	}
	// The operations' IDs are unique, whichever sandbox's they are.
	for _, s := range []*Session{root, child, grand, child} {
		s.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, Host: "a.test", Port: 1})
	}
	seen := map[string]bool{}
	for _, op := range a.ops {
		if seen[op.ID] {
			t.Errorf("another operation has the ID %s", op.ID)
		}
		seen[op.ID] = true
	}
	if len(seen) != 5 {
		t.Errorf("%d operations, want 5", len(seen))
	}
}
