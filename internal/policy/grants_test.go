package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lachaloupe/brig/api/decide"
)

// picky is a decider that refuses the action system-find.
type picky struct {
	Policy
	done int
}

func (p *picky) Decide(ctx context.Context, op decide.Op) (decide.Decision, error) {
	if op.Kind == decide.KindAction && op.Action.Name == "system-find" {
		return decide.Decision{Reason: "picky"}, nil
	}
	return p.Policy.Decide(ctx, op)
}

func (p *picky) Done(decide.Op, decide.Result) { p.done++ }

func TestGrants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grants.yaml")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A synctest bubble starts at midnight UTC on 2000-01-01.
	write(`
grants:
  - {name: tools, actions: [install], args: {packages: [curl, jq], n: 1}, times: 2}
  - {name: find, actions: [system-find], times: 1}
  - {name: never, actions: ["system-*"], for: 0s}
  - {name: inspect, actions: ["system-*"], for: 1h}
  - {name: web1, actions: [restart], args: {host: web1}, when: op.action.args.service != "db", until: 2000-01-02T00:00:00Z}
  - {name: none, actions: [never], times: 0}
`)
	synctest.Test(t, func(t *testing.T) {
		next := &picky{}
		g, err := LoadGrants(path, next)
		if err != nil {
			t.Fatal(err)
		}
		check := func(name string, args map[string]any, want string) {
			t.Helper()
			d, err := g.Decide(t.Context(), decide.Op{Kind: decide.KindAction, Action: &decide.ActionOp{Name: name, Args: args}})
			got := "deny"
			if d.Allow {
				got = "allow"
			}
			if got += ": " + d.Reason; err != nil || got != want {
				t.Errorf("%s %v: %s, %v, want %s", name, args, got, err, want)
			}
		}
		list := func(items ...any) []any { return items }

		check("install", map[string]any{"packages": list("curl"), "n": 1.0}, "allow: grant tools, action")
		check("install", map[string]any{"packages": list("curl", "nmap"), "n": 1.0}, "deny: no grant")
		check("install", map[string]any{"packages": list(), "n": 1.0}, "deny: no grant")
		check("install", map[string]any{"packages": list("jq"), "n": 2.0}, "deny: no grant")
		check("install", map[string]any{"packages": list("jq")}, "deny: no grant")
		check("install", map[string]any{"packages": list("jq", "curl"), "n": 1.0}, "allow: grant tools, action")
		check("install", map[string]any{"packages": list("jq"), "n": 1.0}, "deny: grant tools used up")
		// What the next decider refuses isn't counted.
		check("system-find", nil, "deny: grant find, picky")
		check("system-find", nil, "deny: grant find, picky")
		check("system-read", nil, "allow: grant inspect, action")
		check("restart", map[string]any{"host": "web1", "service": "nginx"}, "allow: grant web1, action")
		check("restart", map[string]any{"host": "web2", "service": "nginx"}, "deny: no grant")
		check("restart", map[string]any{"host": "web1", "service": "db"}, "deny: no grant")
		check("restart", map[string]any{"host": "web1"}, "deny: grant web1: no such key: service")
		check("never", nil, "deny: grant none used up")
		check("other", nil, "deny: no grant")
		if !g.Granted("system-list") || g.Granted("install") || g.Granted("other") {
			t.Error("granted: want system-list only, of three")
		}

		time.Sleep(time.Hour)
		check("system-read", nil, "deny: grant inspect ended")
		time.Sleep(23 * time.Hour)
		check("restart", map[string]any{"host": "web1", "service": "nginx"}, "deny: grant web1 ended")

		// A grant keeps its count by name.
		write("grants: [{name: tools, actions: [install], times: 3}, {name: more, actions: [other]}]")
		check("other", nil, "allow: grant more, action")
		check("install", nil, "allow: grant tools, action")
		check("install", nil, "deny: grant tools used up")
		write("grants: []")
		check("other", nil, "deny: no grant")

		// A bad file refuses the actions only, until it is a good one.
		for _, bad := range []func(){func() { write("grants: [{name: x}]") }, func() { os.Remove(path) }} {
			bad()
			for range 2 {
				if d, err := g.Decide(t.Context(), decide.Op{Kind: decide.KindAction, Action: &decide.ActionOp{Name: "other"}}); err == nil || strings.Contains(err.Error(), path) || d.Allow {
					t.Errorf("a bad file: %+v, %v", d, err)
				}
			}
			if g.Granted("other") {
				t.Error("a bad file: granted")
			}
		}
		if d, err := g.Decide(t.Context(), decide.Op{Kind: decide.KindDNS, Host: "example.com"}); err != nil || d.Reason != "default" {
			t.Errorf("another kind: %+v, %v", d, err)
		}
		write("grants: [{name: more, actions: [other]}]")
		check("other", nil, "allow: grant more, action")
		g.Done(decide.Op{}, decide.Result{})
		if next.done != 1 {
			t.Error("the next decider wasn't told")
		}
	})
}

func TestLoadGrantsFails(t *testing.T) {
	for _, c := range []struct{ yaml, err string }{
		{"", "EOF"},
		{"grants: []\n---\ngrants: []", "more than one document"},
		{"grants: [{actions: [a]}]", "want a name and actions"},
		{"grants: [{name: a}]", "want a name and actions"},
		{"grants: [ ]\nother: 1", "other"},
		{"grants: [{name: a, actions: [a]}, {name: a, actions: [b]}]", "another has its name"},
		{"grants: [{name: a, actions: ['[']}]", "syntax error in pattern"},
		{"grants: [{name: a, actions: [a], times: -1}]", "negative"},
		{"grants: [{name: a, actions: [a], for: -1s}]", "negative"},
		{"grants: [{name: a, actions: [a], when: 'op.'}]", "when: "},
		{"grants: [{name: a, actions: [a], args: {x: {y: z}}}]", "want a string"},
		{"grants: [{name: a, actions: [a], args: {x: [[a]]}}]", "want a string"},
		{"grants: [{name: a, actions: [a], args: {x: }}]", "want a string"},
		{"grants: [{name: a, actions: [a], args: {x: .inf}}]", "args: x"},
	} {
		path := filepath.Join(t.TempDir(), "grants.yaml")
		if err := os.WriteFile(path, []byte(c.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadGrants(path, &Policy{}); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %s", c.yaml, err, c.err)
		}
	}
}
