package policy

import (
	"testing"

	"github.com/lachaloupe/brig/api/decide"
)

func TestSSH(t *testing.T) {
	// SSH is allowed by rules only, whatever the default.
	p := &Policy{AllowByDefault: true}
	for _, s := range []string{
		"deploy@web1 exec systemctl restart nginx",
		"git@*.example.com exec git-upload-pack **",
		"*@*.example.com:2222 shell",
		"ops@bastion subsystem sftp",
		"ops@bastion forward db.internal:5432",
	} {
		r, err := ParseSSHRule(s)
		if err != nil {
			t.Fatal(err)
		}
		p.SSH = append(p.SSH, r)
	}
	restart := decide.SSHOp{User: "deploy", Request: "exec", Argv: []string{"systemctl", "restart", "nginx"}}
	with := func(f func(*decide.SSHOp)) decide.SSHOp {
		q := restart
		f(&q)
		return q
	}
	for _, c := range []struct {
		host         string
		port         uint16
		q            decide.SSHOp
		allow, local bool
	}{
		{"web1", 22, restart, true, true},
		{"WEB1", 22, restart, true, true},
		{"web2", 22, restart, false, false},
		{"web1", 2222, restart, false, false},
		{"web1", 22, with(func(q *decide.SSHOp) { q.User = "root" }), false, false},
		{"web1", 22, with(func(q *decide.SSHOp) { q.TTY = true }), false, false},
		{"web1", 22, with(func(q *decide.SSHOp) { q.Argv, q.ArgvError = nil, "';'" }), false, false},
		{"web1", 22, with(func(q *decide.SSHOp) { q.Request = "shell" }), false, false},
		{"a.example.com", 22, decide.SSHOp{User: "git", Request: "exec", Argv: []string{"git-upload-pack", "x"}}, true, false},
		{"a.example.com", 2222, decide.SSHOp{User: "any", Request: "shell", TTY: true}, true, false},
		{"bastion", 22, decide.SSHOp{User: "ops", Request: "subsystem", Name: "sftp"}, true, true},
		{"bastion", 22, decide.SSHOp{User: "ops", Request: "subsystem", Name: "netconf"}, false, false},
		{"bastion", 22, decide.SSHOp{User: "ops", Request: "forward", ToHost: "DB.internal.", ToPort: 5432}, true, true},
		{"bastion", 22, decide.SSHOp{User: "ops", Request: "forward", ToHost: "db.internal", ToPort: 22}, false, false},
	} {
		d, err := p.Decide(t.Context(), decide.Op{Kind: decide.KindSSH, Host: c.host, Port: c.port, SSH: &c.q})
		if err != nil || d.Allow != c.allow || d.Local != c.local || d.Reason == "" {
			t.Errorf("%s:%d %+v: %+v, %v", c.host, c.port, c.q, d, err)
		}
	}
	if d, _ := p.Decide(t.Context(), decide.Op{Kind: decide.KindSSH, Host: "web1", Port: 22}); d.Allow {
		t.Error("no request: allowed")
	}

	p.AllowByDefault = false
	if d, _ := p.Decide(t.Context(), decide.Op{Kind: decide.KindDNS, Host: "bastion"}); !d.Allow {
		t.Errorf("look up bastion: %+v", d)
	}
	for port, want := range map[uint16]decide.Decision{
		22:   {Allow: true, Reason: "rule", Inspect: "ssh"},
		2222: {Reason: "default"},
	} {
		if d, _ := p.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, Host: "web1", Port: port}); d != want {
			t.Errorf("connect to web1:%d: %+v", port, d)
		}
	}
}

func TestParseSSHRule(t *testing.T) {
	for _, s := range []string{
		"", "web1", "web1 shell", "a@web1", "a@web1 exec", "a@web1 exec  ", "a@web1 run ls", "a@web1 shell bash", "a@web1 shell ", "a@web1  shell", "a@web1 subsystem", "a@web1 subsystem a b",
		"a@web1 forward db", "@web1 shell", "a*b@web1 shell", "a@b@web1 shell", "a@web1:0 shell", "a@web1:* shell", "a@web1: shell", " shell",
		"a@web1 exec ls; id", "a@web1 exec ls '*'", "a@web1 exec ls ?", "a@web1 exec A=b ls",
	} {
		if r, err := ParseSSHRule(s); err == nil {
			t.Errorf("%q: got %+v, want an error", s, r)
		}
	}
	r, err := ParseSSHRule("*@Web1:2222 shell")
	if err != nil || r.User != "*" || r.Host != "web1" || r.Port != 2222 {
		t.Errorf("got %+v, %v", r, err)
	}
}
