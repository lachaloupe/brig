package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/gateway"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func mustSigner(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := newSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// value is the string in payload, if it has one.
func value(payload []byte) string {
	var v struct{ Value string }
	ssh.Unmarshal(payload, &v)
	return v.Value
}

// sshServer is a server that only key logs in to, as any user.
// It answers a command, shell or subsystem with what it is, on stdout, what it got on stdin, on stderr, and the exit status 7, and a forward with where to.
func sshServer(t *testing.T, key ssh.PublicKey) (addr string, hostKey ssh.PublicKey) {
	t.Helper()
	host := mustSigner(t)
	config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), key.Marshal()) {
			return nil, errors.New("not brig")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	session := func(user string, ch ssh.Channel, reqs <-chan *ssh.Request) {
		var tty string
		for r := range reqs {
			if r.Type == "pty-req" {
				tty = " on a terminal"
				r.Reply(true, nil)
				continue
			}
			r.Reply(true, nil)
			fmt.Fprintf(ch, "%s: %s %q%s", user, r.Type, value(r.Payload), tty)
			io.Copy(ch.Stderr(), ch)
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{7}))
			ch.Close()
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, chans, reqs, err := ssh.NewServerConn(c, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, reqs, _ := nc.Accept()
					if nc.ChannelType() == "session" {
						go session(conn.User(), ch, reqs)
						continue
					}
					go ssh.DiscardRequests(reqs)
					fmt.Fprintf(ch, "to %s", nc.ExtraData()[4:6])
					ch.Close()
				}
			}()
		}
	}()
	return ln.Addr().String(), host.PublicKey()
}

// sshSandbox is a proxy for connections to web1, a server at a local address, by rules.
type sshSandbox struct {
	*SSH
	*decider
	log *buffer
}

func newSSHSandbox(t *testing.T, rules ...string) *sshSandbox {
	t.Helper()
	key := mustSigner(t)
	addr, hostKey := sshServer(t, key.PublicKey())
	p := &policy.Policy{}
	for _, s := range rules {
		r, err := policy.ParseSSHRule(s)
		if err != nil {
			t.Fatal(err)
		}
		p.SSH = append(p.SSH, r)
	}
	ca, err := NewSSHCA()
	if err != nil {
		t.Fatal(err)
	}
	s := &sshSandbox{decider: &decider{Policy: p, done: make(chan decide.Result, 1000)}, log: &buffer{}}
	s.SSH = &SSH{
		CA:       ca,
		Decider:  policy.NewSession(s.decider, "test"),
		Log:      slog.New(slog.NewTextHandler(s.log, nil)),
		Auth:     []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeys: ssh.FixedHostKey(hostKey),
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return gateway.Dial(ctx, network, addr)
		},
	}
	return s
}

// login is a client of the sandbox's, which trusts the CA as its known_hosts file says, and has no credentials.
func (s *sshSandbox) login(t *testing.T, user string) *ssh.Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, s.CA.KnownHosts(), 0o600); err != nil {
		t.Fatal(err)
	}
	hostKeys, err := knownhosts.New(path)
	if err != nil {
		t.Fatal(err)
	}
	// Not a net.Pipe: both ends of SSH write before they read.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		defer conn.Close()
		s.Serve(ctx, conn, "web1", 22)
	}()
	t.Cleanup(func() {
		cancel()
		<-served
	})
	cc, chans, reqs, err := ssh.NewClientConn(c, "web1:22", &ssh.ClientConfig{User: user, HostKeyCallback: hostKeys})
	if err != nil {
		t.Fatal(err)
	}
	return ssh.NewClient(cc, chans, reqs)
}

// run runs start on a new session of c's, with stdin, and returns its stdout, stderr and exit status.
func run(t *testing.T, c *ssh.Client, stdin string, start func(*ssh.Session) error) (string, string, int) {
	t.Helper()
	session, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	var out, errOut bytes.Buffer
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader(stdin), &out, &errOut
	if err := start(session); err != nil {
		t.Fatal(err)
	}
	err = session.Wait()
	exit, ok := errors.AsType[*ssh.ExitError](err)
	if !ok {
		t.Fatalf("ended with %v", err)
	}
	return out.String(), errOut.String(), exit.ExitStatus()
}

func command(cmd string) func(*ssh.Session) error {
	return func(s *ssh.Session) error { return s.Start(cmd) }
}

func TestSSHAllowed(t *testing.T) {
	s := newSSHSandbox(t, "deploy@web1 exec echo **", "deploy@web1 shell", "deploy@web1 subsystem sftp")
	c := s.login(t, "deploy")
	for _, x := range []struct {
		start func(*ssh.Session) error
		want  string
	}{
		// The server gets the words the rule saw, quoted again, as the same user.
		{command(`echo  "a" 'b c'  "it's"`), `deploy: exec "echo a 'b c' 'it'\"'\"'s'"`},
		{(*ssh.Session).Shell, `deploy: shell ""`},
		{func(s *ssh.Session) error {
			if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
				return err
			}
			return s.Shell()
		}, `deploy: shell "" on a terminal`},
	} {
		out, errOut, status := run(t, c, "input", x.start)
		if out != x.want || errOut != "input" || status != 7 {
			t.Errorf("%q, %q, status %d, want %q", out, errOut, status, x.want)
		}
		if r := <-s.done; r.Status != 7 || r.Sent != 5 || r.Received != int64(len(out)+5) || r.Error != "" {
			t.Errorf("done: %+v", r)
		}
	}

	session, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	out, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	want := `deploy: subsystem "sftp"`
	got := make([]byte, len(want))
	if _, err := io.ReadFull(out, got); err != nil || string(got) != want {
		t.Errorf("%q, %v, want %q", got, err, want)
	}
}

func TestSSHDenied(t *testing.T) {
	s := newSSHSandbox(t, "deploy@web1 exec echo **")
	c := s.login(t, "deploy")
	for _, x := range []struct {
		start func(*ssh.Session) error
		want  string
	}{
		{command("id"), "brig: this exec is not allowed: no rule allows it"},
		{command("echo a; id"), "only plain words: ';' out of quotes"},
		{func(s *ssh.Session) error {
			if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
				return err
			}
			return s.Start("echo a")
		}, "no terminal"},
		{(*ssh.Session).Shell, "this shell is not allowed"},
	} {
		if out, errOut, status := run(t, c, "", x.start); out != "" || !strings.Contains(errOut, x.want) || status != denied {
			t.Errorf("%q, %q, status %d, want %q", out, errOut, status, x.want)
		}
	}
	if _, _, status := run(t, s.login(t, "root"), "", command("echo a")); status != denied {
		t.Errorf("another user: %d", status)
	}

	// What brig doesn't serve.
	session, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Setenv("LD_PRELOAD", "x"); err == nil {
		t.Error("set a variable")
	}
	if ok, err := session.SendRequest("auth-agent-req@openssh.com", true, nil); ok || err != nil {
		t.Errorf("agent: %v, %v", ok, err)
	}
	if ok, _, err := c.SendRequest("tcpip-forward", true, nil); ok || err != nil {
		t.Errorf("ssh -R: %v, %v", ok, err)
	}
	if _, _, err := c.OpenChannel("direct-streamlocal@openssh.com", nil); err == nil {
		t.Error("forwarded to a Unix socket")
	}
	if ok, err := session.SendRequest("exec", true, []byte("bad")); ok && err == nil {
		t.Error("ran a malformed request")
	}
	if len(s.done) != 0 {
		t.Errorf("%d done", len(s.done))
	}
	for _, want := range []string{"request=exec command=id reason=\"no rule allows it\" decision=deny", "request=env", "request=tcpip-forward", "request=direct-streamlocal@openssh.com"} {
		if log := s.log.String(); !strings.Contains(log, want) {
			t.Errorf("no %q in the log:\n%s", want, log)
		}
	}
}

func TestSSHForward(t *testing.T) {
	s := newSSHSandbox(t, "deploy@web1 forward db:5432")
	c := s.login(t, "deploy")
	conn, err := c.Dial("tcp", "db:5432")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(conn); err != nil || string(got) != "to db" {
		t.Errorf("%q, %v", got, err)
	}
	// The server ended it: brig doesn't wait for the sandbox to.
	if r := <-s.done; r.Received != 5 || r.Error != "" {
		t.Errorf("done: %+v", r)
	}
	if _, err := c.Dial("tcp", "db:22"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("another port: %v", err)
	}
	if _, _, err := c.OpenChannel("direct-tcpip", []byte("bad")); err == nil {
		t.Error("opened a malformed forward")
	}
}

// byAction is a decider that allows the commands, and of what a plugin says of their input, only good.
type byAction struct{ done chan decide.Op }

func (byAction) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	return decide.Decision{Allow: op.API.Action == "" || op.API.Action == "good", Local: true, Reason: "by action"}, nil
}

func (d byAction) Done(op decide.Op, _ decide.Result) { d.done <- op }

// TestSSHInput checks that the server gets a command's input only once the decider allows what a plugin says of it.
func TestSSHInput(t *testing.T) {
	s := newSSHSandbox(t)
	d := byAction{make(chan decide.Op, 10)}
	s.Decider = policy.NewSession(d, "test")
	s.Plugins = plugins.Set{signer{}}
	c := s.login(t, "deploy")
	for _, test := range []struct {
		in, stderr string
		status     int
		done       []string
	}{
		{"good\nmore", "good\nmore", 7, []string{"good", ""}},
		{"bad\nmore", "brig: this exec is not allowed: by action\r\n", denied, []string{""}},
		{"none", "brig: signer: no line\r\n", denied, []string{""}},
	} {
		_, stderr, status := run(t, c, test.in, command("x"))
		if stderr != test.stderr || status != test.status {
			t.Errorf("%q: %q, %d", test.in, stderr, status)
		}
		for _, action := range test.done {
			if op := <-d.done; op.API.Action != action {
				t.Errorf("%q: done %+v", test.in, op.API)
			}
		}
	}

	s.Plugins = plugins.Set{signer{classify: errors.New("no idea")}}
	if _, stderr, status := run(t, c, "", command("x")); stderr != "brig: signer: no idea\r\n" || status != denied {
		t.Errorf("a plugin's error: %q, %d", stderr, status)
	}
}

// TestSSHFlood checks that requests after a refused command hold up neither the connection nor the sandbox's end.
func TestSSHFlood(t *testing.T) {
	s := newSSHSandbox(t, "deploy@web1 shell")
	c := s.login(t, "deploy")
	ch, _, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	ch.SendRequest("exec", false, ssh.Marshal(struct{ Value string }{"id"}))
	for range 100 {
		ch.SendRequest("env", false, nil)
	}
	opened := make(chan error, 1)
	go func() {
		_, _, err := c.OpenChannel("session", nil)
		opened <- err
	}()
	select {
	case err := <-opened:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the connection hangs")
	}
}

// TestSSHLocal checks that a request allowed by no rule that names its host reaches no local address, even after one that may, on the same connection.
func TestSSHLocal(t *testing.T) {
	s := newSSHSandbox(t, "*@web1 exec named", "*@* exec **", "*@* forward *:*")
	c := s.login(t, "deploy")
	if _, _, status := run(t, c, "", command("named")); status != 7 {
		t.Errorf("named: %d", status)
	}
	if _, errOut, status := run(t, c, "", command("other")); status != denied || errOut != "brig: no SSH session on web1\r\n" {
		t.Errorf("not named: %q, %d", errOut, status)
	}
	if _, err := c.Dial("tcp", "db:1"); err == nil || !strings.Contains(err.Error(), "no SSH session on web1") {
		t.Errorf("forward: %v", err)
	}
	// In any order: the first one's end may come after the next request.
	refused := 0
	for range 3 {
		if r := <-s.done; strings.Contains(r.Error, "is a local address") {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("%d refused, want 2", refused)
	}
}

func TestSSHHostKey(t *testing.T) {
	s := newSSHSandbox(t, "*@web1 exec a")
	s.HostKeys = ssh.FixedHostKey(mustSigner(t).PublicKey())
	if _, _, status := run(t, s.login(t, "deploy"), "", command("a")); status != denied {
		t.Errorf("status %d", status)
	}
	if r := <-s.done; !strings.Contains(r.Error, "host key mismatch") {
		t.Errorf("done: %+v", r)
	}
	s.HostKeys = nil
	if _, _, status := run(t, s.login(t, "deploy"), "", command("a")); status != denied {
		t.Errorf("without credentials: status %d", status)
	}
}

func TestSSHLimit(t *testing.T) {
	s := newSSHSandbox(t, "*@web1 exec a")
	s.channels.Store(maxChannels)
	c := s.login(t, "deploy")
	if _, err := c.NewSession(); err == nil {
		t.Error("one too many: opened")
	}
	s.channels.Store(0)
	if _, _, status := run(t, c, "", command("a")); status != 7 {
		t.Errorf("status %d", status)
	}
	deadline := time.Now().Add(10 * time.Second)
	for s.channels.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d channels left", s.channels.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHostKeyAlgorithms(t *testing.T) {
	key := mustSigner(t).PublicKey()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(knownhosts.Line([]string{"web1"}, key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check, err := knownhosts.New(path)
	if err != nil {
		t.Fatal(err)
	}
	remote := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 22}
	if got := hostKeyAlgorithms(check, "web1:22", remote); len(got) != 1 || got[0] != key.Type() {
		t.Errorf("known: %q", got)
	}
	if got := hostKeyAlgorithms(check, "web2:22", remote); got != nil {
		t.Errorf("unknown: %q", got)
	}
}
