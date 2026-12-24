package child

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"encoding/json"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/action"
	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/internal/sandbox"
)

func TestSome(t *testing.T) {
	all := []sandbox.Mount{{Target: "/work"}, {Target: "/work/.git", ReadOnly: true}, {Target: "/work/out"}, {Target: "/workshop"}, {Target: "/ref", ReadOnly: true}}
	for _, c := range []struct {
		names []string
		want  string
	}{
		{nil, "/work /work/.git:ro /work/out /workshop /ref:ro"},
		{[]string{}, ""},
		{[]string{"/work"}, "/work /work/.git:ro /work/out"},
		{[]string{"/work:ro"}, "/work:ro /work/.git:ro /work/out:ro"},
		{[]string{"/work/out", "/work:ro"}, "/work:ro /work/.git:ro /work/out"},
		{[]string{"/work/.git"}, "/work/.git:ro"},
		{[]string{"/ref", "/workshop/"}, "/workshop /ref:ro"},
	} {
		ms, given, err := some(all, c.names)
		if err != nil || strings.Join(given, " ") != c.want || len(ms) != len(given) {
			t.Errorf("%q: %q, %v; want %s", c.names, given, err, c.want)
			continue
		}
		for i, m := range ms {
			if m.ReadOnly != strings.HasSuffix(given[i], ":ro") {
				t.Errorf("%q: %+v is given as %s", c.names, m, given[i])
			}
		}
	}
	for _, names := range [][]string{{"/etc"}, {"/"}, {"work"}, {"/work/sub"}, {"/work", "/work:ro"}, {"/ref:rw"}, {""}} {
		if ms, _, err := some(all, names); err == nil {
			t.Errorf("%q: %v, no error", names, ms)
		}
	}
	if all[0].ReadOnly {
		t.Error("the parent's mount changed")
	}
}

// fake runs sandboxes whose command says what they do.
type fake struct {
	group *Group
	mu    sync.Mutex
	ran   []Sandbox
	// nested has the servers of the sandboxes that run.
	nested chan *Server
}

func (f *fake) run(ctx context.Context, s Sandbox) error {
	f.mu.Lock()
	f.ran = append(f.ran, s)
	f.mu.Unlock()
	switch s.Args[0] {
	case "cat":
		io.Copy(s.Stdout, s.Stdin)
		fmt.Fprint(s.Stderr, "done")
	case "exit":
		return &sandbox.ExitError{Code: 3}
	case "fail":
		return errors.New("at /run/brig")
	case "large":
		s.Stdout.Write(make([]byte, maxOutput+1))
	case "sleep":
		<-ctx.Done()
		return ctx.Err()
	case "serve":
		srv := f.group.Serve(ctx, s)
		f.nested <- srv
		<-ctx.Done()
		srv.Close()
	}
	return nil
}

func (f *fake) runProfile(ctx context.Context, p Profile) error {
	fmt.Fprint(p.Stdout, p.ID, " ", p.Depth, " ", strings.Join(p.Args, " "))
	switch p.Name {
	case "exit":
		return &sandbox.ExitError{Code: 3}
	case "fail":
		return errors.New("at /run/brig")
	case "sleep":
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

type decider struct {
	mu   sync.Mutex
	ops  []decide.Op
	done []decide.Result
}

func (d *decider) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ops = append(d.ops, op)
	return decide.Decision{Allow: op.Child.Command[0] != "no", Reason: "says so"}, nil
}

func (d *decider) Done(_ decide.Op, r decide.Result) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.done = append(d.done, r)
}

func setup(t *testing.T, max int) (*fake, *decider, *Server) {
	f, d := &fake{nested: make(chan *Server, maxDepth)}, &decider{}
	f.group = &Group{Children: &Slots{Max: max}, Profiles: &Slots{Max: 1}, Run: f.run, RunProfile: f.runProfile, Log: slog.New(slog.DiscardHandler), Rules: func(op *decide.ChildOp) (*policy.Policy, error) {
		if op.Default == "bad" {
			return nil, errors.New("bad rules")
		}
		if op.Default == "deny" {
			return &policy.Policy{}, nil
		}
		return nil, nil
	}}
	s := f.group.Serve(t.Context(), Sandbox{
		Config:  sandbox.Config{ID: "root", Dir: "/root", Env: []string{"A=1", "B=2"}, Mounts: []sandbox.Mount{{Source: "/x", Target: "/work"}}, Rootfs: "/rootfs"},
		Session: policy.NewSession(d, "root"),
		Log:     slog.New(slog.DiscardHandler),
	})
	t.Cleanup(s.Close)
	return f, d, s
}

// call calls a tool of s's as its sandbox does.
func call(t *testing.T, s *Server, name, args string) (int, State, string) {
	t.Helper()
	srv := &action.Server{Tools: s.Tools(), Log: slog.New(slog.DiscardHandler)}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "/actions/sandbox-"+name, strings.NewReader(args)))
	var st State
	json.Unmarshal(w.Body.Bytes(), &st)
	return w.Code, st, w.Body.String()
}

func TestStart(t *testing.T) {
	f, d, s := setup(t, 1)
	code, st, body := call(t, s, "start", `{"command": ["cat", "x"], "stdin": "input", "env": ["B=3"], "mounts": ["/work:ro"], "default": "deny"}`)
	if code != 200 || st.State != exited || *st.ExitStatus != 0 || st.Stdout != "input" || st.Stderr != "done" {
		t.Errorf("%d %s", code, body)
	}
	ran := f.ran[0]
	if ran.ID != st.ID || ran.Dir != "/root" || ran.Rootfs != "/rootfs" || !slices.Equal(ran.Env, []string{"A=1", "B=3"}) || !slices.Equal(ran.Mounts, []sandbox.Mount{{Source: "/x", Target: "/work", ReadOnly: true}}) {
		t.Errorf("ran %+v", ran.Config)
	}
	if !slices.Equal(s.parent.Env, []string{"A=1", "B=2"}) {
		t.Errorf("the parent's environment is %q", s.parent.Env)
	}
	if _, dec := ran.Session.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, Host: "a", Port: 1}); dec.Allow {
		t.Error("its own rules don't hold")
	}
	op := d.ops[0]
	if c := op.Child; op.Kind != decide.KindSandbox || op.Sandbox != "root" || c.Dir != "/root" || c.Stdin != "input" || c.Default != "deny" || !slices.Equal(c.Mounts, []string{"/work:ro"}) {
		t.Errorf("asked about %+v, %+v", op, op.Child)
	}
	if len(d.done) != 1 || d.done[0].Error != "" {
		t.Errorf("told of %+v", d.done)
	}

	if _, st, body := call(t, s, "start", `{"command": ["exit"]}`); st.ExitStatus == nil || *st.ExitStatus != 3 {
		t.Error(body)
	}
	if _, st, body := call(t, s, "start", `{"command": ["fail"]}`); *st.ExitStatus != -1 || strings.Contains(body, "/run/brig") {
		t.Error(body)
	}
	if _, st, _ := call(t, s, "start", `{"command": ["large"]}`); !st.Truncated || len(st.Stdout) != maxOutput {
		t.Errorf("%d bytes, truncated %v", len(st.Stdout), st.Truncated)
	}
	for args, want := range map[string]string{
		`{}`:                                               "want what it runs",
		`{"command": ["x"], "dir": "sub"}`:                 "absolute",
		`{"command": ["x"], "env": ["1"]}`:                 "NAME=VALUE",
		`{"command": ["x"], "mounts": ["/etc"]}`:           "not one of this sandbox's",
		`{"command": ["x"], "default": "bad"}`:             "bad rules",
		`{"command": ["no"]}`:                              "not allowed: says so",
		`{"command": "x"}`:                                 "arguments: ",
		`{"command": ["x"], "header": ["a.test A: b"]}`:    "unknown field",
		`{"command": ["x"], "rootfs": "/"}`:                "unknown field",
		`{"command": ["x"], "socket": ["a=/docker.sock"]}`: "unknown field",
	} {
		if code, _, body := call(t, s, "start", args); code/100 != 4 || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s; want %s", args, code, body, want)
		}
	}
	if len(f.ran) != 4 {
		t.Errorf("ran %d", len(f.ran))
	}
}

func TestBackground(t *testing.T) {
	_, d, s := setup(t, 2)
	_, a, _ := call(t, s, "start", `{"command": ["sleep"], "background": true}`)
	if a.State != running || a.ID == "" || a.ExitStatus != nil {
		t.Errorf("%+v", a)
	}
	call(t, s, "start", `{"command": ["sleep"], "background": true}`)
	if code, _, body := call(t, s, "start", `{"command": ["cat"]}`); code != http.StatusTooManyRequests {
		t.Errorf("a third: %d %s", code, body)
	}
	if len(d.ops) != 2 {
		t.Errorf("asked about %d", len(d.ops))
	}
	call(t, s, "stop", `{"id": "`+a.ID+`"}`)
	if code, _, body := call(t, s, "start", `{"command": ["no"]}`); code != http.StatusForbidden {
		t.Errorf("one refused: %d %s", code, body)
	}
	// Its place is free.
	_, a, _ = call(t, s, "start", `{"command": ["sleep"], "background": true}`)
	if _, _, body := call(t, s, "status", `{}`); strings.Count(body, `"running"`) != 2 {
		t.Error(body)
	}
	if _, st, body := call(t, s, "stop", `{"id": "`+a.ID+`"}`); st.State != stopped || *st.ExitStatus != -1 {
		t.Error(body)
	}
	if _, st, body := call(t, s, "status", `{"id": "`+a.ID+`"}`); st.State != stopped {
		t.Error(body)
	}
	if code, _, body := call(t, s, "start", `{"command": ["cat"]}`); code != 200 {
		t.Errorf("in the place of the one stopped: %d %s", code, body)
	}
	for _, tool := range []string{"status", "stop"} {
		if code, _, body := call(t, s, tool, `{"id": "root"}`); code != http.StatusNotFound {
			t.Errorf("%s of another: %d %s", tool, code, body)
		}
		if code, _, _ := call(t, s, tool, `{"other": 1}`); code != http.StatusBadRequest {
			t.Errorf("%s: %d", tool, code)
		}
	}

	// One that its caller doesn't wait for any more is stopped.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if st, err := s.start(ctx, decide.ChildOp{Command: []string{"sleep"}}); err != nil || st.State != stopped {
		t.Errorf("%+v, %v", st, err)
	}

	s.Close()
	for _, st := range s.list() {
		if st.State == running {
			t.Errorf("runs after its parent: %+v", st)
		}
	}
	done := len(d.done)
	if code, _, _ := call(t, s, "start", `{"command": ["cat"]}`); code != http.StatusServiceUnavailable {
		t.Errorf("after its parent: %d", code)
	}
	// It was allowed: the decider hears that it didn't run.
	if len(d.done) != done+1 || d.done[done].Error == "" {
		t.Errorf("told of %+v", d.done)
	}
	if s.group.Children.taken != 0 {
		t.Errorf("%d places taken", s.group.Children.taken)
	}
}

func TestEnded(t *testing.T) {
	_, _, s := setup(t, 2)
	_, first, _ := call(t, s, "start", `{"command": ["cat"]}`)
	_, asleep, _ := call(t, s, "start", `{"command": ["sleep"], "background": true}`)
	for range maxEnded {
		call(t, s, "start", `{"command": ["cat"]}`)
	}
	if n := len(s.list()); n != maxEnded+1 {
		t.Errorf("%d sandboxes", n)
	}
	if code, _, _ := call(t, s, "status", `{"id": "`+first.ID+`"}`); code != http.StatusNotFound {
		t.Errorf("the first: %d", code)
	}
	if code, _, _ := call(t, s, "status", `{"id": "`+asleep.ID+`"}`); code != 200 {
		t.Errorf("one that runs: %d", code)
	}
	// It started first, and ended last.
	call(t, s, "stop", `{"id": "`+asleep.ID+`"}`)
	if code, _, _ := call(t, s, "status", `{"id": "`+asleep.ID+`"}`); code != 200 {
		t.Errorf("the last one that ended: %d", code)
	}
}

func TestNested(t *testing.T) {
	f, _, s := setup(t, maxDepth)
	parents := []string{"root"}
	for range maxDepth {
		_, st, _ := call(t, s, "start", `{"command": ["serve"], "background": true}`)
		s = <-f.nested
		if got := s.parent.Session.Parents(); !slices.Equal(got, parents) {
			t.Errorf("parents %q, want %q", got, parents)
		}
		parents = append([]string{st.ID}, parents...)
	}
	if tools := s.Tools(); tools != nil {
		t.Errorf("one %d deep has %d tools", maxDepth, len(tools))
	}
}

func TestProfile(t *testing.T) {
	f, _, s := setup(t, 0)
	if tools := s.Tools(); len(tools) != 2 {
		t.Errorf("%d tools with no children", len(tools))
	}
	r, err := s.StartProfile(t.Context(), "echo", []string{"a", "b"}, false)
	if err != nil || !r.OK || !strings.HasSuffix(r.Stdout, " 1 a b") {
		t.Errorf("%+v, %v", r, err)
	}
	if r, err := s.StartProfile(t.Context(), "exit", nil, false); err != nil || r.OK || *r.ExitStatus != 3 {
		t.Errorf("%+v, %v", r, err)
	}
	// Its caller hears of brig's own failures from its log only.
	if r, err := s.StartProfile(t.Context(), "fail", nil, false); err == nil {
		t.Errorf("%+v", r)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.StartProfile(ctx, "sleep", nil, false); !errors.Is(err, context.Canceled) {
		t.Errorf("one no longer waited for: %v", err)
	}

	r, err = s.StartProfile(ctx, "sleep", nil, true)
	if err != nil || !r.OK || r.Sandbox == "" {
		t.Fatalf("%+v, %v", r, err)
	}
	if _, err := s.StartProfile(t.Context(), "echo", nil, false); err == nil || !strings.Contains(err.Error(), "1 sandboxes run already") {
		t.Errorf("a second: %v", err)
	}
	if _, st, body := call(t, s, "status", `{"id": "`+r.Sandbox+`"}`); st.State != running || st.Profile != "sleep" {
		t.Error(body)
	}
	if _, st, body := call(t, s, "stop", `{"id": "`+r.Sandbox+`"}`); st.State != stopped {
		t.Error(body)
	}

	deep := f.group.Serve(t.Context(), Sandbox{Session: s.parent.Session, Log: s.parent.Log, Depth: maxDepth})
	defer deep.Close()
	if _, err := deep.StartProfile(t.Context(), "echo", nil, false); err == nil {
		t.Error("it started one too deep")
	}
}
