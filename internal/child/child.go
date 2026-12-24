// Package child runs the sandboxes that a sandbox starts, which may do no more than it.
package child

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/action"
	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/internal/sandbox"
)

const (
	// maxDepth is how many sandboxes may each have started the next, after brig run's own.
	maxDepth = 3
	// maxEnded is how many ended sandboxes a sandbox may ask about.
	maxEnded = 32
	// maxOutput is the most that brig keeps of a sandbox's output, and of its errors.
	maxOutput = 1 << 20
)

// Sandbox is brig run's own sandbox, or one that another started.
type Sandbox struct {
	// Config says what it runs: a child has its parent's, but for what the parent sets.
	sandbox.Config
	Session *policy.Session
	Log     *slog.Logger
	depth   int
}

// Group is the sandboxes that brig run's own sandbox starts, and those they do.
type Group struct {
	// Max is how many may run at once.
	Max int
	// Run runs a sandbox until it ends.
	Run func(ctx context.Context, s Sandbox) error
	// Rules parses a sandbox's own rules.
	Rules func(op *decide.ChildOp) (*policy.Policy, error)
	// Log is that of them all.
	Log *slog.Logger

	mu      sync.Mutex
	running int
}

// take takes one of the Max places, if one is free.
func (g *Group) take() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running >= g.Max {
		return refuse(http.StatusTooManyRequests, "%d sandboxes run already, the most at once", g.Max)
	}
	g.running++
	return nil
}

// free gives a place back.
func (g *Group) free() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.running--
}

// Server starts sandboxes for one, their parent.
type Server struct {
	group  *Group
	parent Sandbox
	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex
	wg sync.WaitGroup
	// closed says that the parent ended.
	closed bool
	// children are in the order they started.
	children []*child
	// ended are those that did, in that order.
	ended []*child
}

// Serve starts sandboxes for parent, until ctx ends, or Close.
func (g *Group) Serve(ctx context.Context, parent Sandbox) *Server {
	ctx, cancel := context.WithCancel(ctx)
	return &Server{group: g, parent: parent, ctx: ctx, cancel: cancel}
}

// Close stops the parent's sandboxes, and waits for them to end.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

type child struct {
	id      string
	command []string
	started time.Time
	stop    context.CancelFunc
	// done closes once it ended.
	done           chan struct{}
	stdout, stderr output

	mu     sync.Mutex
	ended  time.Time
	state  string
	status *int
}

// States of a child.
const (
	running = "running"
	exited  = "exited"
	stopped = "stopped"
)

// State is how a child goes, as its parent is told.
type State struct {
	ID      string   `json:"id"`
	Command []string `json:"command"`
	// State is running, exited or stopped.
	State string `json:"state"`
	// ExitStatus is -1 if brig couldn't run the command, or stopped it.
	ExitStatus *int   `json:"exit_status,omitempty"`
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	// Truncated says that brig kept only the first MiB of an output.
	Truncated bool      `json:"truncated,omitempty"`
	Started   time.Time `json:"started"`
	Duration  int64     `json:"duration_ms"`
}

// now is how c goes, with its output so far if asked.
func (c *child) now(output bool) State {
	c.mu.Lock()
	defer c.mu.Unlock()
	end := c.ended
	if end.IsZero() {
		end = time.Now()
	}
	st := State{ID: c.id, Command: c.command, State: c.state, ExitStatus: c.status, Started: c.started, Duration: end.Sub(c.started).Milliseconds()}
	if output {
		var more, moreErr bool
		st.Stdout, more = c.stdout.get()
		st.Stderr, moreErr = c.stderr.get()
		st.Truncated = more || moreErr
	}
	return st
}

// output keeps the first maxOutput bytes written to it.
type output struct {
	mu   sync.Mutex
	b    bytes.Buffer
	more bool
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	room := maxOutput - o.b.Len()
	o.more = o.more || len(p) > room
	o.b.Write(p[:min(len(p), room)])
	return len(p), nil
}

func (o *output) get() (kept string, more bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String(), o.more
}

func refuse(status int, format string, args ...any) error {
	return &action.Refusal{Status: status, Msg: fmt.Sprintf(format, args...)}
}

// start starts the sandbox that op says, if the parent's Decider allows it, and waits for it to end, unless in the background: one that ctx ends before is stopped.
func (s *Server) start(ctx context.Context, op decide.ChildOp) (State, error) {
	p := s.parent
	if len(op.Command) == 0 {
		return State{}, refuse(http.StatusBadRequest, "command: want what it runs")
	}
	if op.Dir == "" {
		op.Dir = p.Dir
	} else if !path.IsAbs(op.Dir) {
		return State{}, refuse(http.StatusBadRequest, "dir: want an absolute path")
	}
	env, err := sandbox.SetEnv(p.Env, op.Env)
	if err != nil {
		return State{}, refuse(http.StatusBadRequest, "%v", err)
	}
	var mounts []sandbox.Mount
	if mounts, op.Mounts, err = some(p.Mounts, op.Mounts); err != nil {
		return State{}, refuse(http.StatusBadRequest, "%v", err)
	}
	own, err := s.group.Rules(&op)
	if err != nil {
		return State{}, refuse(http.StatusBadRequest, "%v", err)
	}

	// Before the decision, so that a sandbox doesn't have a decider asked, or someone, about more at once.
	if err := s.group.take(); err != nil {
		return State{}, err
	}
	asked, d := p.Session.Decide(ctx, decide.Op{Kind: decide.KindSandbox, Child: &op})
	log := p.Log.With("op", asked.ID, "command", op.Command, "mounts", op.Mounts, "reason", d.Reason)
	if !d.Allow {
		s.group.free()
		log.Info("sandbox", "decision", "deny")
		return State{}, refuse(http.StatusForbidden, "a sandbox is not allowed: %s", d.Reason)
	}
	c := &child{id: sandbox.NewID(), command: op.Command, started: time.Now(), state: running, done: make(chan struct{})}
	cctx, stop := context.WithCancel(s.ctx)
	c.stop = stop
	if err := s.add(c); err != nil {
		stop()
		s.group.free()
		log.Info("sandbox", "decision", "deny", "error", err)
		p.Session.Done(asked, decide.Result{Error: err.Error()})
		return State{}, err
	}
	log.Info("sandbox", "decision", "allow", "id", c.id, "background", op.Background)

	run := Sandbox{Config: p.Config, Session: p.Session.Child(c.id, own), depth: p.depth + 1}
	run.ID, run.Args, run.Dir, run.Env, run.Mounts = c.id, op.Command, op.Dir, env, mounts
	run.TTY, run.Stdin, run.Stdout, run.Stderr = nil, strings.NewReader(op.Stdin), &c.stdout, &c.stderr
	run.Log = s.group.Log.With("sandbox", c.id, "parents", run.Session.Parents())
	go func() {
		defer s.wg.Done()
		run.Log.Info("sandbox start", "command", op.Command, "default", op.Default, "tcp", op.AllowTCP, "http", op.AllowHTTP, "ssh", op.AllowSSH, "mounts", op.Mounts)
		err := s.group.Run(cctx, run)
		status := sandbox.Status(err)
		s.end(c, status, cctx.Err() != nil)
		stop()
		res := decide.Result{Status: status, Duration: decide.Since(c.started)}
		if err != nil {
			res.Error = err.Error()
		}
		run.Log.Info("sandbox end", "status", status, "duration", time.Since(c.started).Round(time.Millisecond), "error", err)
		p.Session.Done(asked, res)
		close(c.done)
	}()
	if op.Background {
		return c.now(false), nil
	}
	select {
	case <-c.done:
	case <-ctx.Done():
		stop()
		<-c.done
	}
	return c.now(true), nil
}

// add counts c, which must end, if its parent runs.
func (s *Server) add(c *child) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return refuse(http.StatusServiceUnavailable, "this sandbox is ending")
	}
	s.wg.Add(1)
	s.children = append(s.children, c)
	return nil
}

// end says that c ended, gives its place back, and forgets the first ended ones over maxEnded.
func (s *Server) end(c *child, status int, stop bool) {
	c.mu.Lock()
	c.ended, c.status, c.state = time.Now(), &status, exited
	if stop {
		c.state = stopped
	}
	c.mu.Unlock()

	s.group.free()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended = append(s.ended, c); len(s.ended) > maxEnded {
		first := s.ended[0]
		s.ended = slices.Delete(s.ended, 0, 1)
		s.children = slices.DeleteFunc(s.children, func(c *child) bool { return c == first })
	}
}

func (s *Server) find(id string) (*child, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.children, func(c *child) bool { return c.id == id })
	if i < 0 {
		return nil, refuse(http.StatusNotFound, "no sandbox %.50q that this one started", id)
	}
	return s.children[i], nil
}

func (s *Server) list() []State {
	s.mu.Lock()
	defer s.mu.Unlock()
	states := []State{}
	for _, c := range s.children {
		states = append(states, c.now(false))
	}
	return states
}

// some are the mounts of all that names asks for, by their paths, with :ro for a read-only one, and their names; or all of them, for nil.
// The mounts in one come with it, as they hide what it has there, and are read-only if it is asked so.
func some(all []sandbox.Mount, names []string) ([]sandbox.Mount, []string, error) {
	asked := map[string]bool{}
	for _, name := range names {
		target, readOnly := strings.CutSuffix(name, ":ro")
		target = path.Clean(target)
		if !slices.ContainsFunc(all, func(m sandbox.Mount) bool { return m.Target == target }) {
			return nil, nil, fmt.Errorf("mount %q: not one of this sandbox's", name)
		}
		if _, ok := asked[target]; ok {
			return nil, nil, fmt.Errorf("mount %q: there already", name)
		}
		asked[target] = readOnly
	}
	mounts, given := []sandbox.Mount{}, []string{}
	for _, m := range all {
		readOnly, ok := asked[m.Target]
		if !ok {
			ok = names == nil
			for target, ro := range asked {
				if strings.HasPrefix(m.Target, target+"/") {
					ok, readOnly = true, readOnly || ro
				}
			}
		}
		if !ok {
			continue
		}
		m.ReadOnly = m.ReadOnly || readOnly
		mounts = append(mounts, m)
		if m.ReadOnly {
			given = append(given, m.Target+":ro")
		} else {
			given = append(given, m.Target)
		}
	}
	return mounts, given, nil
}
