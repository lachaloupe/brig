// Package child runs the sandboxes that a sandbox starts, which may do no more than it.
package child

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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
	// Depth is how many sandboxes started the next one, up to it.
	Depth int
}

// Profile is a sandbox of a profile's, which an action starts, with the profile's rights, not its parent's.
type Profile struct {
	Name string
	// Args come after the profile's command.
	Args           []string
	ID             string
	Depth          int
	Stdout, Stderr io.Writer
}

// Slots are how many sandboxes may run at once.
type Slots struct {
	Max int

	mu    sync.Mutex
	taken int
}

func (s *Slots) take() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken >= s.Max {
		return refuse(http.StatusTooManyRequests, "%d sandboxes run already, the most at once", s.Max)
	}
	s.taken++
	return nil
}

func (s *Slots) free() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.taken--
}

// Group is the sandboxes that brig run's own sandbox starts, and those they do.
type Group struct {
	// Children are the slots of those that may do no more than their parent, and Profiles those of profiles'.
	Children, Profiles *Slots
	// Run runs a sandbox until it ends.
	Run func(ctx context.Context, s Sandbox) error
	// Rules parses a sandbox's own rules.
	Rules func(op *decide.ChildOp) (*policy.Policy, error)
	// Log is that of them all.
	Log *slog.Logger
	// RunProfile runs a profile's sandbox until it ends.
	RunProfile func(ctx context.Context, p Profile) error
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
	id string
	// profile is its profile's name, if it has one.
	profile string
	command []string
	// slots are those it takes one of.
	slots   *Slots
	started time.Time
	stop    context.CancelFunc
	// done closes once it ended.
	done           chan struct{}
	stdout, stderr output

	mu     sync.Mutex
	ended  time.Time
	state  string
	status *int
	// err is what Run returned.
	err error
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
	Profile string   `json:"profile,omitempty"`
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
	st := State{ID: c.id, Profile: c.profile, Command: c.command, State: c.state, ExitStatus: c.status, Started: c.started, Duration: end.Sub(c.started).Milliseconds()}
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
	if err := s.group.Children.take(); err != nil {
		return State{}, err
	}
	asked, d := p.Session.Decide(ctx, decide.Op{Kind: decide.KindSandbox, Child: &op})
	log := p.Log.With("op", asked.ID, "command", op.Command, "mounts", op.Mounts, "reason", d.Reason)
	if !d.Allow {
		s.group.Children.free()
		log.Info("sandbox", "decision", "deny")
		return State{}, refuse(http.StatusForbidden, "a sandbox is not allowed: %s", d.Reason)
	}
	c := &child{id: sandbox.NewID(), command: op.Command, slots: s.group.Children}
	run := Sandbox{Config: p.Config, Session: p.Session.Child(c.id, own), Depth: p.Depth + 1}
	run.ID, run.Args, run.Dir, run.Env, run.Mounts = c.id, op.Command, op.Dir, env, mounts
	run.TTY, run.Stdin, run.Stdout, run.Stderr = nil, strings.NewReader(op.Stdin), &c.stdout, &c.stderr
	run.Log = s.group.Log.With("sandbox", c.id, "parents", run.Session.Parents())
	st, err := s.launch(ctx, c, op.Background, func(ctx context.Context) error {
		log.Info("sandbox", "decision", "allow", "id", c.id, "background", op.Background)
		run.Log.Info("sandbox start", "command", op.Command, "default", op.Default, "tcp", op.AllowTCP, "http", op.AllowHTTP, "ssh", op.AllowSSH, "mounts", op.Mounts)
		err := s.group.Run(ctx, run)
		res := decide.Result{Status: sandbox.Status(err), Duration: decide.Since(c.started)}
		if err != nil {
			res.Error = err.Error()
		}
		run.Log.Info("sandbox end", "status", res.Status, "duration", time.Since(c.started).Round(time.Millisecond), "error", err)
		p.Session.Done(asked, res)
		return err
	})
	if err != nil {
		log.Info("sandbox", "decision", "deny", "error", err)
		p.Session.Done(asked, decide.Result{Error: err.Error()})
	}
	return st, err
}

// StartProfile starts a sandbox of the profile name, with args, for an action, and waits for it to end, unless in the background: one that ctx ends before is stopped.
func (s *Server) StartProfile(ctx context.Context, name string, args []string, background bool) (*action.Result, error) {
	if s.parent.Depth >= maxDepth {
		return nil, refuse(http.StatusForbidden, "%d sandboxes started one another up to this one, the most", maxDepth)
	}
	c := &child{id: sandbox.NewID(), profile: name, command: args, slots: s.group.Profiles}
	if err := c.slots.take(); err != nil {
		return nil, err
	}
	log := s.parent.Log.With("profile", name, "id", c.id)
	st, err := s.launch(ctx, c, background, func(ctx context.Context) error {
		log.Info("sandbox", "background", background)
		err := s.group.RunProfile(ctx, Profile{Name: name, Args: args, ID: c.id, Depth: s.parent.Depth + 1, Stdout: &c.stdout, Stderr: &c.stderr})
		if !ended(err) && ctx.Err() == nil {
			log.Error("sandbox", "error", err)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if background {
		return &action.Result{OK: true, Sandbox: c.id}, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !ended(c.err) && st.State != stopped {
		return nil, c.err
	}
	return &action.Result{OK: *st.ExitStatus == 0, ExitStatus: st.ExitStatus, Stdout: st.Stdout, Stderr: st.Stderr, Truncated: st.Truncated}, nil
}

// ended says that err is that of a sandbox whose command ended, by itself.
func ended(err error) bool {
	_, exit := errors.AsType[*sandbox.ExitError](err)
	return err == nil || exit
}

// launch has run run c, which has its slot, until c's stop or the parent's end, and waits for it to end, unless in the background: if ctx ends before, it stops it.
// It returns an error if c can't start.
func (s *Server) launch(ctx context.Context, c *child, background bool, run func(context.Context) error) (State, error) {
	c.started, c.state, c.done = time.Now(), running, make(chan struct{})
	cctx, stop := context.WithCancel(s.ctx)
	c.stop = stop
	if err := s.add(c); err != nil {
		stop()
		c.slots.free()
		return State{}, err
	}
	go func() {
		defer s.wg.Done()
		defer close(c.done)
		err := run(cctx)
		s.end(c, err, cctx.Err() != nil)
		stop()
	}()
	if background {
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

// end says that c ended, gives its slot back, and forgets the first ended ones over maxEnded.
func (s *Server) end(c *child, err error, stop bool) {
	status := sandbox.Status(err)
	c.mu.Lock()
	c.ended, c.status, c.state, c.err = time.Now(), &status, exited, err
	if stop {
		c.state = stopped
	}
	c.mu.Unlock()

	c.slots.free()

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
