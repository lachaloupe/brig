package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	"github.com/lachaloupe/brig/api/decide"
	"go.yaml.in/yaml/v3"
)

// Grants is a Decider that allows an action only by a grant, and if Next allows it too; on other operations, Next decides alone.
//
// It reads its file again when that changes; while it can't, it refuses every action.
type Grants struct {
	Next decide.Decider
	path string

	mu sync.Mutex
	// read is what the file had, which grants, or err, come from.
	read   []byte
	grants []*grant
	err    error
	// used are what grants had of their time and calls, by name, those no longer in the file too.
	used map[string]*usage
}

type grant struct {
	Name string `yaml:"name"`
	// Actions are the names of actions, as patterns of path.Match.
	Actions []string `yaml:"actions"`
	// Args are the values arguments may have: one, or a list.
	Args map[string]any `yaml:"args"`
	// When is an expression on op that must be true.
	When string `yaml:"when"`
	// For is how long the grant lasts, since brig first read it.
	For *time.Duration `yaml:"for"`
	// Until is when it ends.
	Until time.Time `yaml:"until"`
	// Times is how many calls it allows.
	Times *int `yaml:"times"`

	args map[string][]any
	when cel.Program
}

type usage struct {
	since time.Time
	calls int
}

// errGrants has none of the file, nor its path: the sandbox is told why.
var errGrants = errors.New("brig can't read the grants")

// LoadGrants reads the grants in the file at path, which next follows.
func LoadGrants(path string, next decide.Decider) (*Grants, error) {
	g := &Grants{Next: next, path: path, used: map[string]*usage{}}
	return g, g.load()
}

// load reads the file, and what it has if that changed.
func (g *Grants) load() error {
	b, err := os.ReadFile(g.path)
	if err != nil {
		g.read, g.grants, g.err = nil, nil, err
		return err
	}
	if g.read != nil && bytes.Equal(b, g.read) {
		return g.err
	}
	g.read = b
	if g.grants, err = parseGrants(b); err != nil {
		err = fmt.Errorf("%s: %w", g.path, err)
	}
	g.err = err
	for _, gr := range g.grants {
		if g.used[gr.Name] == nil {
			g.used[gr.Name] = &usage{since: time.Now()}
		}
	}
	return err
}

func parseGrants(b []byte) ([]*grant, error) {
	env, err := newEnv()
	if err != nil {
		return nil, err
	}
	var f struct {
		Grants []*grant `yaml:"grants"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("more than one document")
	}
	names := map[string]bool{}
	for i, gr := range f.Grants {
		if gr == nil || gr.Name == "" || len(gr.Actions) == 0 {
			return nil, fmt.Errorf("grant %d: want a name and actions", i+1)
		}
		if names[gr.Name] {
			return nil, fmt.Errorf("grant %q: another has its name", gr.Name)
		}
		names[gr.Name] = true
		if err := gr.check(env); err != nil {
			return nil, fmt.Errorf("grant %q: %w", gr.Name, err)
		}
	}
	return f.Grants, nil
}

func (gr *grant) check(env *cel.Env) error {
	for _, a := range gr.Actions {
		if _, err := path.Match(a, ""); err != nil {
			return fmt.Errorf("%q: %w", a, err)
		}
	}
	if gr.For != nil && *gr.For < 0 || gr.Times != nil && *gr.Times < 0 {
		return errors.New("for and times can't be negative")
	}
	gr.args = map[string][]any{}
	for name, v := range gr.Args {
		// The values as JSON has them, as arguments are.
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("args: %s: %w", name, err)
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		values, ok := v.([]any)
		if !ok {
			values = []any{v}
		}
		for _, v := range values {
			switch v.(type) {
			case string, float64, bool:
			default:
				return fmt.Errorf("args: %s: want a string, a number or a boolean, or a list of them", name)
			}
		}
		gr.args[name] = values
	}
	if gr.When != "" {
		var err error
		if gr.when, err = compile(env, gr.When); err != nil {
			return fmt.Errorf("when: %w", err)
		}
	}
	return nil
}

func (gr *grant) names(action string) bool {
	return slices.ContainsFunc(gr.Actions, func(p string) bool {
		ok, _ := path.Match(p, action)
		return ok
	})
}

// allows reports whether gr allows op's call, whatever its time and calls.
func (gr *grant) allows(op decide.Op) (bool, error) {
	if !gr.names(op.Action.Name) {
		return false, nil
	}
	for name, values := range gr.args {
		items, ok := op.Action.Args[name].([]any)
		if !ok {
			items = []any{op.Action.Args[name]}
		}
		if len(items) == 0 || slices.ContainsFunc(items, func(v any) bool { return !slices.Contains(values, v) }) {
			return false, nil
		}
	}
	if gr.when == nil {
		return true, nil
	}
	v, err := opValue(op)
	if err != nil {
		return false, err
	}
	return eval(gr.when, v)
}

// over is why gr is over, or empty if it isn't.
func (gr *grant) over(u *usage) string {
	switch now := time.Now(); {
	case !gr.Until.IsZero() && !now.Before(gr.Until), gr.For != nil && now.Sub(u.since) >= *gr.For:
		return "ended"
	case gr.Times != nil && u.calls >= *gr.Times:
		return "used up"
	}
	return ""
}

// Granted reports whether a grant that isn't over names the action.
func (g *Grants) Granted(action string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.load() == nil && slices.ContainsFunc(g.grants, func(gr *grant) bool {
		return gr.names(action) && gr.over(g.used[gr.Name]) == ""
	})
}

// Decide decides on an action by the first grant that allows it, which it counts, then by Next.
func (g *Grants) Decide(ctx context.Context, op decide.Op) (decide.Decision, error) {
	if op.Kind != decide.KindAction {
		return g.Next.Decide(ctx, op)
	}
	u, reason, err := g.take(op)
	if err != nil || u == nil {
		return decide.Decision{Reason: reason}, err
	}
	d, err := g.Next.Decide(ctx, op)
	if err != nil || !d.Allow {
		g.mu.Lock()
		u.calls--
		g.mu.Unlock()
	}
	d.Reason = reason + ", " + d.Reason
	return d, err
}

// take counts op's call in the usage of the grant that allows it, if one does, and says which, or why none does.
func (g *Grants) take(op decide.Op) (u *usage, reason string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.load() != nil {
		return nil, "", errGrants
	}
	reason = "no grant"
	for _, gr := range g.grants {
		ok, err := gr.allows(op)
		if err != nil {
			reason = fmt.Sprintf("grant %s: %v", gr.Name, err)
		}
		if err != nil || !ok {
			continue
		}
		u := g.used[gr.Name]
		if why := gr.over(u); why != "" {
			reason = "grant " + gr.Name + " " + why
			continue
		}
		u.calls++
		return u, "grant " + gr.Name, nil
	}
	return nil, reason, nil
}

// Done tells Next what came of op.
func (g *Grants) Done(op decide.Op, r decide.Result) {
	g.Next.Done(op, r)
}
