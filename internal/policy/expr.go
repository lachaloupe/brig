package policy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"
	"github.com/lachaloupe/brig/api/decide"
	"go.yaml.in/yaml/v3"
)

// Expr is a Decider of rules as expressions, in CEL (https://cel.dev), on op, the operation as decide.Op has it in JSON:
//
//	rules:
//	  - name: reads only, on prod
//	    when: op.kind == "http" && op.host == "api.prod.example.com"
//	    allow: op.http.method in ["GET", "HEAD"]
//
// The first rule whose when is true decides, and if there is none, Next does.
// An expression that fails refuses op, as the sandbox may have made it fail.
type Expr struct {
	Next  decide.Decider
	rules []*exprRule

	mu sync.Mutex
	// next are the operations that Next allowed, and that aren't done.
	next map[string]bool
}

type exprRule struct {
	// Name is the reason of the rule's decisions.
	Name string `yaml:"name"`
	// When says whether the rule is about op.
	When string `yaml:"when"`
	// Allow says whether the rule allows op: it does if there is none.
	// It is a node to tell an empty one, which is a mistake.
	Allow yaml.Node `yaml:"allow"`
	// Inspect is how brig takes a TCP connection the rule allows: http, https, ssh, or pass; by default, https on port 443, http on port 80, and pass on others.
	Inspect string `yaml:"inspect"`
	// Local lets brig connect to a local address for what the rule allows.
	Local bool `yaml:"local"`

	when, allow cel.Program
}

// pass is Inspect's value for a connection that passes as it is.
const pass = "pass"

// exprCost bounds an expression's evaluation: the sandbox may send a large body.
const exprCost = 1_000_000

// evaluating bounds the operations whose expressions brig evaluates at once, as a large body takes many times its size.
var evaluating = make(chan struct{}, 8)

// LoadExpr reads the rules in the file at path, which next follows.
func LoadExpr(path string, next decide.Decider) (*Expr, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	e, err := parseExpr(b, next)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return e, nil
}

// newEnv is what expressions on op have.
func newEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("op", cel.DynType),
		cel.CrossTypeNumericComparisons(true),
		cel.OptionalTypes(),
		ext.Strings(),
		ext.Lists(),
		ext.Sets(),
	)
}

func parseExpr(b []byte, next decide.Decider) (*Expr, error) {
	env, err := newEnv()
	if err != nil {
		return nil, err
	}
	var f struct {
		Rules []*exprRule `yaml:"rules"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("more than one document")
	}
	for i, r := range f.Rules {
		if r == nil || r.Name == "" || r.When == "" {
			return nil, fmt.Errorf("rule %d: want a name and a when", i+1)
		}
		allow := "true"
		if !r.Allow.IsZero() {
			if allow = r.Allow.Value; r.Allow.Kind != yaml.ScalarNode || allow == "" {
				return nil, fmt.Errorf("rule %q: allow: want an expression", r.Name)
			}
		}
		switch r.Inspect {
		case "", pass, decide.InspectHTTP, decide.InspectHTTPS, decide.InspectSSH:
		default:
			return nil, fmt.Errorf("rule %q: inspect: want http, https, ssh or pass", r.Name)
		}
		if r.when, err = compile(env, r.When); err != nil {
			return nil, fmt.Errorf("rule %q: when: %w", r.Name, err)
		}
		if r.allow, err = compile(env, allow); err != nil {
			return nil, fmt.Errorf("rule %q: allow: %w", r.Name, err)
		}
	}
	return &Expr{Next: next, rules: f.Rules, next: map[string]bool{}}, nil
}

func compile(env *cel.Env, src string) (cel.Program, error) {
	ast, issues := env.Compile(src)
	if issues.Err() != nil {
		return nil, issues.Err()
	}
	if t := ast.OutputType(); t != cel.BoolType && t != cel.DynType {
		return nil, fmt.Errorf("want a bool, not a %s", t)
	}
	return env.Program(ast, cel.CostLimit(exprCost))
}

// UsesJSON reports whether a rule looks at requests' bodies, op.http.json: brig then reads them.
func (e *Expr) UsesJSON() bool {
	for _, r := range e.rules {
		if strings.Contains(r.When+r.Allow.Value, "json") {
			return true
		}
	}
	return false
}

// UsesSSH reports whether a rule has brig inspect SSH.
func (e *Expr) UsesSSH() bool {
	for _, r := range e.rules {
		if r.Inspect == decide.InspectSSH {
			return true
		}
	}
	return false
}

// Decide decides on op by the first rule whose when is true, or else by Next.
func (e *Expr) Decide(ctx context.Context, op decide.Op) (decide.Decision, error) {
	if d, err := e.decide(ctx, op); d != nil || err != nil {
		return *cmp.Or(d, &decide.Decision{}), err
	}
	d, err := e.Next.Decide(ctx, op)
	if err == nil && d.Allow {
		e.mu.Lock()
		e.next[op.ID] = true
		e.mu.Unlock()
	}
	return d, err
}

// decide is the decision of the rules, or nil if none is about op.
func (e *Expr) decide(ctx context.Context, op decide.Op) (*decide.Decision, error) {
	select {
	case evaluating <- struct{}{}:
		defer func() { <-evaluating }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	v, err := opValue(op)
	if err != nil {
		return nil, err
	}
	for _, r := range e.rules {
		about, err := eval(r.when, v)
		if err != nil {
			return &decide.Decision{Reason: r.Name + ": when: " + err.Error()}, nil
		}
		if !about {
			continue
		}
		allow, err := eval(r.allow, v)
		if err != nil {
			return &decide.Decision{Reason: r.Name + ": allow: " + err.Error()}, nil
		}
		if !allow {
			return &decide.Decision{Reason: r.Name}, nil
		}
		return &decide.Decision{Allow: true, Reason: r.Name, Local: r.Local, Inspect: r.inspect(op)}, nil
	}
	return nil, nil
}

// inspect is how brig inspects op, if it is a connection.
func (r *exprRule) inspect(op decide.Op) string {
	switch {
	case op.Kind != decide.KindTCP || r.Inspect == pass:
		return ""
	case r.Inspect == "":
		return inspectByDefault[op.Port]
	}
	return r.Inspect
}

// Done tells Next what came of op, if it allowed it.
func (e *Expr) Done(op decide.Op, r decide.Result) {
	e.mu.Lock()
	next := e.next[op.ID]
	delete(e.next, op.ID)
	e.mu.Unlock()
	if next {
		e.Next.Done(op, r)
	}
}

func eval(p cel.Program, op any) (bool, error) {
	v, _, err := p.Eval(map[string]any{"op": op})
	if err != nil {
		return false, err
	}
	b, ok := v.Value().(bool)
	if !ok {
		return false, errors.New("not a bool")
	}
	return b, nil
}

// opValue is op as JSON has it, with whole numbers as integers.
// A body that brig can't give is an error that an expression fails on when it looks at it, rather than a field op doesn't have.
func opValue(op decide.Op) (any, error) {
	b, err := json.Marshal(op)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	numbers(v)
	if op.HTTP != nil && op.HTTP.JSONError != "" {
		v["http"].(map[string]any)["json"] = types.NewErr("op.http.json: %s", op.HTTP.JSONError)
	}
	return v, nil
}

func numbers(v any) any {
	switch v := v.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i
		}
		f, _ := v.Float64()
		return f
	case map[string]any:
		for k, e := range v {
			v[k] = numbers(e)
		}
	case []any:
		for i, e := range v {
			v[i] = numbers(e)
		}
	}
	return v
}
