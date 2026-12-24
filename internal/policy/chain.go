package policy

import (
	"context"

	"github.com/lachaloupe/brig/api/decide"
)

// chain decides for a sandbox that another started: it does only what its own rules, if it has any, and its parent's Decider both allow.
type chain struct {
	own    *Policy
	parent decide.Decider
}

func (c *chain) Decide(ctx context.Context, op decide.Op) (decide.Decision, error) {
	if c.own == nil {
		return c.parent.Decide(ctx, op)
	}
	own := c.decideOwn(op)
	if !own.Allow {
		return decide.Decision{Reason: "its own rules: " + own.Reason}, nil
	}
	d, err := c.parent.Decide(ctx, op)
	if err != nil || !d.Allow {
		return d, err
	}
	// brig takes a connection as the parent's Decider says: one that brig inspected only for the child would get the credentials that brig adds to requests.
	// The child's rules on its requests wouldn't hold then, unless there is none, as when it is the default that inspects it.
	if own.Inspect != "" && own.Inspect != d.Inspect && own.Reason != "default" {
		reason := "its own rules inspect it as " + own.Inspect + ", unlike those of the sandbox that started it"
		c.parent.Done(op, decide.Result{Error: reason})
		return decide.Decision{Reason: reason}, nil
	}
	d.Local = d.Local && own.Local
	return d, nil
}

// decideOwn is the decision of the child's own rules.
func (c *chain) decideOwn(op decide.Op) decide.Decision {
	switch op.Kind {
	case decide.KindAction, decide.KindSandbox:
		return c.own.byDefault()
	case decide.KindHTTP, decide.KindSSH:
		// On a connection that they let through as it is, they allow everything.
		if d := c.own.connect(op.Host, op.Port); d.Allow && d.Inspect == "" {
			return d
		}
	}
	d, err := c.own.Decide(context.Background(), op)
	if err != nil {
		return decide.Decision{Reason: err.Error()}
	}
	return d
}

// Done tells the parent's Decider: the child's own rules have no state.
func (c *chain) Done(op decide.Op, r decide.Result) {
	c.parent.Done(op, r)
}
