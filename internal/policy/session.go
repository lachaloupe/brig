package policy

import (
	"context"
	"strconv"
	"sync/atomic"

	"github.com/lachaloupe/brig/api/decide"
)

// Session asks a sandbox's Decider: it gives each operation its ID and the sandbox's, and refuses an operation the Decider fails to decide on.
type Session struct {
	decider decide.Decider
	sandbox string
	parents []string
	// next is the last operation's ID, of this sandbox's or of those it started.
	next *atomic.Uint64
}

// NewSession asks d for the sandbox whose ID is sandbox.
func NewSession(d decide.Decider, sandbox string) *Session {
	return &Session{decider: d, sandbox: sandbox, next: &atomic.Uint64{}}
}

// Child is the session of a sandbox that s's starts, which may do only what s's may, and what its own rules, if there are any, allow.
func (s *Session) Child(sandbox string, own *Policy) *Session {
	return &Session{decider: &chain{own, s.decider}, sandbox: sandbox, parents: append([]string{s.sandbox}, s.parents...), next: s.next}
}

// Parents are the IDs of the sandboxes that started the sandbox, the one that did first.
func (s *Session) Parents() []string { return s.parents }

// Decide decides on op, which it returns with its IDs.
func (s *Session) Decide(ctx context.Context, op decide.Op) (decide.Op, decide.Decision) {
	op.Sandbox, op.Parents = s.sandbox, s.parents
	op.ID = strconv.FormatUint(s.next.Add(1), 10)
	d, err := s.decider.Decide(ctx, op)
	if err != nil {
		return op, decide.Decision{Reason: "decider: " + err.Error()}
	}
	return op, d
}

// Done tells the Decider what came of op.
func (s *Session) Done(op decide.Op, r decide.Result) {
	s.decider.Done(op, r)
}
