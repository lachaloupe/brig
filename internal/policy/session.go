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
	next    atomic.Uint64
}

// NewSession asks d for the sandbox whose ID is sandbox.
func NewSession(d decide.Decider, sandbox string) *Session {
	return &Session{decider: d, sandbox: sandbox}
}

// Decide decides on op, which it returns with its IDs.
func (s *Session) Decide(ctx context.Context, op decide.Op) (decide.Op, decide.Decision) {
	op.Sandbox = s.sandbox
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
