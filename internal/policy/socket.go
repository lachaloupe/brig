package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/lachaloupe/brig/api/decide"
)

// sendTimeout is how long brig waits to reach the decider's process, which reads as brig writes.
const sendTimeout = 10 * time.Second

// Socket is a Decider that asks another process, with decide.Message and decide.Answer, on a Unix socket it listens on.
// It connects when it first needs to, and again if the connection breaks.
type Socket struct {
	path    string
	timeout time.Duration
	// writing is taken to connect and to write.
	writing chan struct{}

	// mu isn't held while writing, for read to go on: the decider may wait for brig to read before it reads itself.
	mu      sync.Mutex
	conn    net.Conn
	closed  bool
	pending map[string]chan decide.Decision
}

// NewSocket asks the process that listens at path, and waits timeout at most for each decision.
func NewSocket(path string, timeout time.Duration) *Socket {
	return &Socket{path: path, timeout: timeout, writing: make(chan struct{}, 1), pending: map[string]chan decide.Decision{}}
}

// Decide asks about op.
func (s *Socket) Decide(ctx context.Context, op decide.Op) (decide.Decision, error) {
	answer := make(chan decide.Decision, 1)
	ctx, cancel := context.WithTimeoutCause(ctx, s.timeout, fmt.Errorf("no decision in %s", s.timeout))
	defer cancel()
	if err := s.send(ctx, decide.Message{Type: decide.TypeDecide, Op: op}, answer); err != nil {
		return decide.Decision{}, err
	}
	select {
	case d, ok := <-answer:
		if !ok {
			return decide.Decision{}, errLost
		}
		return d, nil
	case <-ctx.Done():
	}
	err := context.Cause(ctx)
	s.mu.Lock()
	delete(s.pending, op.ID)
	s.mu.Unlock()
	// It may have allowed op, or be about to.
	s.Done(op, decide.Result{Error: err.Error()})
	return decide.Decision{}, err
}

// Done says what came of op, unless the connection broke: a new one's decider wouldn't know op.
func (s *Socket) Done(op decide.Op, r decide.Result) {
	s.send(context.Background(), decide.Message{Type: decide.TypeDone, Op: op, Result: &r}, nil)
}

// send writes m.
// The answer to a message of type decide comes on answer, which is closed if the connection breaks before.
func (s *Socket) send(ctx context.Context, m decide.Message, answer chan decide.Decision) error {
	m.Version = decide.Version
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	select {
	case s.writing <- struct{}{}:
		defer func() { <-s.writing }()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	conn, err := s.connect(m, answer)
	if op, ok := errors.AsType[*net.OpError](err); ok {
		// Without the socket's path: the sandbox is told why.
		return op.Err
	}
	if err != nil {
		return err
	}
	conn.SetWriteDeadline(time.Now().Add(sendTimeout))
	if _, err := conn.Write(append(b, '\n')); err != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.pending, m.Op.ID)
		s.drop(conn)
		return errLost
	}
	return nil
}

var errLost = errors.New("connection lost")

// connect is the connection to send m on, a new one if there is none and m wants an answer, which read then delivers.
func (s *Socket) connect(m decide.Message, answer chan decide.Decision) (net.Conn, error) {
	s.mu.Lock()
	conn, closed := s.conn, s.closed
	s.mu.Unlock()
	if closed || conn == nil && answer == nil {
		return nil, errLost
	}
	isNew := conn == nil
	if isNew {
		var err error
		if conn, err = net.DialTimeout("unix", s.path, sendTimeout); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !isNew && s.conn != conn {
		conn.Close()
		return nil, errLost
	}
	if isNew {
		s.conn = conn
		go s.read(conn)
	}
	if answer != nil {
		s.pending[m.Op.ID] = answer
	}
	return conn, nil
}

// read delivers the answers on conn, until it breaks, or has something else.
func (s *Socket) read(conn net.Conn) {
	in := json.NewDecoder(conn)
	for {
		var a decide.Answer
		err := in.Decode(&a)
		s.mu.Lock()
		if err != nil {
			s.drop(conn)
			s.mu.Unlock()
			return
		}
		if answer, ok := s.pending[a.ID]; ok {
			delete(s.pending, a.ID)
			answer <- a.Decision
		}
		s.mu.Unlock()
	}
}

// drop closes conn, and what waits for an answer on it.
// The caller has s.mu.
func (s *Socket) drop(conn net.Conn) {
	conn.Close()
	if s.conn != conn {
		return
	}
	s.conn = nil
	for id, answer := range s.pending {
		delete(s.pending, id)
		close(answer)
	}
}

// Close closes the connection, for good.
func (s *Socket) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.conn != nil {
		s.drop(s.conn)
	}
}
