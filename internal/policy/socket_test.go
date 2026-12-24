package policy

import (
	"bufio"
	"context"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lachaloupe/brig/api/decide"
)

// listen has serve take each connection to a new Unix socket, whose path it returns.
func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "decider.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	return path
}

func newSocket(t *testing.T, path string, timeout time.Duration) *Session {
	s := NewSocket(path, timeout)
	t.Cleanup(s.Close)
	return NewSession(s, "box")
}

type done struct {
	op decide.Op
	decide.Result
}

// byHost allows the hosts named allowed.test, and slow.test once released.
type byHost struct {
	release chan struct{}
	done    chan done
}

func (b byHost) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	switch op.Host {
	case "slow.test":
		<-b.release
	case "broken.test":
		return decide.Decision{Allow: true}, io.ErrUnexpectedEOF
	case "denied.test":
		return decide.Decision{Reason: "because"}, nil
	}
	return decide.Decision{Allow: true, Reason: op.Host, Local: true}, nil
}

func (b byHost) Done(op decide.Op, r decide.Result) { b.done <- done{op, r} }

func TestSocket(t *testing.T) {
	d := byHost{make(chan struct{}), make(chan done, 10)}
	s := newSocket(t, listen(t, func(c net.Conn) { decide.Serve(c, d) }), 10*time.Second)

	slow := make(chan decide.Decision)
	go func() {
		_, d := s.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, Host: "slow.test"})
		slow <- d
	}()
	// A slow decision doesn't hold up the others.
	op, got := s.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, Host: "allowed.test", Port: 443})
	if want := (decide.Decision{Allow: true, Reason: "allowed.test", Local: true}); got != want {
		t.Errorf("allowed: %+v", got)
	}
	if _, got := s.Decide(t.Context(), decide.Op{Host: "denied.test"}); got != (decide.Decision{Reason: "because"}) {
		t.Errorf("denied: %+v", got)
	}
	if _, got := s.Decide(t.Context(), decide.Op{Host: "broken.test"}); got != (decide.Decision{Reason: "unexpected EOF"}) {
		t.Errorf("a decider's error: %+v", got)
	}
	close(d.release)
	if got := <-slow; !got.Allow || got.Reason != "slow.test" {
		t.Errorf("slow: %+v", got)
	}
	s.Done(op, decide.Result{Sent: 1, Received: 2})
	if got := <-d.done; !reflect.DeepEqual(got.op, op) || got.Received != 2 {
		t.Errorf("done: %+v", got)
	}
}

// TestSocketGivesUp checks that the decider hears that an op it allows too late isn't carried out.
func TestSocketGivesUp(t *testing.T) {
	d := byHost{make(chan struct{}), make(chan done, 10)}
	s := newSocket(t, listen(t, func(c net.Conn) { decide.Serve(c, d) }), 50*time.Millisecond)
	if _, got := s.Decide(t.Context(), decide.Op{Host: "slow.test"}); got.Allow || got.Reason != "decider: no decision in 50ms" {
		t.Errorf("too late: %+v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, got := s.Decide(ctx, decide.Op{Host: "slow.test"}); got.Allow {
		t.Errorf("canceled: %+v", got)
	}
	select {
	case got := <-d.done:
		t.Errorf("done before it is decided: %+v", got)
	default:
	}
	close(d.release)
	for range 2 {
		if got := <-d.done; got.Error == "" {
			t.Errorf("done: %+v", got)
		}
	}
}

func TestSocketFails(t *testing.T) {
	for what, path := range map[string]string{
		"nobody listens": filepath.Join(t.TempDir(), "none"),
		"no answer":      listen(t, func(net.Conn) {}),
		"not JSON":       listen(t, func(c net.Conn) { io.WriteString(c, "no\n"); io.Copy(io.Discard, c) }),
		"another's answer": listen(t, func(c net.Conn) {
			io.WriteString(c, `{"id":"other","decision":{"allow":true}}`)
			io.Copy(io.Discard, c)
		}),
	} {
		s := newSocket(t, path, 200*time.Millisecond)
		if _, d := s.Decide(t.Context(), decide.Op{Host: "a.test"}); d.Allow || !strings.HasPrefix(d.Reason, "decider: ") || strings.Contains(d.Reason, path) {
			t.Errorf("%s: %+v", what, d)
		}
	}
}

// TestSocketLoad checks that brig and a decider that both have much to write don't wait for each other.
func TestSocketLoad(t *testing.T) {
	s := newSocket(t, listen(t, func(c net.Conn) { decide.Serve(c, byHost{done: make(chan done, 1000)}) }), time.Minute)
	long := strings.Repeat("x", 100<<10)
	var asking sync.WaitGroup
	for range 200 {
		asking.Go(func() {
			// The decision's reason is as long.
			if _, d := s.Decide(t.Context(), decide.Op{Host: long}); !d.Allow {
				t.Errorf("refused: %.50s", d.Reason)
			}
		})
	}
	asking.Wait()
}

func TestSocketClosed(t *testing.T) {
	s := NewSocket(listen(t, func(c net.Conn) { decide.Serve(c, byHost{done: make(chan done, 1)}) }), time.Second)
	s.Close()
	if d, err := s.Decide(t.Context(), decide.Op{ID: "1", Host: "allowed.test"}); err == nil {
		t.Errorf("%+v", d)
	}
}

func TestSocketReconnects(t *testing.T) {
	// Each connection takes one op.
	path := listen(t, func(c net.Conn) {
		line, _ := bufio.NewReader(c).ReadString('\n')
		r, w := net.Pipe()
		go io.WriteString(w, line)
		go func() { bufio.NewReader(w).WriteTo(c) }()
		go decide.Serve(r, byHost{done: make(chan done, 10)})
		time.Sleep(50 * time.Millisecond)
	})
	s := newSocket(t, path, 10*time.Second)
	for i := range 2 {
		if _, d := s.Decide(t.Context(), decide.Op{Host: "allowed.test"}); !d.Allow {
			t.Errorf("%d: %+v", i, d)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
