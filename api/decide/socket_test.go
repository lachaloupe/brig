package decide

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

type allowAll chan Result

func (allowAll) Decide(context.Context, Op) (Decision, error) { return Decision{Allow: true}, nil }
func (a allowAll) Done(_ Op, r Result)                        { a <- r }

func TestServe(t *testing.T) {
	c, conn := net.Pipe()
	d := make(allowAll, 10)
	served := make(chan error, 1)
	go func() { served <- Serve(conn, d) }()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	in, out := json.NewDecoder(c), json.NewEncoder(c)
	ask := func(m Message) Answer {
		t.Helper()
		if err := out.Encode(m); err != nil {
			t.Fatal(err)
		}
		var a Answer
		if err := in.Decode(&a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	if a := ask(Message{Version: Version, Type: TypeDecide, Op: Op{ID: "1"}}); a.ID != "1" || !a.Decision.Allow {
		t.Errorf("got %+v", a)
	}
	if a := ask(Message{Version: Version + 1, Type: TypeDecide, Op: Op{ID: "2"}}); a.Decision.Allow || !strings.Contains(a.Decision.Reason, "version") {
		t.Errorf("another version: %+v", a)
	}
	// Neither a result for an op it doesn't know, nor another type, matters.
	for _, m := range []Message{{Type: TypeDone, Op: Op{ID: "2"}, Result: &Result{}}, {Type: "other"}, {Type: TypeDone, Op: Op{ID: "1"}}} {
		if err := out.Encode(m); err != nil {
			t.Fatal(err)
		}
	}
	c.Close()
	if err := <-served; err != nil {
		t.Errorf("ended with %v", err)
	}
	// What was allowed and isn't done when brig goes is done.
	if len(d) != 1 {
		t.Fatalf("%d done", len(d))
	}
	if r := <-d; r.Error != "connection lost" {
		t.Errorf("done: %+v", r)
	}
}

func TestServeBadMessage(t *testing.T) {
	c, conn := net.Pipe()
	defer c.Close()
	go c.Write([]byte("no\n"))
	if err := Serve(conn, make(allowAll)); err == nil {
		t.Error("no error")
	}
}
