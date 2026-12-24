package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// slow is a plugin whose Classify waits until brig gives up on it.
type slow struct{ started chan bool }

func (slow) Info() Info { return Info{Name: "slow"} }

func (s slow) Classify(ctx context.Context, c *Classify) (*Classification, error) {
	if c.Host == "" {
		return nil, nil
	}
	s.started <- true
	<-ctx.Done()
	return nil, ctx.Err()
}

func (slow) Sign(context.Context, *Sign) (*Signature, error) { return nil, errors.New("it doesn't") }

func TestServe(t *testing.T) {
	h := slow{make(chan bool)}
	in, calls := io.Pipe()
	answers, out := io.Pipe()
	served := make(chan error, 1)
	go func() { served <- Serve(h, in, out) }()
	replies := json.NewDecoder(answers)
	next := func() (r Reply) {
		t.Helper()
		if err := replies.Decode(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, c := range []struct{ call, result, err string }{
		{`{"id":1,"method":"hello","params":{"version":1}}`, `{"version":1,"name":"slow","hosts":null}`, ""},
		{`{"id":1,"method":"classify","params":{}}`, `null`, ""},
		{`{"id":1,"method":"classify"}`, ``, "unexpected end"},
		{`{"id":1,"method":"sign","params":{}}`, ``, "it doesn't"},
		{`{"id":1,"method":"sign","params":1}`, ``, "cannot unmarshal"},
		{`{"id":1,"method":"other"}`, ``, "unknown method"},
	} {
		io.WriteString(calls, c.call)
		if r := next(); r.ID != 1 || string(r.Result) != c.result || !strings.Contains(r.Error, c.err) || (r.Error == "") != (c.err == "") {
			t.Errorf("%s: %s, %q", c.call, r.Result, r.Error)
		}
	}

	// Another call is served, and its cancellation heard, while one waits.
	io.WriteString(calls, `{"id":2,"method":"classify","params":{"host":"a"}}`)
	<-h.started
	io.WriteString(calls, `{"id":3,"method":"cancel"}{"id":4,"method":"hello"}`)
	if r := next(); r.ID != 4 {
		t.Errorf("got %+v", r)
	}
	io.WriteString(calls, `{"id":2,"method":"cancel"}`)
	if r := next(); r.ID != 2 || r.Error != "context canceled" {
		t.Errorf("canceled: %+v", r)
	}

	io.WriteString(calls, "no")
	if err := <-served; err == nil {
		t.Error("a bad call: no error")
	}
}
