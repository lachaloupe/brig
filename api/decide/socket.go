package decide

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// Version is the version of the protocol of Message and Answer.
const Version = 1

// Message is what brig sends a decider that listens on a Unix socket: JSON, one message per line.
//
//	brig    → {"version":1,"type":"decide","op":{...}}
//	decider → {"id":"...","decision":{...}}          (an Answer)
//	brig    → {"version":1,"type":"done","op":{...},"result":{...}}
//
// brig asks about several operations at once: the decider may answer in any order.
// brig refuses an operation that it gets no answer to in time, and says it is done, with an error, as the decider may have allowed it.
// It says of each operation the decider allows that it is done, unless the connection breaks first.
type Message struct {
	// Version is Version: a decider should refuse the operations of one it doesn't know.
	Version int `json:"version"`
	// Type is decide or done.
	Type   string  `json:"type"`
	Op     Op      `json:"op"`
	Result *Result `json:"result,omitempty"`
}

// Types of messages.
const (
	TypeDecide = "decide"
	TypeDone   = "done"
)

// Answer is a decider's answer to a Message of type decide.
type Answer struct {
	// ID is the op's.
	ID       string   `json:"id"`
	Decision Decision `json:"decision"`
}

// Serve has d answer the messages on conn, a connection of brig's, until it ends.
// It calls Done for each op that d allows, after Decide returns, and only then: with an error if the connection ends first, whatever came of op.
func Serve(conn net.Conn, d Decider) error {
	ctx, cancel := context.WithCancel(context.Background())
	var deciding sync.WaitGroup
	defer deciding.Wait()
	defer cancel()

	var mu sync.Mutex
	out := json.NewEncoder(conn)
	// What brig says of the ops that are decided on, or allowed and not done.
	done := map[string]chan Result{}

	in := json.NewDecoder(conn)
	for {
		var m Message
		if err := in.Decode(&m); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		id := m.Op.ID
		switch {
		case m.Type == TypeDone && m.Result != nil:
			mu.Lock()
			if ch := done[id]; ch != nil {
				ch <- *m.Result
				delete(done, id)
			}
			mu.Unlock()
		case m.Type == TypeDecide:
			result := make(chan Result, 1)
			mu.Lock()
			done[id] = result
			mu.Unlock()
			deciding.Go(func() {
				a := Answer{ID: id, Decision: Decision{Reason: fmt.Sprintf("the decider knows version %d of the protocol, not %d", Version, m.Version)}}
				if m.Version == Version {
					var err error
					if a.Decision, err = d.Decide(ctx, m.Op); err != nil {
						a.Decision = Decision{Reason: err.Error()}
					}
				}
				mu.Lock()
				if !a.Decision.Allow {
					delete(done, id)
				}
				err := out.Encode(a)
				mu.Unlock()
				if err != nil {
					conn.Close()
				}
				if !a.Decision.Allow {
					return
				}
				select {
				case r := <-result:
					d.Done(m.Op, r)
				case <-ctx.Done():
					d.Done(m.Op, Result{Error: "connection lost"})
				}
			})
		}
	}
}
