// Once is an example decider, which keeps state: it lets a sandbox read anything over HTTPS, but make each change only once.
//
//	once /run/once.sock &
//	brig run --decider /run/once.sock
//
// A change is any request but a GET or a HEAD, by its method and URL.
// The sandbox may try again one that the server failed at (5xx), but not one that got no answer, which may have been made.
package main

import (
	"context"
	"log"
	"net"
	"os"
	"sync"

	"github.com/lachaloupe/brig/api/decide"
)

type once struct {
	mu sync.Mutex
	// made are the changes made, or being made, and the operations that did.
	made map[string]string
}

// change names the change op makes: a sandbox's are those of the ones it started too.
func change(op decide.Op) string {
	sandbox := op.Sandbox
	if n := len(op.Parents); n > 0 {
		sandbox = op.Parents[n-1]
	}
	return sandbox + " " + op.HTTP.Method + " " + op.Host + op.HTTP.Path + "?" + op.HTTP.Query
}

func (o *once) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	switch op.Kind {
	case decide.KindDNS:
		return decide.Decision{Allow: true}, nil
	case decide.KindTCP:
		if op.Port != 443 {
			return decide.Decision{Reason: "only HTTPS"}, nil
		}
		return decide.Decision{Allow: true, Inspect: decide.InspectHTTPS}, nil
	case decide.KindHTTP:
		if op.HTTP.Method == "GET" || op.HTTP.Method == "HEAD" {
			return decide.Decision{Allow: true, Reason: "a read"}, nil
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		if by, ok := o.made[change(op)]; ok {
			return decide.Decision{Reason: "made already, by op " + by}, nil
		}
		o.made[change(op)] = op.ID
		return decide.Decision{Allow: true, Reason: "a change, once"}, nil
	}
	return decide.Decision{Reason: "no " + op.Kind}, nil
}

func (o *once) Done(op decide.Op, r decide.Result) {
	if op.Kind != decide.KindHTTP || r.Error != "" || r.Status < 500 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.made[change(op)] == op.ID {
		delete(o.made, change(op))
	}
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: once SOCKET")
	}
	l, err := net.Listen("unix", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	o := &once{made: map[string]string{}}
	for {
		conn, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer conn.Close()
			if err := decide.Serve(conn, o); err != nil {
				log.Print(err)
			}
		}()
	}
}
