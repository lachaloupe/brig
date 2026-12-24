package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// Handler is a plugin.
// A call's context ends when brig gives up on the call.
type Handler interface {
	Info() Info
	// Classify says what c is, or nil for nothing.
	Classify(ctx context.Context, c *Classify) (*Classification, error)
	// Sign signs a request: a plugin that doesn't returns an error.
	Sign(ctx context.Context, s *Sign) (*Signature, error)
}

// Main serves brig's calls to h on stdin and stdout, until stdin ends, and is a plugin's main.
func Main(h Handler) {
	if err := Serve(h, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Serve serves brig's calls to h, from r, with the answers on w, until r ends.
func Serve(h Handler, r io.Reader, w io.Writer) error {
	ctx, cancel := context.WithCancel(context.Background())
	var calls sync.WaitGroup
	defer calls.Wait()
	defer cancel()

	var mu sync.Mutex
	out := json.NewEncoder(w)
	cancels := map[uint64]context.CancelFunc{}
	in := json.NewDecoder(r)
	for {
		var c Call
		if err := in.Decode(&c); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		mu.Lock()
		if c.Method == MethodCancel {
			if cancel := cancels[c.ID]; cancel != nil {
				cancel()
			}
			mu.Unlock()
			continue
		}
		ctx, cancel := context.WithCancel(ctx)
		cancels[c.ID] = cancel
		mu.Unlock()
		calls.Go(func() {
			defer cancel()
			m := Reply{ID: c.ID}
			result, err := serve(ctx, h, c)
			if err == nil {
				m.Result, err = json.Marshal(result)
			}
			if err != nil {
				m.Error = err.Error()
			}
			mu.Lock()
			defer mu.Unlock()
			delete(cancels, c.ID)
			out.Encode(m)
		})
	}
}

func serve(ctx context.Context, h Handler, c Call) (any, error) {
	switch c.Method {
	case MethodHello:
		info := h.Info()
		info.Version = Version
		return info, nil
	case MethodClassify:
		var p Classify
		if err := json.Unmarshal(c.Params, &p); err != nil {
			return nil, err
		}
		return h.Classify(ctx, &p)
	case MethodSign:
		var p Sign
		if err := json.Unmarshal(c.Params, &p); err != nil {
			return nil, err
		}
		return h.Sign(ctx, &p)
	}
	return nil, fmt.Errorf("unknown method %q", c.Method)
}
