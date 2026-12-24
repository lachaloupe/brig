package action

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/policy"
)

// Server serves the actions to the sandbox.
type Server struct {
	Actions Set
	Runner  *Runner
	Decider *policy.Session
	Log     *slog.Logger
	// Granted, if there is one, says whether the sandbox sees an action now.
	Granted func(name string) bool
	// Tools are brig's own actions.
	Tools []Tool

	once    sync.Once
	serving chan struct{}
}

// Tool is an action of brig's own.
type Tool struct {
	Name, Description string
	// Schema is the JSON Schema of its arguments.
	Schema map[string]any
	// Call does it, and returns its result, or a *Refusal, or an error that the sandbox isn't told.
	Call func(ctx context.Context, args map[string]any) (any, error)
}

const (
	// maxRequest is the most of a request's body.
	maxRequest = 1 << 20
	// requestTimeout is how long the sandbox may take to send it.
	requestTimeout = time.Minute
)

// places are those of the calls that brig may serve at once for a sandbox, each with its request and its result: others wait.
func (s *Server) places() chan struct{} {
	s.once.Do(func() { s.serving = make(chan struct{}, 16) })
	return s.serving
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.help)
	mux.HandleFunc("GET /actions", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.list("input_schema"))
	})
	mux.HandleFunc("POST /actions/{name}", s.post)
	mux.HandleFunc("POST /mcp", s.mcp)
	mux.ServeHTTP(w, r)
}

func (s *Server) help(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, `brig does these actions for this sandbox, with credentials of its own, if it allows them.

  GET  http://brig.internal/actions          the actions, with the JSON Schemas of their arguments
  POST http://brig.internal/actions/NAME     call one: the body is its arguments, as a JSON object
  POST http://brig.internal/mcp              the actions as MCP tools (streamable HTTP)

For example: curl -sS http://brig.internal/actions/NAME -d '{"param": "value"}'

`)
	for _, a := range s.list("input_schema") {
		fmt.Fprintf(w, "%s: %s\n", a["name"], a["description"])
	}
}

// names are the actions the sandbox sees.
func (s *Server) names() []string {
	names := s.Actions.Names()
	if s.Granted != nil {
		names = slices.DeleteFunc(names, func(name string) bool { return !s.Granted(name) })
	}
	return names
}

// list is the actions, with their schemas as the field schema.
func (s *Server) list(schema string) []map[string]any {
	list := []map[string]any{}
	for _, name := range s.names() {
		a := s.Actions[name]
		list = append(list, map[string]any{"name": name, "description": a.Description, schema: a.Schema()})
	}
	for _, t := range s.Tools {
		list = append(list, map[string]any{"name": t.Name, "description": t.Description, schema: t.Schema})
	}
	return list
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	var args map[string]any
	done, err := s.receive(w, r, &args)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "arguments: " + err.Error()})
		return
	}
	defer done()
	res, _, err := s.do(r.Context(), done, r.PathValue("name"), args)
	if err != nil {
		status := http.StatusBadGateway
		if e, ok := errors.AsType[*Refusal](err); ok {
			status = e.Status
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// Refusal is why brig didn't do an action, with the HTTP status that says it.
type Refusal struct {
	Status int
	Msg    string
}

func (e *Refusal) Error() string { return e.Msg }

// do does the action name, one of brig's own or not, and says whether it went well.
// One of brig's own gives its place among those served back, with done: it may wait for a sandbox, whose own calls need one.
func (s *Server) do(ctx context.Context, done func(), name string, args map[string]any) (res any, ok bool, err error) {
	for _, t := range s.Tools {
		if t.Name != name {
			continue
		}
		done()
		res, err := t.Call(ctx, args)
		if _, refused := errors.AsType[*Refusal](err); err != nil && !refused {
			s.Log.Error("action", "action", name, "error", err)
			err = fmt.Errorf("%s: it failed: brig's log says why", name)
		}
		return res, err == nil, err
	}
	r, err := s.call(ctx, done, name, args)
	return r, err == nil && r.OK, err
}

// call calls the action name with args, if the decider allows it.
// One that waits for a sandbox gives its place among those served back too.
func (s *Server) call(ctx context.Context, done func(), name string, args map[string]any) (*Result, error) {
	a, ok := s.Actions[name]
	// One that the sandbox doesn't see says nothing of itself.
	if !ok || !slices.Contains(s.names(), name) {
		s.Log.Info("action", "action", fmt.Sprintf("%.100s", name), "decision", "deny", "reason", "no such action, or no grant")
		return nil, &Refusal{http.StatusNotFound, "no such action, or no grant for it now"}
	}
	if args == nil {
		args = map[string]any{}
	}
	log := s.Log.With("action", name)
	c, err := a.call(args)
	if err != nil {
		log.Info("action", "decision", "deny", "reason", err)
		return nil, &Refusal{http.StatusBadRequest, fmt.Sprintf("%s: %v", name, err)}
	}
	op, d := s.Decider.Decide(ctx, decide.Op{Kind: decide.KindAction, Host: c.host, Action: &decide.ActionOp{Name: name, Args: args}})
	log = log.With("op", op.ID, "args", toJSON(args), "does", c.does, "reason", d.Reason)
	if !d.Allow {
		log.Info("action", "decision", "deny")
		return nil, &Refusal{http.StatusForbidden, fmt.Sprintf("%s is not allowed: %s", name, d.Reason)}
	}
	log = log.With("decision", "allow")
	log.Info("action")

	if c.sandbox != nil {
		done()
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()
	res, err := s.Runner.run(ctx, c)
	result := decide.Result{Duration: decide.Since(start)}
	if err != nil {
		result.Error = err.Error()
		log.Info("action end", "error", err, "duration", time.Since(start).Round(time.Millisecond))
		s.Decider.Done(op, result)
		if _, refused := errors.AsType[*Refusal](err); refused {
			return nil, err
		}
		// Not the error, which may have the server's address, or what a plugin says.
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%s: it took longer than %v", name, a.Timeout)
		}
		return nil, fmt.Errorf("%s: it failed: brig's log says why", name)
	}
	result.Status, result.Sent, result.Received = res.Status, res.sent, res.received
	if res.ExitStatus != nil {
		result.Status = *res.ExitStatus
	}
	log.Info("action end", "status", result.Status, "sent", result.Sent, "received", result.Received, "duration", time.Since(start).Round(time.Millisecond))
	s.Decider.Done(op, result)
	return res, nil
}

// receive waits for a place among those served, and reads r's body, JSON, into v.
// done gives the place back, once.
func (s *Server) receive(w http.ResponseWriter, r *http.Request, v any) (done func(), err error) {
	places := s.places()
	select {
	case places <- struct{}{}:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	done = sync.OnceFunc(func() { <-places })
	control := http.NewResponseController(w)
	control.SetReadDeadline(time.Now().Add(requestTimeout))
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	control.SetReadDeadline(time.Time{})
	if err == nil && len(bytes.TrimSpace(b)) > 0 {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		done()
		return nil, err
	}
	return done, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(indent(v))
}

// indent is v as JSON for an agent to read, not a browser: with <, > and & as they are.
func indent(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	return b.Bytes()
}
