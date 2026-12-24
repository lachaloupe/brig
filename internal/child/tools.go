package child

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/action"
)

// Tools are what the parent asks s with: none, if it is too deep to start sandboxes; and the one that starts them only if there may be children.
func (s *Server) Tools() []action.Tool {
	if s.parent.Depth >= maxDepth {
		return nil
	}
	tools := []action.Tool{
		{
			Name: action.Builtin + "start",
			Description: fmt.Sprintf("Start a sandbox beside this one, with its image, its environment and its mounts, which may do no more than it. "+
				"It answers once the command ends, with its output, or at once in the background. At most %d run at once.", s.group.Children.Max),
			Schema: object([]string{"command"}, map[string]any{
				"command":    list("The command and its arguments."),
				"dir":        typed("string", "Where it runs: by default, where this sandbox's command does."),
				"env":        list("More variables, as NAME=VALUE."),
				"stdin":      typed("string", "Its input."),
				"mounts":     list("Which of this sandbox's mounts it has, by path, with :ro for a read-only one: by default, all of them, as they are."),
				"background": typed("boolean", "Answer at once, with its ID."),
				"default":    map[string]any{"type": "string", "enum": []string{"allow", "deny"}, "description": "What becomes of what none of the rules below names; deny refuses the actions and the sandboxes too."},
				"allow_tcp":  list("Connections it may open, as HOST:PORT."),
				"allow_http": list("HTTP requests it may make, as 'METHODS URL', such as 'GET https://example.com/**'."),
				"allow_ssh":  list("What it may do over SSH, as 'USER@HOST exec WORDS'."),
			}),
			Call: func(ctx context.Context, args map[string]any) (any, error) {
				var op decide.ChildOp
				if err := decode(args, &op); err != nil {
					return nil, err
				}
				return s.start(ctx, op)
			},
		},
		{
			Name:        action.Builtin + "status",
			Description: "How a sandbox that this one started goes, with its output so far, or, without an id, all of them.",
			Schema:      object(nil, map[string]any{"id": typed("string", "")}),
			Call: func(_ context.Context, args map[string]any) (any, error) {
				var q struct{ ID string }
				if err := decode(args, &q); err != nil {
					return nil, err
				}
				if q.ID == "" {
					return map[string]any{"sandboxes": s.list()}, nil
				}
				c, err := s.find(q.ID)
				if err != nil {
					return nil, err
				}
				return c.now(true), nil
			},
		},
		{
			Name:        action.Builtin + "stop",
			Description: "Stop a sandbox that this one started.",
			Schema:      object([]string{"id"}, map[string]any{"id": typed("string", "")}),
			Call: func(_ context.Context, args map[string]any) (any, error) {
				var q struct{ ID string }
				if err := decode(args, &q); err != nil {
					return nil, err
				}
				c, err := s.find(q.ID)
				if err != nil {
					return nil, err
				}
				s.parent.Log.Info("sandbox stop", "id", c.id)
				c.stop()
				<-c.done
				return c.now(true), nil
			},
		},
	}
	if s.group.Children.Max == 0 {
		tools = tools[1:]
	}
	return tools
}

func object(required []string, properties map[string]any) map[string]any {
	s := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if required != nil {
		s["required"] = required
	}
	return s
}

func typed(kind, description string) map[string]any {
	s := map[string]any{"type": kind}
	if description != "" {
		s["description"] = description
	}
	return s
}

func list(description string) map[string]any {
	s := typed("array", description)
	s["items"] = typed("string", "")
	return s
}

// decode has v's fields from args, which has no others: what else a sandbox has isn't its parent's to say.
func decode(args map[string]any, v any) error {
	b, err := json.Marshal(args)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &action.Refusal{Status: http.StatusBadRequest, Msg: "arguments: " + err.Error()}
	}
	return nil
}
