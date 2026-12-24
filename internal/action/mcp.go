package action

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
)

// mcpVersions are the versions of MCP that brig speaks, the latest first.
var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Name            string         `json:"name"`
		Arguments       map[string]any `json:"arguments"`
	} `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcp serves the actions as MCP tools, over streamable HTTP, with JSON responses.
func (s *Server) mcp(w http.ResponseWriter, r *http.Request) {
	var req rpcRequest
	done, err := s.receive(w, r, &req)
	if err == nil {
		defer done()
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch {
	case err != nil || req.JSONRPC != "2.0":
		resp.ID, resp.Error = nil, &rpcError{-32700, "want a JSON-RPC 2.0 request"}
	case req.ID == nil:
		// A notification.
		w.WriteHeader(http.StatusAccepted)
		return
	default:
		resp.Result, resp.Error = s.rpc(r.Context(), done, &req)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) rpc(ctx context.Context, done func(), req *rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		version := mcpVersions[0]
		if slices.Contains(mcpVersions, req.Params.ProtocolVersion) {
			version = req.Params.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "brig", "version": "1"},
			"instructions":    "brig does these for this sandbox, with credentials of its own, if it allows them.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": s.list("inputSchema")}, nil
	case "tools/call":
		res, ok, err := s.do(ctx, done, req.Params.Name, req.Params.Arguments)
		if err != nil {
			return map[string]any{"content": text("brig: " + err.Error()), "isError": true}, nil
		}
		return map[string]any{"content": text(string(indent(res))), "structuredContent": res, "isError": !ok}, nil
	}
	return nil, &rpcError{-32601, "no such method"}
}

// text is an MCP tool's content.
func text(s string) []map[string]string {
	return []map[string]string{{"type": "text", "text": s}}
}
