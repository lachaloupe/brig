package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/api/decide"
)

// TestDocker checks the rules of examples/docker.yaml.
func TestDocker(t *testing.T) {
	e, err := LoadExpr("../../examples/docker.yaml", &Policy{})
	if err != nil {
		t.Fatal(err)
	}
	const create, start = "/v1.47/containers/create", "/v1.47/containers/ID/start"
	with := func(config, host string) string {
		return `{"Image":"alpine:3","Cmd":["true"]` + config + `,"HostConfig":{"NetworkMode":"none"` + host + `}}`
	}
	for _, c := range []struct {
		method, path, body string
		want               bool
	}{
		{"GET", "/_ping", "", true},
		{"POST", create, with(`,"NetworkingConfig":{"EndpointsConfig":{"none":{}}},"Volumes":null`, `,"AutoRemove":true,"Binds":null,"LogConfig":{"Type":"","Config":{}},"RestartPolicy":{"Name":"no"}`), true},
		{"POST", start, "", true},
		{"POST", "/containers/ID/attach", "", true},
		{"DELETE", "/containers/ID", "", true},

		{"POST", create, "", false},
		{"POST", create, `{"Image":"alpine:3"}`, false},
		{"POST", create, `{"Image":"alpine:3","HostConfig":{}}`, false},
		{"POST", create, `{"Image":"alpine:3","HostConfig":{"NetworkMode":"bridge"}}`, false},
		{"POST", create, `{"Image":"busybox","HostConfig":{"NetworkMode":"none"}}`, false},
		{"POST", create, with(`,"Labels":{"a":"b"}`, ""), false},
		{"POST", create, with(`,"NetworkingConfig":{"EndpointsConfig":{"bridge":{}}}`, ""), false},
		{"POST", create, with("", `,"Binds":["/:/h"]`), false},
		{"POST", create, with("", `,"Privileged":true`), false},
		{"POST", create, with("", `,"privileged":true`), false},
		{"POST", create, with("", `,"PidMode":"host"`), false},
		{"POST", create, with("", `,"Runtime":"x"`), false},
		{"POST", create, with("", `,"LogConfig":{"Type":"syslog"}`), false},
		{"POST", create, with("", `,"LogConfig":{"Type":"","Config":{"syslog-address":"unix:///x"}}`), false},
		{"POST", start, `{"Binds":["/:/h"]}`, false},
		{"POST", start, "error", false},
		{"GET", "/containers/json", "", false},
		{"GET", "/containers/ID/archive", "", false},
		{"POST", "/containers/ID/exec", "", false},
		{"POST", "/containers/ID/update", "", false},
		{"POST", "/build", "", false},
		{"POST", "/images/create", "", false},
	} {
		op := httpOp("docker.internal", c.method, strings.Replace(c.path, "ID", strings.Repeat("a", 64), 1))
		if c.body == "error" {
			op.HTTP.JSONError = "the body isn't JSON"
		} else if c.body != "" {
			op.HTTP.JSON = json.RawMessage(c.body)
		}
		got, err := e.Decide(t.Context(), op)
		if err != nil || got.Allow != c.want || got.Allow && !got.Local {
			t.Errorf("%s %s %s: %+v, %v", c.method, c.path, c.body, got, err)
		}
	}
	op := decide.Op{Kind: decide.KindTCP, Host: "docker.internal", Port: 2375}
	if got, err := e.Decide(t.Context(), op); err != nil || got.Allow {
		t.Errorf("another port: %+v, %v", got, err)
	}
}
