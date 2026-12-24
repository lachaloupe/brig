package action

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) Set {
	t.Helper()
	set, err := parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestLoad(t *testing.T) {
	a, b := filepath.Join(t.TempDir(), "a.yaml"), filepath.Join(t.TempDir(), "b.yaml")
	for path, name := range map[string]string{a: "x", b: "y"} {
		if err := os.WriteFile(path, []byte("actions: {"+name+": {ssh: {to: a@b, argv: [c]}}}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := Load(a, b); err != nil || !slices.Equal(s.Names(), []string{"x", "y"}) {
		t.Errorf("%v, %v", s, err)
	}
	if _, err := Load(a, a); err == nil || !strings.Contains(err.Error(), "another file has it") {
		t.Errorf("twice: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("no file: no error")
	}
	if s, err := Load("../../examples/actions/apt.yaml", "../../examples/actions/inspect.yaml"); err != nil || len(s) == 0 {
		t.Errorf("the examples: %v", err)
	}
}

func TestParseFails(t *testing.T) {
	for _, c := range []struct{ yaml, err string }{
		{"", "EOF"},
		{"actions: {}\n---\nactions: {}", "more than one document"},
		{"actions: {x: }", "empty"},
		{"actions: {x: {}}", "want ssh, http or sandbox"},
		{"actions: {x: {ssh: {to: a@b, argv: [c]}, http: {url: https://a.test}}}", "only one"},
		{"actions: {'a b': {ssh: {to: a@b, argv: [c]}}}", "a name is"},
		{"actions: {x: {ssh: {to: a@b, argv: [c], nope: 1}}}", "nope"},
		{"actions: {x: {timeout: -1s, ssh: {to: a@b, argv: [c]}}}", "timeout"},
		{"actions: {x: {params: {1: {}}, ssh: {to: a@b, argv: [c]}}}", `parameter "1"`},

		{"actions: {x: {sandbox: {args: [a]}}}", "want a profile"},
		{"actions: {x: {sandbox: {profile: a, args: ['{p}']}}}", "no parameter p"},
		{"actions: {x: {sandbox: {profile: a}, ssh: {to: a@b, argv: [c]}}}", "only one"},
		{"actions: {x: {ssh: {to: a@b}}}", "want argv or script"},
		{"actions: {x: {ssh: {to: b, argv: [c]}}}", "want USER@HOST"},
		{"actions: {x: {ssh: {to: a@b@c, argv: [c]}}}", "want USER@HOST"},
		{"actions: {x: {ssh: {to: a@b:0, argv: [c]}}}", "bad port"},
		{"actions: {x: {params: {h: {}}, ssh: {to: 'a@{h}', argv: [c]}}}", "wants an enum"},
		{"actions: {x: {params: {h: {pattern: a}}, ssh: {to: '{h}@b', argv: [c]}}}", "wants an enum"},
		{"actions: {x: {params: {h: {enum: [a], optional: true}}, ssh: {to: '{h}@b', argv: [c]}}}", "not to be optional"},
		{"actions: {x: {ssh: {to: a@b, argv: ['{p}']}}}", "no parameter p"},
		{"actions: {x: {ssh: {to: a@b, argv: [c], stdin: '{p}'}}}", "no parameter p"},
		{"actions: {x: {ssh: {to: a@b, argv: ['{p...}']}}}", "no array parameter p"},
		{"actions: {x: {params: {p: {}}, ssh: {to: a@b, argv: ['{p...}']}}}", "no array parameter p"},
		{"actions: {x: {params: {p: {type: array, items: {}}}, ssh: {to: a@b, argv: ['x{p...}']}}}", "only for a whole word"},
		{"actions: {x: {params: {p: {type: array, items: {}}}, ssh: {to: a@b, argv: ['{p}']}}}", "p is an array"},

		{"actions: {x: {http: {url: ftp://a.test}}}", "want http or https"},
		{"actions: {x: {http: {url: 'https://a@b.test'}}}", "want http or https"},
		{"actions: {x: {http: {url: 'https://a.test/#x'}}}", "want http or https"},
		{"actions: {x: {params: {h: {}}, http: {url: 'https://{h}/'}}}", "wants an enum"},
		{"actions: {x: {params: {h: {}}, http: {url: 'https://a.test:{h}/'}}}", "wants an enum"},
		{"actions: {x: {params: {p: {optional: true}}, http: {url: 'https://a.test/{p}'}}}", "in the path, but optional"},
		{"actions: {x: {http: {url: 'https://a.test/{p}'}}}", "no parameter p"},
		{"actions: {x: {http: {url: 'https://a.test/%zz'}}}", "invalid URL escape"},
		{"actions: {x: {http: {url: https://a.test, method: get}}}", "upper case"},
		{"actions: {x: {http: {url: https://a.test, json: {a: b}, form: {a: b}}}}", "not both"},
		{"actions: {x: {http: {url: https://a.test, json: {a: ['{p}']}}}}", "no parameter p"},
		{"actions: {x: {http: {url: https://a.test, json: {'{p}': a}}}}", "a name has no arguments"},
		{"actions: {x: {http: {url: https://a.test, json: {1: a}}}}", "must be a string"},
		{"actions: {x: {http: {url: https://a.test, form: {a: '{p}'}}}}", "no parameter p"},
		{"actions: {x: {http: {url: https://a.test, header: {'{p}': a}}}}", "a name has no arguments"},

		{"actions: {x: {params: {p: {type: object}}, ssh: {to: a@b, argv: [c]}}}", "unknown type"},
		{"actions: {..: {ssh: {to: a@b, argv: [c]}}}", "a name is"},
		{"actions: {x: {params: {p: {}}, ssh: {to: a@b, argv: ['-{p}']}}}", "says which option"},
		{"actions: {x: {params: {p: {type: integer}}, ssh: {to: a@b, argv: ['--{p}']}}}", "says which option"},
		{"actions: {x: {params: {p: {pattern: 'a)|(b'}}, ssh: {to: a@b, argv: [c]}}}", "unexpected )"},
		{"actions: {x: {params: {p: {pattern: '('}}, ssh: {to: a@b, argv: [c]}}}", "missing closing"},
		{"actions: {x: {params: {p: {enum: []}}, ssh: {to: a@b, argv: [c]}}}", "enum: empty"},
		{"actions: {x: {params: {p: {enum: [1]}}, ssh: {to: a@b, argv: [c]}}}", "not a string"},
		{"actions: {x: {params: {p: {enum: [b], pattern: a}}, ssh: {to: a@b, argv: [c]}}}", "doesn't match"},
		{"actions: {x: {params: {p: {type: array}}, ssh: {to: a@b, argv: [c]}}}", "wants items"},
		{"actions: {x: {params: {p: {type: array, items: {type: array, items: {}}}}, ssh: {to: a@b, argv: [c]}}}", "neither arrays"},
		{"actions: {x: {params: {p: {type: array, items: {}, enum: [a]}}, ssh: {to: a@b, argv: [c]}}}", "enum: not for type array"},
		{"actions: {x: {params: {p: {type: integer, pattern: a}}, ssh: {to: a@b, argv: [c]}}}", "pattern: not for type integer"},
		{"actions: {x: {params: {p: {maximum: 1}}, ssh: {to: a@b, argv: [c]}}}", "not for type string"},
		{"actions: {x: {params: {p: {maxItems: 1}}, ssh: {to: a@b, argv: [c]}}}", "not for type string"},
		{"actions: {x: {params: {p: {type: boolean, maxLength: 1}}, ssh: {to: a@b, argv: [c]}}}", "not for type boolean"},
	} {
		if _, err := parse([]byte(c.yaml)); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %s", c.yaml, err, c.err)
		}
	}
}

// TestAlias checks that parameters that are the same in YAML have the pattern as it is.
func TestAlias(t *testing.T) {
	s := mustParse(t, `actions: {x: {params: {a: &p {pattern: "a|b"}, b: *p}, ssh: {to: a@b, argv: [c]}}}`)
	for name, p := range s["x"].Params {
		if p.Pattern != "^(?:a|b)$" || p.checkValue("b") != nil || p.checkValue("ab") == nil {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestSchema(t *testing.T) {
	s := mustParse(t, `actions: {x: {params: {b: {enum: [1, 2], type: integer}, a: {pattern: "a|b", optional: true}, c: }, ssh: {to: a@b, argv: [c]}}}`)
	want := `{"additionalProperties":false,"properties":{"a":{"type":"string","pattern":"^(?:a|b)$"},"b":{"type":"integer","enum":[1,2]},"c":{"type":"string"}},"required":["b","c"],"type":"object"}`
	if got := toJSON(s["x"].Schema()); got != want {
		t.Errorf("%s", got)
	}
}
