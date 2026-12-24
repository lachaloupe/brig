package proxy

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadJSON(t *testing.T) {
	for _, c := range []struct {
		body, want string
		// err is a part of the error, if there is one.
		err string
	}{
		{"", "", ""},
		{`{"a": [1, 2.50]}`, `{"a": [1, 2.50]}`, ""},
		{`{"a": {"b": 1}, "b": {"a": 1}, "c": [{"c": 1}, {"c": 1}]}`, `{"a": {"b": 1}, "b": {"a": 1}, "c": [{"c": 1}, {"c": 1}]}`, ""},
		{`"` + strings.Repeat("x", maxJSON-2) + `"`, `"` + strings.Repeat("x", maxJSON-2) + `"`, ""},
		{`"` + strings.Repeat("x", maxJSON-1) + `"`, "", "over 1 MiB"},
		{"a=b", "", "isn't JSON"},
		{"\ufeff{}", "", "isn't JSON"},
		{"{} {}", "", "isn't JSON"},
		{"{}x", "", "isn't JSON"},
		{"\"\xff\"", "", "isn't UTF-8"},
		{strings.Repeat("[", 100000), "", "isn't JSON"},
		{`{"a": 1, "a": 2}`, "", `"a" twice`},
		{`{"A": {"Privileged": false, "privileged": true}}`, "", `"privileged" twice`},
		{`[{"x": 1}, {"Bindſ": 1, "BINDS": 2}]`, "", `"BINDS" twice`},
	} {
		r := httptest.NewRequest("POST", "https://example.com/", io.NopCloser(strings.NewReader(c.body)))
		v, err := readJSON(r)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) || v != nil {
				t.Errorf("%.40s: %v, %v, want %q", c.body, v, err, c.err)
			}
		} else if err != nil || string(v) != c.want {
			t.Errorf("%.40s: %.40s, %v", c.body, v, err)
		}
		// The server still gets it all.
		if b, err := io.ReadAll(r.Body); err != nil || string(b) != c.body {
			t.Errorf("%.40s: %d bytes left, %v", c.body, len(b), err)
		}
	}
}
