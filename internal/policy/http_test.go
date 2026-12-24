package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/lachaloupe/brig/api/decide"
)

func mustHTTP(t *testing.T, rules ...string) []HTTPRule {
	t.Helper()
	var rs []HTTPRule
	for _, s := range rules {
		r, err := ParseHTTPRule(s)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	return rs
}

func TestInspect(t *testing.T) {
	p := mustPolicy(t, "example.com:443", "pinned.com:443", "example.com:22")
	p.HTTP = mustHTTP(t, "GET https://example.com/a", "* http://*.org:8080")
	for _, c := range []struct {
		host string
		port uint16
		// denied and allowed are the decisions by each default.
		denied, allowed decide.Decision
	}{
		// An HTTP rule wins over a TCP rule.
		{"example.com", 443, decide.Decision{Allow: true, Reason: "rule", Inspect: "https"}, decide.Decision{Allow: true, Reason: "rule", Inspect: "https"}},
		{"a.org", 8080, decide.Decision{Allow: true, Reason: "rule", Inspect: "http"}, decide.Decision{Allow: true, Reason: "rule", Inspect: "http"}},
		{"example.com", 22, decide.Decision{Allow: true, Reason: "rule", Local: true}, decide.Decision{Allow: true, Reason: "rule", Local: true}},
		{"pinned.com", 443, decide.Decision{Allow: true, Reason: "rule", Local: true}, decide.Decision{Allow: true, Reason: "rule", Local: true}},
		{"other.com", 443, decide.Decision{Reason: "default"}, decide.Decision{Allow: true, Reason: "default", Inspect: "https"}},
		{"other.com", 80, decide.Decision{Reason: "default"}, decide.Decision{Allow: true, Reason: "default", Inspect: "http"}},
		{"other.com", 22, decide.Decision{Reason: "default"}, decide.Decision{Allow: true, Reason: "default"}},
	} {
		for _, allow := range []bool{false, true} {
			p.AllowByDefault = allow
			want := c.denied
			if allow {
				want = c.allowed
			}
			if got, err := p.Decide(t.Context(), decide.Op{Kind: decide.KindTCP, Host: c.host, Port: c.port}); err != nil || got != want {
				t.Errorf("%s:%d, default %v: %+v, %v, want %+v", c.host, c.port, allow, got, err, want)
			}
		}
	}
	p.AllowByDefault = false
	if d, _ := p.Decide(t.Context(), decide.Op{Kind: decide.KindDNS, Host: "a.org"}); !d.Allow {
		t.Errorf("look up a.org: %+v", d)
	}
}

func TestRequest(t *testing.T) {
	p := &Policy{HTTP: mustHTTP(t, "GET,HEAD https://example.com/a/*", "* https://*.example.com/**", "GET https://api.example.com/x", "GET http://example.com")}
	for _, c := range []struct {
		method, scheme, host string
		port                 uint16
		path                 string
		want, byDefault      bool
		local                bool
	}{
		{"GET", "https", "example.com", 443, "/a/b", true, true, true},
		{"HEAD", "https", "Example.com", 443, "/a/b", true, true, true},
		// A rule holds its host and port to the rules, whatever the default.
		{"POST", "https", "example.com", 443, "/a/b", false, false, false},
		{"get", "https", "example.com", 443, "/a/b", false, false, false},
		{"GET", "https", "example.com", 443, "/a/b/c", false, false, false},
		{"GET", "http", "example.com", 443, "/a/b", false, false, false},
		{"GET", "http", "example.com", 80, "/any", true, true, true},
		{"GET", "https", "example.com", 8443, "/a/b", false, true, false},
		{"GET", "https", "other.com", 443, "/a/b", false, true, false},
		// Only a rule that names the host itself allows a local address.
		{"GET", "https", "api.example.com", 443, "/y", true, true, false},
		{"GET", "https", "api.example.com", 443, "/x", true, true, true},
	} {
		op := decide.Op{Kind: decide.KindHTTP, Host: c.host, Port: c.port, HTTP: &decide.HTTPOp{Method: c.method, Scheme: c.scheme, Path: c.path}}
		for _, allow := range []bool{false, true} {
			p.AllowByDefault = allow
			want := c.want
			if allow {
				want = c.byDefault
			}
			if d, err := p.Decide(t.Context(), op); err != nil || d.Allow != want || d.Local != c.local || d.Reason == "" {
				t.Errorf("%+v, default %v: %+v, %v", c, allow, d, err)
			}
		}
	}
	p.AllowByDefault = true
	if d, _ := p.Decide(t.Context(), decide.Op{Kind: decide.KindHTTP, Host: "other.com", Port: 443}); d.Allow {
		t.Error("no request: allowed")
	}
}

func TestPath(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{"/", "/", true},
		{"/", "/a", false},
		{"/a", "/A", false},
		{"/a.b", "/axb", false},
		{"/*/b", "/a/b", true},
		{"/*/b", "/a/a/b", false},
		{"/**/b", "/a/a/b", true},
		{"/a/**", "/a/", true},
		{"/a/**", "/a", false},
		{"/a/*", "/a/", false},
		{"/a/*/*/b", "/a/x/y/b", true},
		{"/a/*/*/b", "/a/x//b", false},
		{"/a/*/b", "/a/;x/b", false},
		{"/a/b*", "/a/b", true},
		{"/a*c", "/abc", true},
		// A server may take an escaped / for one.
		{"/a/*", "/a/b%2Fc", false},
		{"/a/*", "/a/b%5Cc", false},
		{"/a/*", "/a/b%25%20%5B%C3%A9%252F", true},
		{"/a/**", "/a/b%2Fc", true},
		{"/a/b%2fc", "/a/b%2Fc", true},
		{"/%7Euser", "/~user", true},
	} {
		r := mustHTTP(t, "* https://example.com"+c.pattern)[0]
		if got := r.path.MatchString(c.path); got != c.want {
			t.Errorf("%s on %s: %v", c.pattern, c.path, got)
		}
	}

	// A path that a matcher that backtracks would take ages on.
	r := mustHTTP(t, "* https://example.com/"+strings.Repeat("**a", 20)+"b")[0]
	start := time.Now()
	if r.path.MatchString("/"+strings.Repeat("a", 10000)) || time.Since(start) > 10*time.Second {
		t.Errorf("many wildcards: %v", time.Since(start))
	}
}

func TestParseHTTPRule(t *testing.T) {
	for _, s := range []string{
		"", "GET", "https://example.com", "get https://example.com", "GET, https://example.com", "GET,* https://example.com", "GET  https://example.com",
		"GET example.com", "GET ftp://example.com", "GET https://", "GET https:///a", "GET https://user@example.com", "GET https://ex*mple.com",
		"GET https://example.com?q", "GET https://example.com/a?q", "GET https://example.com/a#b", "GET https://example.com/a b", "GET https://example.com/é",
		"GET https://example.com:0", "GET https://example.com:*", "GET https://example.com:", "GET https://example.com:1:2",
		"GET https://example.com/a/../b", "GET https://example.com/%2e%2E/b", "GET https://example.com/%zz", "GET https://example.com/%00",
	} {
		if r, err := ParseHTTPRule(s); err == nil {
			t.Errorf("%q: got %+v, want an error", s, r)
		}
	}
	r := mustHTTP(t, "GET,POST HTTPS://*.Example.com:8443/a")[0]
	if strings.Join(r.Methods, " ") != "GET POST" || r.Scheme != "https" || r.Host != "*.example.com" || r.Port != 8443 {
		t.Errorf("got %+v", r)
	}
}

func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{"/a/%2e%2E/b", "/%61%2f%5c", "/%25%32%65", "//..;x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		clean, err := CleanPath(s)
		if err != nil {
			return
		}
		if again, err := CleanPath(clean); err != nil || again != clean {
			t.Errorf("%q: %q, then %q, %v", s, clean, again, err)
		}
	})
}
