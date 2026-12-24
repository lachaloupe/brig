package plugins

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeaders(t *testing.T) {
	t.Setenv("TOKEN", "s3cret")
	var hs Headers
	for _, s := range []string{"*.github.com Authorization: Bearer $TOKEN", "http://API.test x-key:${TOKEN}", "api.test X-Https: only"} {
		h, err := ParseHeader(s)
		if err != nil {
			t.Fatal(err)
		}
		hs = append(hs, h)
	}
	for _, c := range []struct {
		url, header, want string
		matches           bool
	}{
		{"https://api.github.com/", "Authorization", "Bearer s3cret", true},
		{"http://api.github.com/", "Authorization", "sandbox", true},
		{"https://github.com/", "Authorization", "sandbox", false},
		{"https://api.github.com.evil/", "Authorization", "sandbox", false},
		{"http://api.test/", "X-Key", "s3cret", true},
		{"https://api.test/", "X-Key", "s3cret", true},
		{"http://api.test/", "X-Https", "sandbox", true},
		{"https://api.test/", "X-Https", "only", true},
	} {
		r := httptest.NewRequest("GET", c.url, nil)
		r.Header.Set(c.header, "sandbox")
		if err := hs.Sign(t.Context(), r, nil); err != nil {
			t.Fatal(err)
		}
		if got := r.Header.Get(c.header); got != c.want {
			t.Errorf("%s: %s: %s, want %s", c.url, c.header, got, c.want)
		}
		if got := hs.Matches(r.URL.Hostname()); got != c.matches {
			t.Errorf("%s: matches %v", c.url, got)
		}
	}
}

func TestParseHeader(t *testing.T) {
	t.Setenv("TOKEN", "s3cret")
	t.Setenv("LINES", "a\nb")
	for _, s := range []string{
		"", "api.test", "api.test X-Key", "api.test X Key: $TOKEN", "api.test : $TOKEN", "* X-Key: $TOKEN", "https://api.test X-Key: $TOKEN",
		"api.test:8080 X-Key: $TOKEN", "api.test X-Key: $TOKEN$NOPE", "api.test X-Key: $TOKEN$LINES",
	} {
		_, err := ParseHeader(s)
		if err == nil {
			t.Errorf("%q: no error", s)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: the error has the value: %v", s, err)
		}
	}
}
