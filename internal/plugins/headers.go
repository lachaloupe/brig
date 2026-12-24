package plugins

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/api/plugin"
	"github.com/lachaloupe/brig/internal/policy"
	"golang.org/x/net/http/httpguts"
)

// Header is a header that brig sets on the requests to a host, such as an API's token: the sandbox never sees it.
type Header struct {
	Host policy.Host
	// Plain lets it go over plain HTTP too.
	Plain bool
	Name  string
	Value string
}

// ParseHeader parses "HOST NAME: VALUE": HOST is a name or *.name, for HTTPS only, or http://HOST for plain HTTP too, and VALUE may have variables of brig's environment, $VAR or ${VAR}.
func ParseHeader(s string) (Header, error) {
	host, field, _ := strings.Cut(s, " ")
	h, err := parseHeader(host, field)
	if err != nil {
		// Not s, which may have a credential.
		return Header{}, fmt.Errorf("header for %q: %w", host, err)
	}
	return h, nil
}

func parseHeader(host, field string) (h Header, err error) {
	host, h.Plain = strings.CutPrefix(host, "http://")
	if h.Host, err = policy.ParseHost(host); err != nil {
		return h, err
	}
	if h.Host == "*" {
		return h, errors.New("want a host, not any")
	}
	name, value, ok := strings.Cut(field, ":")
	if !ok || !httpguts.ValidHeaderFieldName(name) {
		return h, errors.New("want HOST NAME: VALUE")
	}
	h.Name = http.CanonicalHeaderKey(name)
	h.Value = os.Expand(strings.TrimSpace(value), func(v string) string {
		val, ok := os.LookupEnv(v)
		if !ok {
			err = fmt.Errorf("no variable %s", v)
		}
		return val
	})
	if err == nil && !httpguts.ValidHeaderFieldValue(h.Value) {
		err = fmt.Errorf("bad value of %s", h.Name)
	}
	return h, err
}

// Headers is a plugin in brig's process, that signs requests with headers.
type Headers []Header

func (Headers) Name() string { return "headers" }
func (Headers) Signs() bool  { return true }
func (Headers) SSH() bool    { return false }

func (hs Headers) Matches(host string) bool {
	for _, h := range hs {
		if h.Host.Matches(host) {
			return true
		}
	}
	return false
}

func (Headers) Classify(context.Context, *plugin.Classify) (*plugin.Classification, error) {
	return nil, nil
}

// Sign sets the headers for r's host, instead of the sandbox's.
func (hs Headers) Sign(_ context.Context, r *http.Request, _ *decide.APIOp) error {
	for _, h := range hs {
		if h.Host.Matches(r.URL.Hostname()) && (h.Plain || r.URL.Scheme == "https") {
			r.Header.Set(h.Name, h.Value)
		}
	}
	return nil
}
