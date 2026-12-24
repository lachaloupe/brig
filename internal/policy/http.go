package policy

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/lachaloupe/brig/api/decide"
)

// HTTPRule allows requests by method and URL.
type HTTPRule struct {
	// Methods are the methods allowed, or none for any.
	Methods []string
	// Scheme is http or https.
	Scheme string
	Host   host
	Port   uint16
	// path matches the request's path: the query isn't matched.
	path *regexp.Regexp
}

var methodsRE = regexp.MustCompile(`^[A-Z]+(,[A-Z]+)*$`)

// ParseHTTPRule parses "METHODS URL": METHODS is a method, several separated by commas, or "*"; URL is scheme://host[:port][/path], where host may be "*.name" or "*", port is the scheme's by default, and path a pattern, any path by default.
func ParseHTTPRule(s string) (HTTPRule, error) {
	r, err := parseHTTPRule(s)
	if err != nil {
		return HTTPRule{}, fmt.Errorf("rule %q: %w", s, err)
	}
	return r, nil
}

func parseHTTPRule(s string) (r HTTPRule, err error) {
	methods, url, ok := strings.Cut(s, " ")
	if !ok {
		return r, errors.New("want METHODS URL")
	}
	if methods != "*" {
		if !methodsRE.MatchString(methods) {
			return r, fmt.Errorf("bad methods %q", methods)
		}
		r.Methods = strings.Split(methods, ",")
	}

	// Not url.Parse, which refuses "*" in a host.
	scheme, rest, _ := strings.Cut(url, "://")
	r.Scheme = strings.ToLower(scheme)
	switch r.Scheme {
	case decide.InspectHTTP:
		r.Port = 80
	case decide.InspectHTTPS:
		r.Port = 443
	default:
		return r, errors.New("want a URL with the scheme http or https")
	}

	authority, path := rest, "/**"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if strings.Contains(authority, ":") {
		h, p, err := net.SplitHostPort(authority)
		if err != nil {
			return r, err
		}
		if r.Port, err = parsePort(p); err != nil {
			return r, err
		}
		if r.Port == 0 {
			return r, errors.New("want a single port")
		}
		authority = h
	}
	if r.Host, err = parseHost(authority); err != nil {
		return r, err
	}
	r.path, err = parsePath(path)
	return r, err
}

// names reports whether r is about the requests to host on port.
func (r HTTPRule) names(host string, port uint16) bool {
	return r.Host.matches(host) && r.Port == port
}

// matches reports whether r allows op, an HTTP request.
func (r HTTPRule) matches(op decide.Op) bool {
	return r.names(op.Host, op.Port) && r.Scheme == op.HTTP.Scheme &&
		(len(r.Methods) == 0 || slices.Contains(r.Methods, op.HTTP.Method)) && r.path.MatchString(op.HTTP.Path)
}
