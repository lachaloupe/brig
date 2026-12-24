package policy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Host matches a host: a name, "*.name" for the names under it (not name itself), an IP address, or "*" for any.
type Host string

var nameRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

// IsName reports whether s, in lower case and without a final dot, may be the name of a host: not a number, which some programs take for an IPv4 address.
func IsName(s string) bool {
	last := s[strings.LastIndexByte(s, '.')+1:]
	_, err := strconv.ParseUint(last, 0, 64)
	return nameRE.MatchString(s) && err != nil && strings.Trim(last, "0123456789") != ""
}

// ParseHost parses a name, *.name, an IP address or *.
func ParseHost(s string) (Host, error) {
	if s == "" {
		return "", errors.New("no host")
	}
	if s == "*" {
		return "*", nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		// As the sandbox's connections have it.
		return Host(a.Unmap().String()), nil
	}
	name := strings.ToLower(strings.TrimSuffix(s, "."))
	if !IsName(strings.TrimPrefix(name, "*.")) {
		return "", fmt.Errorf("bad host %q: want a name, *.name, an IP address or *", s)
	}
	return Host(name), nil
}

func (h Host) Matches(name string) bool {
	switch {
	case h == "*":
		return true
	case strings.HasPrefix(string(h), "*."):
		_, err := netip.ParseAddr(name)
		return err != nil && len(name) >= len(h) && strings.HasSuffix(name, string(h[1:]))
	default:
		return name == string(h)
	}
}

// exact says h names a single host: only then may brig connect to it at a local address, as anyone may have a name that a wildcard matches lead to one.
func (h Host) exact() bool {
	return !strings.HasPrefix(string(h), "*")
}

// parsePort parses a port, or "*" for any, which is 0.
func parsePort(s string) (uint16, error) {
	if s == "*" {
		return 0, nil
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("bad port %q", s)
	}
	return uint16(p), nil
}

// parseAuthority parses "host[:port]", whose port is port if it has none.
func parseAuthority(s string, port uint16) (Host, uint16, error) {
	name := s
	if strings.Contains(s, ":") {
		var p string
		var err error
		if name, p, err = net.SplitHostPort(s); err != nil {
			return "", 0, err
		}
		if port, err = parsePort(p); err != nil {
			return "", 0, err
		}
		if port == 0 {
			return "", 0, errors.New("want a single port")
		}
	}
	h, err := ParseHost(name)
	return h, port, err
}

// TCPRule lets connections to a host and port through as they are.
type TCPRule struct {
	Host Host
	// Port is a port, or 0 for any.
	Port uint16
}

// ParseTCPRule parses "host:port", where host may be "*.name" or "*", and port "*".
func ParseTCPRule(s string) (TCPRule, error) {
	var r TCPRule
	h, p, err := net.SplitHostPort(s)
	if err == nil {
		r.Host, err = ParseHost(h)
	}
	if err == nil {
		r.Port, err = parsePort(p)
	}
	if err != nil {
		return TCPRule{}, fmt.Errorf("rule %q: %w", s, err)
	}
	return r, nil
}

func (r TCPRule) matches(name string, port uint16) bool {
	return r.Host.Matches(name) && (r.Port == 0 || r.Port == port)
}
