package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lachaloupe/brig/internal/policy"
)

// Sockets are Unix sockets of the host's, by the name and port the sandbox has for them, as "name:port".
// Such a name is no other host's: its other ports lead nowhere.
type Sockets map[string]string

// Add parses NAME[:PORT]=PATH, with port 80 by default, and adds it to s.
func (s Sockets) Add(arg string) error {
	target, path, _ := strings.Cut(arg, "=")
	name, port, ok := strings.Cut(target, ":")
	if !ok {
		port = "80"
	}
	name = strings.ToLower(name)
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || !policy.IsName(name) || !filepath.IsAbs(path) {
		return fmt.Errorf("socket %q: want NAME[:PORT]=PATH, with an absolute path", arg)
	}
	address := net.JoinHostPort(name, strconv.FormatUint(n, 10))
	if s[address] != "" {
		return fmt.Errorf("socket %q: %s is another's", arg, address)
	}
	s[address] = path
	return nil
}

// Has reports whether host, on port, is one of s.
func (s Sockets) Has(host string, port uint16) bool {
	return s[net.JoinHostPort(host, strconv.Itoa(int(port)))] != ""
}

func (s Sockets) hasName(name string) bool {
	for address := range s {
		if host, _, _ := net.SplitHostPort(address); host == name {
			return true
		}
	}
	return false
}

// Dial connects to address, one of s or not, as Dial does: they are local.
func (s Sockets) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !s.hasName(host) {
		return Dial(ctx, network, address)
	}
	path := s[address]
	if path == "" {
		return nil, fmt.Errorf("no socket is %s", address)
	}
	if local, _ := ctx.Value(localKey{}).(bool); !local {
		return nil, errors.New("a socket is local: brig connects to one only for a host its decider allows there")
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, "unix", path)
}

// Resolve finds the names of s, and those that the host's DNS does.
func (s Sockets) Resolve(ctx context.Context, name string) error {
	if s.hasName(name) {
		return nil
	}
	return Resolve(ctx, name)
}
