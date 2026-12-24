// Package vault keeps the tokens of OAuth token endpoints out of the sandbox: it takes them out of the endpoints' responses, and gives the sandbox stand-ins, which it replaces with the tokens in requests to the hosts they are for.
//
// A stand-in is worth nothing elsewhere.
// It stays the same when its token is refreshed.
package vault

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/lachaloupe/brig/internal/policy"
)

// Endpoint is an OAuth token endpoint.
type Endpoint struct {
	URL *url.URL
	// Hosts are those its access tokens go to, over HTTPS, besides its own.
	Hosts []policy.Host
}

// ParseEndpoint parses "URL HOST...": hosts are names, or *.name.
func ParseEndpoint(s string) (Endpoint, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return Endpoint{}, errors.New("token endpoint: want a URL, then hosts")
	}
	u, err := url.Parse(fields[0])
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || !policy.IsName(u.Hostname()) || len(u.Path) < 2 || *u != (url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}) {
		return Endpoint{}, fmt.Errorf("token endpoint %q: want http or https, a host in lower case, and a path", fields[0])
	}
	e := Endpoint{URL: u}
	for _, f := range fields[1:] {
		h, err := policy.ParseHost(f)
		if err == nil && h == "*" {
			err = errors.New("want a host, not any")
		}
		if err != nil {
			return Endpoint{}, fmt.Errorf("token endpoint %q: %w", fields[0], err)
		}
		e.Hosts = append(e.Hosts, h)
	}
	return e, nil
}

// hostPort is the host and port u leads to.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// isAt reports whether u is on e's server.
func (e Endpoint) isAt(u *url.URL) bool {
	return u.Scheme == e.URL.Scheme && hostPort(u) == hostPort(e.URL)
}

// isLike reports whether a server may take path for e's, or for one under it: servers differ on case, extensions, parameters, backslashes, spaces and empty segments.
func (e Endpoint) isLike(path string) bool {
	like, own := segments(path), segments(e.URL.Path)
	return len(like) >= len(own) && slices.Equal(like[:len(own)], own)
}

// segments are path's, with only the letters and digits before any extension or parameter.
func segments(path string) []string {
	var all []string
	for s := range strings.SplitSeq(strings.ReplaceAll(strings.ToLower(path), "\\", "/"), "/") {
		if i := strings.IndexAny(s, ".;"); i >= 0 {
			s = s[:i]
		}
		s = strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return r
			}
			return -1
		}, s)
		if s != "" {
			all = append(all, s)
		}
	}
	return all
}

// Vault keeps tokens in a file, which several may share.
type Vault struct {
	endpoints []Endpoint
	path      string
	log       *slog.Logger
}

// grant is what an endpoint gave at once.
type grant struct {
	// Endpoint is its URL.
	Endpoint string `json:"endpoint"`
	// Tokens are by where the response had them.
	Tokens  map[string]token `json:"tokens"`
	Updated time.Time        `json:"updated"`
}

type token struct {
	StandIn string `json:"stand_in"`
	Value   string `json:"value"`
	// Refresh says it is a refresh token, which only goes to its endpoint.
	Refresh bool `json:"refresh,omitempty"`
}

// file is what a vault's file has.
type file struct {
	Grants []*grant `json:"grants"`
}

// maxGrants is how many grants a vault keeps of an endpoint: the last ones it gave or refreshed.
const maxGrants = 16

// New is a vault of endpoints' tokens, in the file at path, which it makes if there is none.
func New(path string, endpoints []Endpoint, log *slog.Logger) (*Vault, error) {
	v := &Vault{endpoints: endpoints, path: path, log: log}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("vault %s: other users may read it, or write to it: want mode 600", path)
	}
	_, err := v.load()
	return v, err
}

// Has reports whether address, a host and port, is that of an endpoint: a connection to it must not pass uninspected.
func (v *Vault) Has(address string) bool {
	return slices.ContainsFunc(v.endpoints, func(e Endpoint) bool { return hostPort(e.URL) == address })
}

func (v *Vault) load() (*file, error) {
	f := &file{}
	b, err := os.ReadFile(v.path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err == nil {
		err = json.Unmarshal(b, f)
	}
	if err != nil {
		return nil, fmt.Errorf("vault %s: %w", v.path, err)
	}
	return f, nil
}

// save replaces the vault's file at once.
// The caller has the lock.
func (v *Vault) save(f *file) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(v.path), filepath.Base(v.path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), v.path)
}

// lock waits for the vault's lock, which another brig, or another request, may have.
func (v *Vault) lock(ctx context.Context) (unlock func(), err error) {
	f, err := os.OpenFile(v.path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, err
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		}
	}
}

// find is the token whose stand-in is s, with its grant and the grant's endpoint, if the vault still has that one.
func (v *Vault) find(f *file, s string) (*grant, token, *Endpoint) {
	for _, g := range f.Grants {
		for _, t := range g.Tokens {
			if t.StandIn != s {
				continue
			}
			for i, e := range v.endpoints {
				if e.URL.String() == g.Endpoint {
					return g, t, &v.endpoints[i]
				}
			}
		}
	}
	return nil, token{}, nil
}

// keep puts values, by where they are, in g, or in a new grant of e's without one, and returns their stand-ins.
func (f *file) keep(e *Endpoint, g *grant, values map[string]token) map[string]string {
	if g == nil {
		g = &grant{Endpoint: e.URL.String(), Tokens: map[string]token{}}
	} else {
		f.Grants = slices.DeleteFunc(f.Grants, func(other *grant) bool { return other == g })
	}
	// The last one is the last used.
	f.Grants = append(f.Grants, g)
	of := func(other *grant) bool { return other.Endpoint == g.Endpoint }
	n := 0
	for _, other := range f.Grants {
		if of(other) {
			n++
		}
	}
	if n > maxGrants {
		i := slices.IndexFunc(f.Grants, of)
		f.Grants = slices.Delete(f.Grants, i, i+1)
	}
	g.Updated = time.Now().UTC().Truncate(time.Second)
	standIns := map[string]string{}
	for where, t := range values {
		if t.StandIn = g.Tokens[where].StandIn; t.StandIn == "" {
			t.StandIn = newStandIn(t.Value)
		}
		g.Tokens[where] = t
		standIns[where] = t.StandIn
	}
	return standIns
}

// mark is in every stand-in.
const mark = "brig"

var prefixRE = regexp.MustCompile(`^([a-z]+[0-9]*[-_]){1,4}`)

// newStandIn is a stand-in for value, with its prefix, such as sk-ant-oat01-, which clients may look at.
func newStandIn(value string) string {
	return prefixRE.FindString(value) + mark + rand.Text()
}
