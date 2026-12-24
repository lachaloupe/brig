package action

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/lachaloupe/brig/internal/policy"
)

const param = `[A-Za-z_][A-Za-z0-9_-]{0,63}`

var (
	paramRE  = regexp.MustCompile(`^` + param + `$`)
	argRE    = regexp.MustCompile(`\{(` + param + `)\}`)
	wholeRE  = regexp.MustCompile(`^\{(` + param + `)\}$`)
	spreadRE = regexp.MustCompile(`^\{(` + param + `)\.\.\.\}$`)
)

// argNames are the names of the arguments in t.
func argNames(t string) []string {
	var names []string
	for _, m := range argRE.FindAllStringSubmatch(t, -1) {
		names = append(names, m[1])
	}
	return names
}

// expand is t with its arguments, each as escape has it.
func expand(t string, args map[string]any, escape func(string) string) string {
	return argRE.ReplaceAllStringFunc(t, func(m string) string { return escape(str(args[m[1:len(m)-1]])) })
}

func same(s string) string { return s }

// str is an argument as a string.
func str(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

// call is an action with its arguments: exactly what brig does.
type call struct {
	// host is the server's.
	host string
	// does says what it does, for the log.
	does string
	ssh  *sshCall
	http *httpCall
	// sandbox has its arguments in it.
	sandbox *Sandbox
}

type sshCall struct {
	user, host     string
	port           uint16
	command, stdin string
}

type httpCall struct {
	method string
	url    *url.URL
	header http.Header
	body   []byte
}

// call checks args, and is a with them.
func (a *Action) call(args map[string]any) (*call, error) {
	if err := a.checkArgs(args); err != nil {
		return nil, err
	}
	if a.SSH != nil {
		return a.sshCall(args)
	}
	if sb := a.Sandbox; sb != nil {
		words, err := a.words(sb.Args, args)
		if err != nil {
			return nil, err
		}
		return &call{
			does:    strings.TrimSpace("brig run " + sb.Profile + " " + policy.QuoteCommand(words)),
			sandbox: &Sandbox{Profile: sb.Profile, Args: words, Background: sb.Background},
		}, nil
	}
	return a.httpCall(args)
}

func (a *Action) sshCall(args map[string]any) (*call, error) {
	s := a.SSH
	to := expand(s.To, args, same)
	user, host, port, err := parseServer(to)
	if err != nil {
		return nil, err
	}
	words, err := a.words(s.Argv, args)
	if err != nil {
		return nil, err
	}
	command := policy.QuoteCommand(words)
	does := command
	if s.Script != "" {
		sum := sha256.Sum256([]byte(s.Script))
		does = "<script sha256:" + hex.EncodeToString(sum[:4]) + "> " + command
		command = strings.TrimSpace(policy.QuoteCommand([]string{"sh", "-c", s.Script, "brig"}) + " " + command)
	}
	return &call{host: host, does: to + " " + does, ssh: &sshCall{user, host, port, command, expand(s.Stdin, args, same)}}, nil
}

// words are templates with their arguments: a word that is only an optional argument that isn't given is none.
func (a *Action) words(templates []string, args map[string]any) ([]string, error) {
	words := []string{}
	add := func(t, word string, names []string) error {
		// It would be an option, that may do anything.
		if strings.HasPrefix(word, "-") && !strings.HasPrefix(t, "-") {
			for _, name := range names {
				if !a.Params[name].constrained() {
					return fmt.Errorf("%s: it starts with -, which only a parameter with a pattern, an enum or a minimum may", name)
				}
			}
		}
		words = append(words, word)
		return nil
	}
	for _, t := range templates {
		if m := spreadRE.FindStringSubmatch(t); m != nil {
			items, _ := args[m[1]].([]any)
			for _, item := range items {
				if err := add(t, str(item), m[1:]); err != nil {
					return nil, err
				}
			}
			continue
		}
		if m := wholeRE.FindStringSubmatch(t); m != nil && args[m[1]] == nil {
			continue
		}
		if err := add(t, expand(t, args, same), argNames(t)); err != nil {
			return nil, err
		}
	}
	return words, nil
}

// parseServer parses USER@HOST[:PORT].
func parseServer(s string) (user, host string, port uint16, err error) {
	user, host, _ = strings.Cut(s, "@")
	port = 22
	if h, p, err := net.SplitHostPort(host); err == nil {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", "", 0, fmt.Errorf("%q: bad port", s)
		}
		host, port = h, uint16(n)
	}
	_, notIP := netip.ParseAddr(host)
	if user == "" || strings.ContainsAny(user, " \t\r\n") || !policy.IsName(host) && notIP != nil {
		return "", "", 0, fmt.Errorf("%q: want USER@HOST[:PORT], with the host in lower case", s)
	}
	return user, host, port, nil
}

func (a *Action) httpCall(args map[string]any) (*call, error) {
	h := a.HTTP
	for _, name := range argNames(urlRE.FindStringSubmatch(h.URL)[2]) {
		if args[name] == "" {
			return nil, fmt.Errorf("%s: empty, in the URL's path", name)
		}
	}
	u, err := url.Parse(expand(h.URL, args, escape))
	if err != nil {
		return nil, err
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if _, err := policy.CleanPath(u.EscapedPath()); err != nil {
		return nil, fmt.Errorf("the URL: %w", err)
	}
	if host := u.Hostname(); !policy.IsName(host) {
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("the URL: %q isn't a host in lower case", host)
		}
	}
	c := &httpCall{method: h.Method, url: u, header: http.Header{}}
	for name, value := range h.Header {
		v := expand(value, args, same)
		if strings.ContainsFunc(v, unicode.IsControl) {
			return nil, fmt.Errorf("header %s: a control character", name)
		}
		c.header.Set(name, v)
	}
	switch {
	case h.JSON != nil:
		v, ok := fill(h.JSON, args)
		if !ok {
			return nil, errors.New("no body")
		}
		c.body = []byte(toJSON(v))
		c.header.Set("Content-Type", "application/json")
	case h.Form != nil:
		form := url.Values{}
		for name, t := range h.Form {
			if m := wholeRE.FindStringSubmatch(t); m == nil || args[m[1]] != nil {
				form.Set(name, expand(t, args, same))
			}
		}
		c.body = []byte(form.Encode())
		c.header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return &call{host: u.Hostname(), does: h.Method + " " + u.String(), http: c}, nil
}

// fill is t, a JSON template, with its arguments: a string that is only one is the argument, or no value if it isn't given.
func fill(t any, args map[string]any) (any, bool) {
	switch t := t.(type) {
	case string:
		if m := wholeRE.FindStringSubmatch(t); m != nil {
			v, ok := args[m[1]]
			return v, ok
		}
		return expand(t, args, same), true
	case map[string]any:
		out := map[string]any{}
		for name, v := range t {
			if v, ok := fill(v, args); ok {
				out[name] = v
			}
		}
		return out, true
	case []any:
		out := []any{}
		for _, v := range t {
			if v, ok := fill(v, args); ok {
				out = append(out, v)
			}
		}
		return out, true
	}
	return t, true
}

// escape escapes every byte of s but the unreserved characters (RFC 3986), for anywhere in a URL.
func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}
