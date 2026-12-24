// Brig-git is a plugin for git: it says what the sandbox's git requests are, over HTTP and SSH, and which refs a push updates, before the server gets any of it.
//
//	brig run --plugin /usr/local/bin/brig-git --rules rules.yaml
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/api/plugin"
)

func main() { plugin.Main(git{}) }

type git struct{}

func (git) Info() plugin.Info {
	return plugin.Info{Name: "git", Hosts: []string{"*"}, SSH: true}
}

func (git) Sign(context.Context, *plugin.Sign) (*plugin.Signature, error) {
	return nil, errors.New("git doesn't sign")
}

func (git) Classify(_ context.Context, c *plugin.Classify) (*plugin.Classification, error) {
	if c.SSH != nil {
		return classifySSH(c)
	}
	return classifyHTTP(c)
}

// Git's programs on a server.
const (
	uploadPack  = "git-upload-pack"
	receivePack = "git-receive-pack"
)

// Actions.
const (
	fetch     = "fetch"
	startPush = "receive-pack"
	push      = "push"
)

// maxDecoded is the most of a push in gzip that the plugin decodes.
const maxDecoded = 1 << 20

// classifyHTTP says what git's smart HTTP requests are: GET REPO/info/refs?service=PROGRAM, and POST REPO/PROGRAM.
func classifyHTTP(c *plugin.Classify) (*plugin.Classification, error) {
	u, err := url.Parse(c.HTTP.URL)
	if err != nil {
		return nil, err
	}
	if repo, ok := strings.CutSuffix(u.Path, "/info/refs"); ok && c.HTTP.Method == http.MethodGet {
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return nil, err
		}
		if err := checkRepo(repo); err != nil {
			return nil, err
		}
		switch services := query["service"]; {
		case len(services) > 1:
			return nil, errors.New("more than one service")
		case len(services) == 0:
		case services[0] == uploadPack:
			return &plugin.Classification{Action: fetch, Resource: repo}, nil
		case services[0] == receivePack:
			return &plugin.Classification{Action: startPush, Resource: repo}, nil
		}
		return nil, nil
	}
	if c.HTTP.Method != http.MethodPost {
		return nil, nil
	}
	if repo, ok := strings.CutSuffix(u.Path, "/"+uploadPack); ok {
		if err := checkRepo(repo); err != nil {
			return nil, err
		}
		return &plugin.Classification{Action: fetch, Resource: repo}, nil
	}
	repo, ok := strings.CutSuffix(u.Path, "/"+receivePack)
	if !ok {
		return nil, nil
	}
	if err := checkRepo(repo); err != nil {
		return nil, err
	}
	body := c.Body
	switch encodings := c.HTTP.Header.Values("Content-Encoding"); {
	case len(encodings) == 0:
	case len(encodings) == 1 && encodings[0] == "gzip":
		if body, err = gunzip(body); err != nil {
			return nil, err
		}
		if c.EOF && len(body) == 0 {
			return nil, errors.New("a push with nothing in its gzip")
		}
	default:
		return nil, errors.New("a push must be plain, or in gzip")
	}
	return classifyPush(repo, body, c.EOF)
}

// gunzip is the start of what b, the start of data in gzip, has.
// It must be one member: servers differ on whether they read others.
func gunzip(b []byte) ([]byte, error) {
	r := bytes.NewReader(b)
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil
	}
	z.Multistream(false)
	// Its error is that b is cut short, or bad: what comes before is there.
	out, err := io.ReadAll(io.LimitReader(z, maxDecoded))
	if err == nil && len(out) < maxDecoded && r.Len() > 0 {
		return nil, errors.New("a push with more than one gzip member")
	}
	return out, nil
}

// classifySSH says what git's commands over SSH are: PROGRAM REPO, or git PROGRAM REPO without its git-.
func classifySSH(c *plugin.Classify) (*plugin.Classification, error) {
	argv := c.SSH.Argv
	if c.SSH.Request != decide.SSHExec {
		return nil, nil
	}
	if len(argv) == 3 && argv[0] == "git" {
		argv = []string{"git-" + argv[1], argv[2]}
	}
	if len(argv) != 2 || strings.HasPrefix(argv[1], "-") {
		return nil, nil
	}
	repo := argv[1]
	if argv[0] == uploadPack || argv[0] == receivePack {
		if err := checkRepo(repo); err != nil {
			return nil, err
		}
	}
	switch argv[0] {
	case uploadPack:
		return &plugin.Classification{Action: fetch, Resource: repo}, nil
	case receivePack:
		if len(c.Body) == 0 && !c.EOF {
			return &plugin.Classification{Action: startPush, Resource: repo, More: true}, nil
		}
		return classifyPush(repo, c.Body, c.EOF)
	}
	return nil, nil
}

// checkRepo refuses a path with ., .. or an empty part, which leads elsewhere than it seems to a rule.
func checkRepo(repo string) error {
	clean := path.Clean(repo)
	if repo != "" && repo != clean && repo != clean+"/" || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("the repository's path %q isn't plain", repo)
	}
	return nil
}

// updates is a push's data.
type updates struct {
	Updates      []update `json:"updates"`
	Capabilities []string `json:"capabilities"`
}

// update is a ref that a push updates, from one object to another.
type update struct {
	Ref    string `json:"ref"`
	Old    string `json:"old"`
	New    string `json:"new"`
	Create bool   `json:"create"`
	Delete bool   `json:"delete"`
}

// classifyPush says what a push to repo updates, from the start of what the client sends, b, or asks for more.
func classifyPush(repo string, b []byte, eof bool) (*plugin.Classification, error) {
	p, done, err := parseCommands(b)
	if err != nil {
		return nil, err
	}
	// A client that has nothing to push may send nothing.
	if !done && eof && len(b) > 0 {
		return nil, errors.New("a push that ends before its commands do")
	}
	return &plugin.Classification{Action: push, Resource: repo, Data: p, More: !done && !eof}, nil
}

var (
	shallowRE = regexp.MustCompile(`^shallow [0-9a-f]+$`)
	// commandRE is stricter than servers are, for them to see the same ref.
	commandRE = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64}) ([0-9a-f]{40}|[0-9a-f]{64}) (refs/[^\x00-\x20\x7f~^:?*\[\\]+)$`)
)

// parseCommands reads a push's commands, the start of b, and says whether it has them all:
//
//	*shallow command NUL capabilities *command flush
//
// each in a pkt-line, with its length in hex, but flush, which is 0000.
func parseCommands(b []byte) (p updates, done bool, err error) {
	p = updates{Updates: []update{}, Capabilities: []string{}}
	for {
		if len(b) < 4 {
			return p, false, nil
		}
		if string(b[:4]) == "0000" {
			return p, true, nil
		}
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		if err != nil || n <= 4 {
			return p, false, fmt.Errorf("bad pkt-line %q in a push", b[:4])
		}
		if uint64(len(b)) < n {
			return p, false, nil
		}
		line := strings.TrimSuffix(string(b[4:n]), "\n")
		b = b[n:]
		if shallowRE.MatchString(line) {
			continue
		}
		if len(p.Updates) == 0 {
			var capabilities string
			line, capabilities, _ = strings.Cut(line, "\x00")
			p.Capabilities = strings.Fields(capabilities)
		}
		if line == "push-cert" {
			return p, false, errors.New("signed pushes are not allowed")
		}
		m := commandRE.FindStringSubmatch(line)
		if m == nil || !utf8.ValidString(line) || strings.Contains(m[3], "..") || strings.Contains(m[3], "//") {
			return p, false, fmt.Errorf("bad command %q in a push", line)
		}
		p.Updates = append(p.Updates, update{Ref: m[3], Old: m[1], New: m[2], Create: zero(m[1]), Delete: zero(m[2])})
	}
}

func zero(id string) bool { return strings.Trim(id, "0") == "" }
