package plugins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/api/plugin"
)

// fake is a plugin that says what a request's body is, and signs with its hash.
type fake struct{ name string }

func (f fake) Info() plugin.Info {
	return plugin.Info{Name: f.name, Hosts: []string{"*.Test"}, Sign: true, SSH: true, Env: []string{"FAKE=1"}}
}

func (fake) Classify(ctx context.Context, c *plugin.Classify) (*plugin.Classification, error) {
	switch {
	case c.Host == "quiet.test":
		return nil, nil
	case c.Host == "slow.test":
		<-ctx.Done()
		fmt.Fprintln(os.Stderr, "gave up")
		return nil, ctx.Err()
	case c.Host == "exit.test":
		os.Exit(3)
	case c.SSH != nil && c.SSH.Command == "none":
		return nil, nil
	case c.SSH != nil && (len(c.Body) >= 5 || c.SSH.Command == "quick"):
		return &plugin.Classification{Action: c.SSH.Command + " " + string(c.Body)}, nil
	case !c.EOF || c.Host == "greedy.test":
		if c.SSH != nil {
			return &plugin.Classification{Action: c.SSH.Command, More: true}, nil
		}
		return &plugin.Classification{More: true}, nil
	}
	return &plugin.Classification{Action: string(c.Body), Data: map[string]any{"length": len(c.Body)}, NoSign: c.Host == "nosign.test"}, nil
}

func (fake) Sign(_ context.Context, s *plugin.Sign) (*plugin.Signature, error) {
	if s.BodySHA256 == "" {
		return &plugin.Signature{NeedBodySHA256: true}, nil
	}
	return &plugin.Signature{Header: map[string][]string{"x-sig": {s.API.Action + " " + s.BodySHA256}}, Del: []string{"X-Placeholder"}}, nil
}

// TestMain runs the test binary as the plugin that TEST_PLUGIN names.
func TestMain(m *testing.M) {
	switch name := os.Getenv("TEST_PLUGIN"); name {
	case "":
		os.Exit(m.Run())
	case "old":
		fmt.Println(`{"id":1,"result":{"version":0,"name":"old"}}`)
		io.Copy(io.Discard, os.Stdin)
	case "garbage":
		fmt.Println("hello")
		io.Copy(io.Discard, os.Stdin)
	case "badhost":
		fmt.Printf(`{"id":1,"result":{"version":%d,"name":"a","hosts":["a b"]}}`, plugin.Version)
		io.Copy(io.Discard, os.Stdin)
	default:
		fmt.Fprint(os.Stderr, "starting\n", strings.Repeat("x", 100<<10), "\n")
		plugin.Main(fake{name})
	}
}

func startFake(t *testing.T, log io.Writer) *Process {
	t.Helper()
	t.Setenv("TEST_PLUGIN", "fake")
	p, err := Start(t.Context(), executable(t), slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func executable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func hexSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestProcess(t *testing.T) {
	var log strings.Builder
	p := startFake(t, &log)
	if p.Name() != "fake" || !p.Signs() || !p.Matches("a.test") || p.Matches("a.example") || p.Env()[0] != "FAKE=1" {
		t.Errorf("%+v", p)
	}

	for host, signer := range map[string]Plugin{"a.test": p, "nosign.test": nil} {
		for _, body := range []string{"", "hi", strings.Repeat("x", maxBody)} {
			r := httptest.NewRequest("POST", "https://"+host+"/", strings.NewReader(body))
			r.ContentLength = -1
			r.Header.Set("X-Placeholder", "x")
			api, got, err := Set{p}.Classify(r, host, 443, r.URL.String())
			if err != nil || got != signer || api.Plugin != "fake" || api.Action != body || (api.Signer == "fake") != (signer != nil) {
				t.Fatalf("%s: %.50v, %v, %v", host, api, got, err)
			}
			if signer != nil {
				if err := signer.Sign(t.Context(), r, api); err != nil {
					t.Fatal(err)
				}
				if r.Header.Get("X-Sig") != body+" "+hexSHA256(body) || r.Header.Get("X-Placeholder") != "" || r.ContentLength != int64(len(body)) {
					t.Errorf("signed: %.100v, length %d", r.Header, r.ContentLength)
				}
			}
			if b, err := io.ReadAll(r.Body); err != nil || string(b) != body {
				t.Errorf("%s: %d bytes left, %v", host, len(b), err)
			}
			r.Body.Close()
			if len(hashing) != 0 {
				t.Errorf("%d bodies kept", len(hashing))
			}
		}
	}

	// Another plugin tells if the first has nothing to say, which still signs.
	r := httptest.NewRequest("GET", "https://quiet.test/", nil)
	if api, got, err := (Set{p, Headers{}}).Classify(r, "quiet.test", 443, ""); err != nil || got != p || api.Plugin != "" || api.Signer != "fake" {
		t.Errorf("quiet: %+v, %v, %v", api, got, err)
	}
	// Nor does another plugin's word keep the one that signs from refusing.
	refuse := told{name: "refuse", signs: true, err: errors.New("no")}
	say := told{name: "say", c: &plugin.Classification{Action: "x"}}
	unsigned := told{name: "unsigned", signs: true, c: &plugin.Classification{NoSign: true}}
	for _, c := range []struct {
		s              Set
		plugin, signer string
		fails          bool
	}{
		{Set{say, refuse}, "", "", true},
		{Set{say, unsigned}, "say", "", false},
		{Set{say, unsigned, Headers{{Host: "quiet.test"}}}, "say", "headers", false},
	} {
		api, _, err := c.s.Classify(r, "quiet.test", 443, "")
		if (err != nil) != c.fails || err == nil && (api.Plugin != c.plugin || api.Signer != c.signer) {
			t.Errorf("%v: %+v, %v", c.s.Names(), api, err)
		}
	}
	// No plugin is about this one.
	if api, got, err := (Set{p}).Classify(r, "a.example", 443, ""); err != nil || got != nil || api == nil {
		t.Errorf("another host: %+v, %v, %v", api, got, err)
	}

	for body, want := range map[string]string{"hi": "more of a body than there is", strings.Repeat("x", maxBody+1): "more than 1 MiB"} {
		r := httptest.NewRequest("POST", "https://greedy.test/", strings.NewReader(body))
		if _, _, err := (Set{p}).Classify(r, "greedy.test", 443, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("greedy: %v, want %s", err, want)
		}
	}
	r = httptest.NewRequest("POST", "https://a.test/", io.LimitReader(zeros{}, maxHashed+1))
	if _, err := hashBody(r); err == nil {
		t.Error("hashed a body over 64 MiB")
	}
	r.Body.Close()

	p.Close()
	for _, want := range []string{"plugin=fake", "sha256=", "stderr=starting", "stderr=" + strings.Repeat("x", 100)} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("no %.20s in the log", want)
		}
	}
}

func TestClassifySSH(t *testing.T) {
	p := startFake(t, io.Discard)
	s := Set{Headers{}, p}
	for _, c := range []struct{ host, command, action, plugin string }{
		{"a.test", "quick", "quick ", "fake"},
		{"a.test", "none", "", ""},
		{"a.example", "quick", "", ""},
	} {
		api, input, err := s.ClassifySSH(t.Context(), c.host, 22, &decide.SSHOp{Command: c.command})
		if err != nil || input != nil || api.Action != c.action || api.Plugin != c.plugin {
			t.Errorf("%+v: %+v, %v", c, api, err)
		}
	}

	api, input, err := s.ClassifySSH(t.Context(), "a.test", 22, &decide.SSHOp{Command: "slow"})
	if err != nil || input == nil || api.Action != "slow" {
		t.Fatalf("%+v, %v", api, err)
	}
	api, in, err := input(iotest.OneByteReader(strings.NewReader("input, and more")))
	if err != nil || api.Action != "slow input" {
		t.Fatalf("%+v, %v", api, err)
	}
	if b, err := io.ReadAll(in); err != nil || string(b) != "input, and more" {
		t.Errorf("left: %q, %v", b, err)
	}

	_, input, err = s.ClassifySSH(t.Context(), "greedy.test", 22, &decide.SSHOp{Command: "slow"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := input(strings.NewReader("in")); err == nil {
		t.Error("too little input: no error")
	}
}

// told is a plugin about every host that says c, or fails.
type told struct {
	Headers
	name  string
	signs bool
	c     *plugin.Classification
	err   error
}

func (p told) Name() string      { return p.name }
func (told) Matches(string) bool { return true }
func (p told) Signs() bool       { return p.signs }

func (p told) Classify(context.Context, *plugin.Classify) (*plugin.Classification, error) {
	return p.c, p.err
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestProcessEnds(t *testing.T) {
	p := startFake(t, io.Discard)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := p.Classify(ctx, &plugin.Classify{Host: "slow.test"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("slow: %v", err)
	}
	for range 2 {
		if _, err := p.Classify(t.Context(), &plugin.Classify{Host: "exit.test"}); err == nil || !strings.Contains(err.Error(), "exit status 3") {
			t.Errorf("ended: %v", err)
		}
	}
	if len(p.pending) != 0 {
		t.Errorf("%d calls pending", len(p.pending))
	}
}

func TestStartFails(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	exe := executable(t)
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ plugin, spec, want string }{
		{"fake", "/nonexistent", "no such file"},
		{"fake", exe + "@sha256:" + strings.Repeat("0", 64), "its SHA-256 is " + hexSHA256(string(b))},
		{"old", exe, "version 0"},
		{"garbage", exe, "invalid character"},
		{"badhost", exe, "bad host"},
		{"Bad Name", exe, "bad name"},
	} {
		t.Setenv("TEST_PLUGIN", c.plugin)
		if _, err := Start(t.Context(), c.spec, log); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %s", c.plugin, err, c.want)
		}
	}
	t.Setenv("TEST_PLUGIN", "fake")
	p, err := Start(t.Context(), exe+"@sha256:"+hexSHA256(string(b)), log)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
}
