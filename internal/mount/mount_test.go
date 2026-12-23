package mount

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/internal/sandbox"
)

func TestParse(t *testing.T) {
	for arg, want := range map[string]sandbox.Mount{
		"/src":                 {Source: "/src", Target: "/src"},
		"/src:ro":              {Source: "/src", Target: "/src", ReadOnly: true},
		"/src:rw":              {Source: "/src", Target: "/src"},
		"/src:/work":           {Source: "/src", Target: "/work"},
		"/src/../a:/b/../c:ro": {Source: "/a", Target: "/c", ReadOnly: true},
		"/src:/process":        {Source: "/src", Target: "/process"},
	} {
		if got, err := Parse(arg); err != nil || got != want {
			t.Errorf("%q: got %+v, %v, want %+v", arg, got, err, want)
		}
	}
	for _, arg := range []string{"", ":/work", "/src:work", "/src:/", "/src:/proc", "/src:/dev/x", "/src:/a/../sys", "/src:/a:/b", "/", "/proc"} {
		if m, err := Parse(arg); err == nil {
			t.Errorf("%q: got %+v, want an error", arg, m)
		}
	}
}

func TestParseAll(t *testing.T) {
	if ms, err := ParseAll([]string{"/a", "/b:/c"}); err != nil || len(ms) != 2 {
		t.Errorf("got %+v, %v", ms, err)
	}
	for _, args := range [][]string{{"/a", "/b:/a/"}, {"/a", "/b:c"}} {
		if _, err := ParseAll(args); err == nil {
			t.Errorf("%q: want an error", args)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"/src:/work:ro", "/src", ":", "/a:/../proc/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, arg string) {
		m, err := Parse(arg)
		if err != nil {
			return
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(m.Target, "/"), "/")
		if !filepath.IsAbs(m.Target) || filepath.Clean(m.Target) != m.Target || first == "" || first == "proc" || first == "sys" || first == "dev" {
			t.Errorf("%q: on %q", arg, m.Target)
		}
	})
}

func TestCheck(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"work/sub", "state/run", "other"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{"to-state": "state", "loop": "loop"} {
		if err := os.Symlink(filepath.Join(root, to), filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	at := func(p string) string { return filepath.Join(root, p) }

	for _, c := range []struct{ path, protected, want string }{
		{"work", "state", ""},
		{"work/sub", "state/run", ""},
		{"state/run", "state/other", ""},
		{"work", "work2/file", ""},
		{"state", "state", "holds"},
		{"state", "state/run", "holds"},
		{"state/run", "state", "is in"},
		// A file that doesn't exist yet, such as a log.
		{"work", "work/new/log", "holds"},
		// Through a link, on either side.
		{"to-state", "state/run", "holds"},
		{"state", "to-state/run", "holds"},
		{"to-state/run", "state", "is in"},
	} {
		err := Check(at(c.path), []string{"", at("other"), at(c.protected)})
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s, protecting %s: %v, want %q", c.path, c.protected, err, c.want)
		}
	}
	if Check(at("loop"), nil) == nil || Check(at("work"), []string{at("loop")}) == nil {
		t.Error("a path that can't be resolved: no error")
	}
}
