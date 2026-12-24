package mount

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWalk(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(p string) string { return filepath.Join(root, p) }
	for _, d := range []string{"work/sub", "etc", "real"} {
		if err := os.MkdirAll(at(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{
		// The operator's.
		"link": "real", "towork": at("work"), "through": "work/sub/../../etc", "loop": "loop",
		// A sandbox's.
		"work/abs": at("etc"), "work/rel": "../etc", "work/in": "sub", "work/gone": "nowhere",
	} {
		if err := os.Symlink(to, at(link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		path, want string
		through    bool
		err        string
	}{
		{"etc", "etc", false, ""},
		{"link/x/y", "real/x/y", false, ""},
		{"work", "work", true, ""},
		{"towork", "work", true, ""},
		{"work/sub", "work/sub", true, ""},
		{"towork/new/file", "work/new/file", true, ""},
		{"through", "etc", true, ""},
		{"work/abs", "", false, "is a link"},
		{"work/abs/passwd", "", false, "is a link"},
		{"work/rel", "", false, "is a link"},
		{"work/in", "", false, "is a link"},
		{"work/gone", "", false, "is a link"},
		{"loop", "", false, "too many links"},
	} {
		got, through, err := walk(at(c.path), []string{at("work")})
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %s, %v; want %s", c.path, got, err, c.err)
			}
		} else if err != nil || got != at(c.want) || through != c.through {
			t.Errorf("%s: %s, %v, %v; want %s, %v", c.path, got, through, err, c.want, c.through)
		}
		if err := CheckOwn([]string{"", at(c.path)}, []string{at("work")}); (err != nil) != (c.through || c.err != "") {
			t.Errorf("%s as brig's own: %v", c.path, err)
		}
	}
	if got, _, err := walk(at("work/abs"), nil); err != nil || got != at("etc") {
		t.Errorf("a trusted link: %s, %v", got, err)
	}
	if _, _, err := walk(at("etc"), []string{at("none")}); err == nil {
		t.Error("no error for a directory that is gone")
	}
}
