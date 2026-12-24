package image

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wantRoot skips a test that only root can do, on a file system that isn't an overlayfs: e2e/image.sh runs it.
func wantRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("not root")
	}
}

// tree makes files in a new directory, by their paths: directories end with /, and links' content starts with "-> ".
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, ok := strings.CutPrefix(content, "-> "); ok {
			err = os.Symlink(target, p)
		} else if strings.HasSuffix(name, "/") {
			err = os.MkdirAll(p, 0o755)
		} else {
			err = os.WriteFile(p, []byte(content), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openTree(t *testing.T, dir string) *os.File {
	t.Helper()
	root, err := openRootfs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestOpenIn(t *testing.T) {
	root := openTree(t, tree(t, map[string]string{
		"etc/passwd": "the image's", "abs": "-> /etc/passwd", "up": "-> ../../../../etc", "proc": "-> /proc/self/root",
	}))
	for _, p := range []string{"/etc/passwd", "../../etc/passwd", "abs", "up/passwd"} {
		f, err := openIn(root, p, os.O_RDONLY)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		if b, _ := io.ReadAll(f); string(b) != "the image's" {
			t.Errorf("%s: %q", p, b)
		}
		f.Close()
	}
	if _, err := openIn(root, "proc/etc", os.O_RDONLY); err == nil {
		t.Error("out of the root: no error")
	}
}

func TestMakeDir(t *testing.T) {
	dir := tree(t, map[string]string{"var/run": "-> /run", "run/": "", "dangling": "-> /none", "file": ""})
	root := openTree(t, dir)
	me := owner{os.Getuid(), os.Getgid()}
	for p, want := range map[string]string{"/var/run/a/b": "run/a/b", "/": ".", "/run": "run", "/x/../y": "y"} {
		d, err := makeDir(root, p, me)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		a, _ := d.Stat(".")
		if b, err := os.Stat(filepath.Join(dir, want)); err != nil || !os.SameFile(a, b) {
			t.Errorf("%s isn't %s: %v", p, want, err)
		}
		d.Close()
	}
	for _, p := range []string{"/dangling/x", "/file/x", "/file"} {
		if _, err := makeDir(root, p, me); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
}

func TestLookupUser(t *testing.T) {
	root := openTree(t, tree(t, map[string]string{
		"etc/passwd": "# a comment\nroot:x:0:0:root:/root:/bin/sh\napp:x:1000:1001::/home/app:/bin/sh\nbad:x:one:1::/:\nbadgroup:x:5:one::/:\nnogroup:x:6\n",
		"etc/group":  "root:x:0:\nstaff:x:50:\nbad:x::\n",
	}))
	empty := openTree(t, t.TempDir())
	for _, c := range []struct {
		root *os.File
		spec string
		want owner
		home string
	}{
		{root, "", owner{0, 0}, "/root"},
		{root, "app", owner{1000, 1001}, "/home/app"},
		{root, "1000", owner{1000, 1001}, "/home/app"},
		{root, "app:staff", owner{1000, 50}, "/home/app"},
		{root, "2000", owner{2000, 0}, "/"},
		{root, "2000:2001", owner{2000, 2001}, "/"},
		{root, "root:staff", owner{0, 50}, "/root"},
		{empty, "", owner{0, 0}, "/root"},
		{empty, "7:8", owner{7, 8}, "/"},
	} {
		if got, home, err := lookupUser(c.root, c.spec); err != nil || got != c.want || home != c.home {
			t.Errorf("%q: %v, %s, %v; want %v, %s", c.spec, got, home, err, c.want, c.home)
		}
	}
	// None is root for want of better.
	for _, spec := range []string{"nobody", "app:nogroup", "app:", "bad", "badgroup", "app:bad", "-1", "4294967295", "4294967296"} {
		if got, _, err := lookupUser(root, spec); err == nil {
			t.Errorf("%q: %v, no error", spec, got)
		}
	}
	if _, _, err := lookupUser(empty, "app"); err == nil {
		t.Error("app, with no /etc/passwd: no error")
	}
}
