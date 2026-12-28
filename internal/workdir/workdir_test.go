package workdir

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestNew(t *testing.T) {
	base := filepath.Join(t.TempDir(), "brig")
	a, err := newIn(base)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newIn(base)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(a.Path) || a.Path == b.Path {
		t.Fatalf("directories %s and %s", a.Path, b.Path)
	}
	for _, path := range []string{base, a.Path} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode %v, %v", path, fi.Mode(), err)
		}
	}

	// As if the brig of a had died, with files.
	if err := os.WriteFile(filepath.Join(a.Path, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a.lock.Close()
	if err := os.WriteFile(filepath.Join(base, prefix+"gone"+lockSuffix), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := newIn(base)
	if err != nil {
		t.Fatal(err)
	}
	if exists(a.Path) || !exists(b.Path) {
		t.Errorf("after a sweep, the dead brig's is there: %v, the live one's: %v", exists(a.Path), exists(b.Path))
	}

	for _, d := range []*Dir{b, c} {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	}
	left, err := os.ReadDir(base)
	if err != nil || len(left) != 1 || left[0].Name() != lockName {
		t.Errorf("left: %v, %v", left, err)
	}
}

func TestBaseRefused(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o711); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{link, file, open, filepath.Join(dir, "no", "parent")} {
		if _, err := newIn(base); err == nil {
			t.Errorf("%s: accepted", base)
		}
	}
}

func TestParseMounts(t *testing.T) {
	const info = `22 1 0:21 / / rw - ext4 /dev/sda rw
30 22 0:30 / /run/brig/run-1 rw - tmpfs tmpfs rw
31 30 0:31 / /run/brig/run-1/a\040b rw - tmpfs tmpfs rw
32 22 0:32 / /run/brig/run-12 rw - tmpfs tmpfs rw
short line
`
	want := []string{"/run/brig/run-1", "/run/brig/run-1/a b"}
	if got := parseMounts(info, "/run/brig/run-1"); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestUnescape(t *testing.T) {
	for in, want := range map[string]string{`a\040b`: "a b", `a\134`: `a\`, `a\04`: `a\04`, `a\999`: `a\999`} {
		if got := unescape(in); got != want {
			t.Errorf("unescape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOneMount(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := oneMount(dir); err != nil {
		t.Error(err)
	}
	// Where something is always mounted, such as /dev/pts.
	if err := oneMount("/dev"); err == nil {
		t.Error("/dev: one mount")
	}
}

func TestRemoveLink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(real, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Remove(filepath.Join(dir, "link", "run")); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(filepath.Join(real, "run")); err == nil {
		t.Error("it is still there")
	}
}
