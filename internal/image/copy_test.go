package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/patternmatcher"
)

func matcher(t *testing.T, patterns ...string) *patternmatcher.PatternMatcher {
	t.Helper()
	m, err := patternmatcher.New(patterns)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// list is what dir has, in order: directories end with /, and links have their targets.
func list(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		name, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			name += "/"
		} else if target, err := os.Readlink(p); err == nil {
			name += "->" + target
		}
		names = append(names, name)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func TestMatch(t *testing.T) {
	c := copier{
		src:    openTree(t, tree(t, map[string]string{"a.txt": "", "b.txt": "", "c.md": "", "sub/d.txt": "", "secret.txt": "", "out": "-> /etc"})),
		ignore: matcher(t, "secret.txt"),
	}
	for pattern, want := range map[string][]string{
		"*.txt": {"a.txt", "b.txt"}, "/sub/*": {"sub/d.txt"}, "../a.txt": {"a.txt"}, "c.md": {"c.md"}, ".": {"."}, "/": {"."},
	} {
		if got, err := c.match(pattern); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v; want %v", pattern, got, err, want)
		}
	}
	for _, pattern := range []string{"secret.txt", "*.go", "out/pass*", "[", "secret*"} {
		if got, err := c.match(pattern); err == nil {
			t.Errorf("%s: %v, no error", pattern, got)
		}
	}
}

// copyTo copies as COPY does, to a new root with files, and returns the root's path and the hash.
func copyTo(t *testing.T, c copier, files map[string]string, dest string, patterns ...string) (string, string, error) {
	t.Helper()
	dir := tree(t, files)
	c.dst, c.hash = openTree(t, dir), newHash()
	if c.owner == nil {
		c.owner = &owner{os.Getuid(), os.Getgid()}
	}
	err := c.copy(patterns, dest)
	return dir, hex.EncodeToString(c.hash.Sum(nil)), err
}

func TestCopy(t *testing.T) {
	src := tree(t, map[string]string{
		"a": "a", "dir/b": "b", "dir/sub/c": "c", "dir/link": "-> /etc/passwd", "dir/skip/no": "", "dir/skip/yes": "", "to-a": "-> a",
	})
	if err := os.Chmod(filepath.Join(src, "a"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(src, "dir/sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	c := copier{src: openTree(t, src), ignore: matcher(t, "dir/skip", "!dir/skip/yes")}
	dirWant := []string{"b", "link->/etc/passwd", "skip/", "skip/yes", "sub/", "sub/c"}
	for _, test := range []struct {
		dest     string
		patterns []string
		files    map[string]string
		want     []string
	}{
		{"/x", []string{"a"}, nil, []string{"x"}},
		{"/x/", []string{"a"}, nil, []string{"x/", "x/a"}},
		{"/x", []string{"a"}, map[string]string{"x/": ""}, []string{"x/", "x/a"}},
		{"/x", []string{"a"}, map[string]string{"x": "old"}, []string{"x"}},
		{"/x", []string{"a"}, map[string]string{"x": "-> y", "y": ""}, []string{"x", "y"}},
		{"/", []string{"to-a"}, nil, []string{"to-a"}},
		{"/", []string{"dir"}, nil, dirWant},
		{"/", []string{"dir/"}, map[string]string{"sub/": "", "b": "old"}, dirWant},
		{"/run/x/", []string{"a"}, map[string]string{"run": "-> /var/run", "var/run/": ""}, []string{"run->/var/run", "var/", "var/run/", "var/run/x/", "var/run/x/a"}},
	} {
		dir, sum, err := copyTo(t, c, test.files, test.dest, test.patterns...)
		if err != nil {
			t.Errorf("%v to %s: %v", test.patterns, test.dest, err)
			continue
		}
		if got := list(t, dir); !slices.Equal(got, test.want) {
			t.Errorf("%v to %s: %v, want %v", test.patterns, test.dest, got, test.want)
		}
		// Hashed only, it is the same.
		only := c
		only.hash, only.owner = newHash(), &owner{}
		if err := only.copy(test.patterns, test.dest); err != nil || hex.EncodeToString(only.hash.Sum(nil)) != sum {
			t.Errorf("%v: another hash without a copy, %v", test.patterns, err)
		}
	}

	dir, _, err := copyTo(t, c, map[string]string{"sub/": ""}, "/", "dir", "a")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]fs.FileMode{"a": 0o750, "sub": fs.ModeDir | 0o755} {
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Mode() != want {
			t.Errorf("%s: %v, %v; want %v", name, fi.Mode(), err, want)
		}
	}
	mode := fileMode(0o4711)
	c.mode = &mode
	if dir, _, err = copyTo(t, c, nil, "/", "a"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "a")); err != nil || fi.Mode() != fs.ModeSetuid|0o711 {
		t.Errorf("--chmod: %v, %v", fi.Mode(), err)
	}
}

func TestCopyRefuses(t *testing.T) {
	src := tree(t, map[string]string{"a": "", "b": "", "dir/lib/x": "", "out": "-> ../../../etc/passwd", "sock/": ""})
	c := copier{src: openTree(t, src)}
	for _, test := range []struct {
		dest, want string
		patterns   []string
		files      map[string]string
	}{
		{"/x", "wants a directory", []string{"a", "b"}, nil},
		{"/", "no such file", []string{"out"}, nil},
		{"/", "no such file", []string{"none"}, nil},
		{"/x", "not empty", []string{"a"}, map[string]string{"x/a/full": ""}},
		// The image's /lib may be a link: a directory in its place would break it.
		{"/", "where the image has none", []string{"dir"}, map[string]string{"lib": "-> usr/lib", "usr/lib/": ""}},
	} {
		if _, _, err := copyTo(t, c, test.files, test.dest, test.patterns...); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%v to %s: %v, want %s", test.patterns, test.dest, err, test.want)
		}
	}
}

func TestHash(t *testing.T) {
	sum := func(files map[string]string) string {
		c := copier{src: openTree(t, tree(t, files)), hash: newHash(), owner: &owner{}}
		if err := c.copy([]string{"."}, "/"); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(c.hash.Sum(nil))
	}
	seen := map[string]int{}
	for i, files := range []map[string]string{
		{"a": "x"}, {"a": "y"}, {"b": "x"}, {"a": "-> x"}, {"a/": ""}, {"a": "x", "b": ""}, {"d/a": "x"}, {},
	} {
		if j, ok := seen[sum(files)]; ok {
			t.Errorf("%d and %d have the same hash", i, j)
		}
		seen[sum(files)] = i
	}
}

func TestAdd(t *testing.T) {
	archive := layerTar(t, tar.Header{Name: "d/f"}, tar.Header{Name: ".wh.x"})
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(archive)
	w.Close()
	src := tree(t, map[string]string{
		"a.tar": string(archive), "a.tgz": gz.String(), "text": "BZ", "a.xz": "\xfd7zXZ\x00",
		"cut.tgz": gz.String()[:40], "out.tar": string(layerTar(t, tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/tmp"}, tar.Header{Name: "l/x"})),
	})
	c := copier{src: openTree(t, src), unpack: true}
	for _, name := range []string{"a.tar", "a.tgz"} {
		dir, sum, err := copyTo(t, c, nil, "/x", name)
		// Not a layer: a whiteout is a file.
		if want := []string{"x/", "x/.wh.x", "x/d/", "x/d/f"}; err != nil || !slices.Equal(list(t, dir), want) {
			t.Errorf("%s: %v, %v; want %v", name, list(t, dir), err, want)
		}
		only := c
		only.hash, only.owner = newHash(), &owner{}
		if err := only.copy([]string{name}, "/x"); err != nil || hex.EncodeToString(only.hash.Sum(nil)) != sum {
			t.Errorf("%s: another hash without a copy, %v", name, err)
		}
	}
	if dir, _, err := copyTo(t, c, nil, "/x", "text"); err != nil || !slices.Equal(list(t, dir), []string{"x"}) {
		t.Errorf("not an archive: %v, %v", list(t, dir), err)
	}
	for name, want := range map[string]string{"a.xz": "xz or zstd", "cut.tgz": "unexpected EOF", "out.tar": "escapes"} {
		if _, _, err := copyTo(t, c, nil, "/x", name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %s", name, err, want)
		}
	}
}
