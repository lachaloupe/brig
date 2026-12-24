package image

import (
	"archive/tar"
	"bytes"
	"cmp"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var epoch = time.Unix(1e9, 0)

// layerTar is an archive of entries, files whose content is their name unless they say otherwise.
func layerTar(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, h := range entries {
		if h.Typeflag != tar.TypeXGlobalHeader {
			h.Uid, h.Gid, h.ModTime = os.Getuid(), os.Getgid(), epoch
			h.Mode = cmp.Or(h.Mode, 0o755)
		}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(h.Name))
		}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := w.Write([]byte(h.Name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// untarIn untars entries in dir/root, and returns its path.
func untarIn(t *testing.T, dir string, entries ...tar.Header) (string, error) {
	t.Helper()
	path := filepath.Join(dir, "root")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	return path, untar(bytes.NewReader(layerTar(t, entries...)), root)
}

func isWhiteout(fi fs.FileInfo) bool {
	st := fi.Sys().(*syscall.Stat_t)
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Rdev == 0
}

func TestUntar(t *testing.T) {
	// The modes are the archive's, whatever brig's.
	defer syscall.Umask(syscall.Umask(0o077))
	dir, err := untarIn(t, t.TempDir(),
		tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "x"}},
		tar.Header{Name: "./", Typeflag: tar.TypeDir},
		tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o750},
		tar.Header{Name: "bin/su", Mode: 0o4755},
		tar.Header{Name: "deep/er/file", Mode: 0o644},
		tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		tar.Header{Name: "hard", Typeflag: tar.TypeLink, Linkname: "/bin/su"},
		tar.Header{Name: "hardlink", Typeflag: tar.TypeLink, Linkname: "link"},
		tar.Header{Name: "null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3},
		tar.Header{Name: "pipe", Typeflag: tar.TypeFifo},
		tar.Header{Name: "twice/file"},
		tar.Header{Name: "twice"},
		tar.Header{Name: "now-dir", Typeflag: tar.TypeSymlink, Linkname: "bin"},
		tar.Header{Name: "now-dir", Typeflag: tar.TypeDir, Mode: 0o700},
		tar.Header{Name: "up", Typeflag: tar.TypeSymlink, Linkname: "deep/er"},
		tar.Header{Name: "up/through"},
	)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]fs.FileMode{
		"bin": fs.ModeDir | 0o750, "bin/su": fs.ModeSetuid | 0o755, "deep": fs.ModeDir | 0o755, "deep/er": fs.ModeDir | 0o755,
		"deep/er/file": 0o644, "link": fs.ModeSymlink | 0o777, "twice": 0o755, "now-dir": fs.ModeDir | 0o700, "deep/er/through": 0o755,
	} {
		if fi, err := os.Lstat(filepath.Join(dir, name)); err != nil || fi.Mode() != want {
			t.Errorf("%s: %v, %v; want %v", name, fi, err, want)
		}
	}
	for _, name := range []string{"null", "pipe"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s: extracted", name)
		}
	}
	for name, other := range map[string]string{"hard": "bin/su", "hardlink": "link"} {
		a, _ := os.Lstat(filepath.Join(dir, name))
		b, _ := os.Lstat(filepath.Join(dir, other))
		if !os.SameFile(a, b) {
			t.Errorf("%s: not %s", name, other)
		}
	}
	for _, name := range []string{"bin", "bin/su"} {
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || !fi.ModTime().Equal(epoch) {
			t.Errorf("%s: %v, %v", name, fi.ModTime(), err)
		}
	}
}

// TestUntarWhiteouts wants root, as TestMount does.
func TestUntarWhiteouts(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("not root")
	}
	dir, err := untarIn(t, t.TempDir(),
		tar.Header{Name: "etc/.wh.motd"},
		tar.Header{Name: "etc/.wh.kept"},
		tar.Header{Name: "etc/kept"},
		tar.Header{Name: ".wh..wh.plnk", Typeflag: tar.TypeDir},
	)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "etc/motd")); err != nil || !isWhiteout(fi) {
		t.Errorf("motd: %v, %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "etc/kept")); err != nil || string(b) != "etc/kept" {
		t.Errorf("the layer's own file: %q, %v", b, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("aufs's files: %v", entries)
	}
}

func TestUntarStaysInRoot(t *testing.T) {
	for name, entries := range map[string][]tar.Header{
		"through a symlink":           {{Name: "out", Typeflag: tar.TypeSymlink, Linkname: "../outside"}, {Name: "out/file"}},
		"through an absolute symlink": {{Name: "out", Typeflag: tar.TypeSymlink, Linkname: "/tmp"}, {Name: "out/brig-test-file"}},
		"a directory there":           {{Name: "out", Typeflag: tar.TypeSymlink, Linkname: "../outside"}, {Name: "out/dir", Typeflag: tar.TypeDir}},
		"a hard link":                 {{Name: "out", Typeflag: tar.TypeSymlink, Linkname: "../outside"}, {Name: "mine", Typeflag: tar.TypeLink, Linkname: "out/secret"}},
		"a hard link's path":          {{Name: "mine", Typeflag: tar.TypeLink, Linkname: "../outside/secret"}},
		"a whiteout there":            {{Name: "out", Typeflag: tar.TypeSymlink, Linkname: "../outside"}, {Name: "out/.wh.secret"}},
		"an opaque directory there":   {{Name: "out", Typeflag: tar.TypeSymlink, Linkname: "../outside"}, {Name: "out/.wh..wh..opq"}},
		"a whiteout of the parent":    {{Name: ".wh..."}},
		"a whiteout of a directory":   {{Name: "dir/.wh.."}},
		"a whiteout of nothing":       {{Name: ".wh."}},
		"the root as a file":          {{Name: "x/.."}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			outside := filepath.Join(dir, "outside")
			if err := os.Mkdir(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := untarIn(t, dir, entries...); err == nil {
				t.Error("no error")
			}
			if entries, _ := os.ReadDir(outside); len(entries) != 1 || entries[0].Type() != 0 {
				t.Errorf("outside: %v", entries)
			}
		})
	}

	// As if .. were the root's own.
	dir, err := untarIn(t, t.TempDir(), tar.Header{Name: "../../up"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "up")); err != nil {
		t.Error(err)
	}
}

func TestUntarRefuses(t *testing.T) {
	if _, err := untarIn(t, t.TempDir(), tar.Header{Name: "x", Typeflag: tar.TypeCont}); err == nil || !strings.Contains(err.Error(), "unknown type") {
		t.Errorf("another type: %v", err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	b := layerTar(t, tar.Header{Name: "file"})
	if err := untar(bytes.NewReader(b[:514]), root); err == nil {
		t.Error("a cut archive: no error")
	}
}
