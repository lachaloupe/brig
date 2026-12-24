package image

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func addLayer(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.addLayer(id, func(dir string) error { return os.WriteFile(filepath.Join(dir, "f"), []byte(id), 0o644) }); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultDir(t *testing.T) {
	t.Setenv("HOME", "/home/me")
	for xdg, want := range map[string]string{"": "/home/me/.local/share/brig", "relative": "/home/me/.local/share/brig", "/data": "/data/brig"} {
		t.Setenv("XDG_DATA_HOME", xdg)
		if got, err := DefaultDir(); got != want || err != nil {
			t.Errorf("%q: %s, %v; want %s", xdg, got, err, want)
		}
	}
}

func TestOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "brig")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dir)
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("%v, %v; want only its owner to reach it", fi.Mode(), err)
	}
	openStore(t, dir).Close()
	if _, err := Open(dir, true); !errors.Is(err, ErrInUse) {
		t.Errorf("exclusively, in use: %v", err)
	}
	s.Close()
	x, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	x.Close()
}

func TestAddLayer(t *testing.T) {
	s := openStore(t, t.TempDir())
	failed := errors.New("failed")
	if err := s.addLayer("a", func(string) error { return failed }); err != failed || s.hasLayer("a") {
		t.Errorf("a layer that failed: %v, %v", err, s.hasLayer("a"))
	}
	addLayer(t, s, "a")
	// Another brig made it first.
	addLayer(t, s, "a")
	if left, _ := os.ReadDir(s.path("tmp")); len(left) > 0 {
		t.Errorf("left in tmp: %v", left)
	}
}

func TestPrune(t *testing.T) {
	s := openStore(t, t.TempDir())
	for _, id := range []string{"a", "b", "c"} {
		addLayer(t, s, id)
	}
	for name, layers := range map[string][]string{"two": {"a", "b"}, "one": {"a"}, "pruned": {"a", "gone"}} {
		if err := s.save(s.path("pulls", name+".json"), &Image{Name: name, Layers: layers}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.path("tmp", "left"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	images, err := s.List()
	if err != nil || len(images) != 2 || images[0].Name != "one" || images[1].Name != "two" {
		t.Errorf("list: %v, %v", images, err)
	}
	if n, err := s.Prune(); n != 1 || err != nil {
		t.Errorf("prune: %d, %v; want 1", n, err)
	}
	if !s.hasLayer("a") || !s.hasLayer("b") || s.hasLayer("c") {
		t.Error("prune removed other layers than c")
	}
	if left, _ := os.ReadDir(s.path("tmp")); len(left) > 0 {
		t.Errorf("left in tmp: %v", left)
	}

	// An image that can't be read may have any of the layers.
	if err := os.WriteFile(s.path("pulls", "bad.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prune(); err == nil || !s.hasLayer("a") {
		t.Errorf("prune with a bad image: %v", err)
	}
}

func TestLowerdir(t *testing.T) {
	if got, err := lowerdir([]string{"a", "b", "a", "c"}); got != "c:a:b" || err != nil {
		t.Errorf("%s, %v", got, err)
	}
	if _, err := lowerdir(nil); err == nil {
		t.Error("no layers: no error")
	}
	// The most layers an image of Docker's may have.
	var ids []string
	for i := range 127 {
		ids = append(ids, shortHash(strings.Repeat("x", i)))
	}
	if got, err := lowerdir(ids); len(got) > 3500 || err != nil {
		t.Errorf("127 layers: %d bytes, %v", len(got), err)
	}
}
