package image

import (
	"archive/tar"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/lachaloupe/brig/internal/workdir"
)

// TestMount wants root, and a store that isn't on an overlayfs: e2e/image.sh runs it.
func TestMount(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("not root")
	}
	// A colon and a comma would end a path in overlayfs's options.
	s := openStore(t, filepath.Join(t.TempDir(), "a:b,c"))
	img := &Image{Name: "test"}
	add := func(entries ...tar.Header) {
		t.Helper()
		id := shortHash(strconv.Itoa(len(img.Layers)))
		img.Layers = append(img.Layers, id)
		if err := s.addLayer(id, func(dir string) error {
			root, err := os.OpenRoot(dir)
			if err != nil {
				return err
			}
			defer root.Close()
			return untar(bytes.NewReader(layerTar(t, entries...)), root)
		}); err != nil {
			t.Fatal(err)
		}
	}
	add(tar.Header{Name: "etc/motd"}, tar.Header{Name: "etc/passwd"}, tar.Header{Name: "opaque/lower"}, tar.Header{Name: "replaced/lower"})
	add(tar.Header{Name: "etc/.wh.motd"},
		tar.Header{Name: "opaque/upper"}, tar.Header{Name: "opaque/.wh..wh..opq"},
		tar.Header{Name: ".wh.replaced"}, tar.Header{Name: "replaced/upper"})
	for len(img.Layers) < 126 {
		add(tar.Header{Name: "layer" + strconv.Itoa(len(img.Layers))})
	}
	img.Layers = append(img.Layers, img.Layers[125])

	dir := filepath.Join(t.TempDir(), "image")
	root, err := s.Mount(dir, img)
	t.Cleanup(func() {
		if err := workdir.Remove(dir); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"etc/passwd", "opaque/upper", "replaced/upper", "layer2", "layer125"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Error(err)
		}
	}
	for _, f := range []string{"etc/motd", "opaque/lower", "replaced/lower"} {
		if _, err := os.Stat(filepath.Join(root, f)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v; want none", f, err)
		}
	}
	if fi, err := os.Stat(root); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("/: %v, %v", fi, err)
	}
	if err := os.Remove(filepath.Join(root, "etc/passwd")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(s.path("layers", img.Layers[0], "etc/passwd")); err != nil {
		t.Errorf("a change went to the layer: %v", err)
	}
}
