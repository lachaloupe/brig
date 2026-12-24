package image

import (
	"archive/tar"
	"bytes"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// newRegistry is the address of a registry with no images.
func newRegistry(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func layer(t *testing.T, entries ...tar.Header) v1.Layer {
	t.Helper()
	b := layerTar(t, entries...)
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// push pushes an image of layers, for the host's platform but as change has it, to ref.
func push(t *testing.T, ref string, change func(*v1.ConfigFile), layers ...mutate.Addendum) {
	t.Helper()
	img, err := mutate.Append(empty.Image, layers...)
	if err != nil {
		t.Fatal(err)
	}
	c, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	c = c.DeepCopy()
	c.OS, c.Architecture = platform.OS, platform.Architecture
	c.Config.Env = []string{"LANG=C"}
	if change != nil {
		change(c)
	}
	if img, err = mutate.ConfigFile(img, c); err != nil {
		t.Fatal(err)
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img); err != nil {
		t.Fatal(err)
	}
}

func TestPull(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	ref := newRegistry(t) + "/app:1"
	base, top := layer(t, tar.Header{Name: "base"}), layer(t, tar.Header{Name: "top"})
	push(t, ref, nil, mutate.Addendum{Layer: base}, mutate.Addendum{Layer: top})
	s := openStore(t, t.TempDir())

	var out strings.Builder
	img, err := s.Get(t.Context(), ref, &out)
	if err != nil {
		t.Fatal(err)
	}
	if img.Name != ref || !strings.HasPrefix(img.Digest, "sha256:") || len(img.Layers) != 2 || !slices.Equal(img.Env, []string{"LANG=C"}) {
		t.Errorf("%+v", img)
	}
	for i, f := range []string{"base", "top"} {
		if b, err := os.ReadFile(s.path("layers", img.Layers[i], f)); string(b) != f || err != nil {
			t.Errorf("layer %d: %q, %v", i, b, err)
		}
	}
	if !strings.Contains(out.String(), "layer 2/2") {
		t.Errorf("progress: %s", out.String())
	}

	// The tag names another image by now, with a layer the store has.
	push(t, ref, nil, mutate.Addendum{Layer: base})
	out.Reset()
	again, err := s.Get(t.Context(), ref, &out)
	if err != nil || again.Digest != img.Digest || out.Len() > 0 {
		t.Errorf("again: %+v, %v, %s", again, err, out.String())
	}
	updated, err := s.Pull(t.Context(), ref, &out)
	if err != nil || updated.Digest == img.Digest || strings.Contains(out.String(), "layer") {
		t.Errorf("updated: %+v, %v, %s", updated, err, out.String())
	}

	if err := s.Remove(ref); err != nil {
		t.Error(err)
	}
	if images, err := s.List(); len(images) > 0 || err != nil {
		t.Errorf("removed: %v, %v", images, err)
	}
	if err := s.Remove(ref); err == nil || !strings.Contains(err.Error(), "no image") {
		t.Errorf("removed twice: %v", err)
	}
}

func TestPullRefuses(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	addr := newRegistry(t)
	good := mutate.Addendum{Layer: layer(t, tar.Header{Name: "f"})}
	push(t, addr+"/arch", func(c *v1.ConfigFile) { c.Architecture = "s390x" }, good)
	push(t, addr+"/empty", nil)
	push(t, addr+"/diffid", func(c *v1.ConfigFile) {
		c.RootFS.DiffIDs = []v1.Hash{{Algorithm: "sha256", Hex: strings.Repeat("0", 64)}}
	}, good)
	push(t, addr+"/elsewhere", nil, mutate.Addendum{Layer: good.Layer, URLs: []string{"http://127.0.0.1/"}, MediaType: types.DockerLayer})
	push(t, addr+"/escape", nil, mutate.Addendum{Layer: layer(t, tar.Header{Name: ".wh..."})})
	s := openStore(t, t.TempDir())
	for ref, want := range map[string]string{
		addr + "/arch":      "it is for linux/s390x",
		addr + "/empty":     "no layers",
		addr + "/diffid":    "not its diff ID",
		addr + "/elsewhere": "elsewhere than in the registry",
		addr + "/escape":    "a whiteout of no file",
		addr + "/missing":   "NAME_UNKNOWN",
		"192.168.1.2/app":   "plain HTTP",
		"Not a reference":   "could not parse",
	} {
		if _, err := s.Get(t.Context(), ref, io.Discard); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %s", ref, err, want)
		}
	}
	if layers, _ := os.ReadDir(s.path("layers")); len(layers) > 0 {
		t.Errorf("kept layers: %v", layers)
	}
	if images, err := s.List(); len(images) > 0 || err != nil {
		t.Errorf("kept images: %v, %v", images, err)
	}
	if _, err := s.Pull(t.Context(), "Not a reference", io.Discard); err == nil {
		t.Error("pull of a bad reference: no error")
	}
	if err := s.Remove("Not a reference"); err == nil {
		t.Error("remove of a bad reference: no error")
	}
}
