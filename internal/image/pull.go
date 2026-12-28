package image

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/lachaloupe/brig/internal/userns"
)

// platform is the host's, which images must be for.
var platform = v1.Platform{OS: "linux", Architecture: runtime.GOARCH}

// Get is the image ref, such as alpine:3 or node@sha256:HEX, which it pulls if the store doesn't have it.
func (s *Store) Get(ctx context.Context, ref string, progress io.Writer) (*Image, error) {
	r, err := parseRef(ref)
	if err != nil {
		return nil, err
	}
	if img, err := s.load(s.pullPath(r)); err != nil || img != nil {
		return img, err
	}
	return s.pull(ctx, r, progress)
}

// Pull is the image ref as its registry has it now.
func (s *Store) Pull(ctx context.Context, ref string, progress io.Writer) (*Image, error) {
	r, err := parseRef(ref)
	if err != nil {
		return nil, err
	}
	return s.pull(ctx, r, progress)
}

// Remove has the store forget the image ref, one brig built before one it pulled, whose layers Prune then removes.
func (s *Store) Remove(ref string) error {
	if IsName(ref) {
		if err := os.Remove(s.buildPath(ref)); !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	if err := os.Remove(s.pullPath(r)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no image %s", r.Name())
		}
		return err
	}
	return nil
}

func (s *Store) pullPath(r name.Reference) string {
	return s.path("pulls", shortHash(r.Name())+".json")
}

// parseRef parses an image's reference, whose registry must be reached over HTTPS, unless it is on this host.
func parseRef(ref string) (name.Reference, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	reg := r.Context().Registry
	if reg.Scheme() != "https" && !isLoopback(reg.RegistryStr()) {
		return nil, fmt.Errorf("image %s: brig would pull it over plain HTTP, from another host", ref)
	}
	return r, nil
}

func isLoopback(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return host == "localhost" || err == nil && addr.IsLoopback()
}

// pull pulls r with the credentials of Docker's configuration, if it has some for its registry.
func (s *Store) pull(ctx context.Context, r name.Reference, progress io.Writer) (*Image, error) {
	img, err := s.pullImage(ctx, r, progress)
	if err != nil {
		return nil, fmt.Errorf("pull %s: %w", r.Name(), err)
	}
	return img, s.save(s.pullPath(r), img)
}

// keychain is Docker's configuration.
// Without root, brig goes on without credentials if it can't get them: a helper runs in brig's user namespace, where a desktop's keyring, for one, refuses it.
type keychain struct {
	authn.Keychain
	progress io.Writer
}

func (k keychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	a, err := k.Keychain.Resolve(r)
	if err != nil && userns.Rootless() {
		fmt.Fprintf(k.progress, "no credentials for %s: %v\n", r.RegistryStr(), err)
		return authn.Anonymous, nil
	}
	return a, err
}

func (s *Store) pullImage(ctx context.Context, r name.Reference, progress io.Writer) (*Image, error) {
	fmt.Fprintf(progress, "pull %s\n", r.Name())
	from, err := remote.Image(r, remote.WithContext(ctx), remote.WithPlatform(platform), remote.WithAuthFromKeychain(keychain{authn.DefaultKeychain, progress}))
	if err != nil {
		return nil, err
	}
	digest, err := from.Digest()
	if err != nil {
		return nil, err
	}
	manifest, err := from.Manifest()
	if err != nil {
		return nil, err
	}
	for _, l := range manifest.Layers {
		if len(l.URLs) > 0 {
			return nil, fmt.Errorf("layer %s: it is elsewhere than in the registry", l.Digest)
		}
	}
	config, err := from.ConfigFile()
	if err != nil {
		return nil, err
	}
	if config.OS != platform.OS || config.Architecture != platform.Architecture {
		return nil, fmt.Errorf("it is for %s/%s, not %s/%s", config.OS, config.Architecture, platform.OS, platform.Architecture)
	}
	layers, err := from.Layers()
	if err != nil {
		return nil, err
	}
	if len(layers) == 0 {
		return nil, errors.New("it has no layers")
	}
	img := &Image{Name: r.Name(), Digest: digest.String(), Env: config.Config.Env, Created: time.Now().UTC(),
		WorkingDir: config.Config.WorkingDir, User: config.Config.User, Shell: config.Config.Shell}
	for i, l := range layers {
		diffID, err := l.DiffID()
		if err != nil {
			return nil, err
		}
		id := shortHash(diffID.String())
		img.Layers = append(img.Layers, id)
		if s.hasLayer(id) {
			continue
		}
		size, err := l.Size()
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(progress, "layer %d/%d: %.1f MB\n", i+1, len(layers), float64(size)/1e6)
		if err := s.addLayer(id, func(dir string) error { return extractLayer(l, diffID, dir) }); err != nil {
			return nil, fmt.Errorf("layer %d: %w", i+1, err)
		}
	}
	return img, nil
}

// extractLayer writes l in dir, and fails unless its content is what diffID says: the store keeps a layer by its diff ID, for all the images that have it.
func extractLayer(l v1.Layer, diffID v1.Hash, dir string) error {
	content, err := l.Uncompressed()
	if err != nil {
		return err
	}
	defer content.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	h := sha256.New()
	r := io.TeeReader(content, h)
	if err := untar(r, root, nil); err != nil {
		return err
	}
	// What follows the archive's end counts too.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != diffID.String() {
		return fmt.Errorf("its content is %s, not its diff ID", got)
	}
	return nil
}

// shortHash is a name for s: short, for more layers to fit in overlayfs's options.
func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:16]))
}
