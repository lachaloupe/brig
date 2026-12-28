// Package image keeps the sandboxes' root filesystems: images, as stacks of layers, which brig mounts with the host's overlayfs.
package image

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/lachaloupe/brig/internal/workdir"
	"golang.org/x/sys/unix"
)

// Store keeps images in a directory, and each of their layers once, whichever images have it:
//
//	layers/ID       a layer, as overlayfs takes it: a whiteout is a character device 0:0, and an opaque directory has the attribute trusted.overlay.opaque
//	pulls/ID.json   an image from a registry
//	builds/NAME.json  an image brig built
//	tmp/            layers in the making
//	lock            locked by each brig that uses the store
type Store struct {
	dir  string
	lock *os.File
}

// Image is a stack of layers, and what it says about the commands that run in it.
type Image struct {
	// Name is the image's reference, or the name it was built as.
	Name string
	// Digest is its manifest's, or a hash of what it was built from.
	Digest string
	// Layers are its layers' IDs, the bottom one first.
	Layers  []string
	Env     []string
	Created time.Time
	// WorkingDir, User and Shell are for the builds from the image.
	WorkingDir string   `json:",omitempty"`
	User       string   `json:",omitempty"`
	Shell      []string `json:",omitempty"`
}

// ErrInUse is Open's error when another brig uses the store.
var ErrInUse = errors.New("the images are in use, by a sandbox or another command")

// DefaultDir is where brig keeps images: $XDG_DATA_HOME/brig, or ~/.local/share/brig.
func DefaultDir() (string, error) { return workdir.DataDir() }

// Open opens the store in dir, which it makes if it doesn't exist, until Close.
// Others may use it at the same time, unless exclusive is set, which Prune wants: Open then fails with ErrInUse if one does.
func Open(dir string, exclusive bool) (*Store, error) {
	// Only root reaches it: the layers have the setuid files of the images.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Root and a user mark what a layer hides in other ways: one would misread the other's.
	if fi, err := os.Stat(dir); err != nil {
		return nil, err
	} else if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s: another user's images: run brig as that user, or set $XDG_DATA_HOME", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	for _, d := range []string{"layers", "pulls", "builds", "tmp"} {
		if err := os.MkdirAll(s.path(d), 0o700); err != nil {
			return nil, err
		}
	}
	lock, err := os.OpenFile(s.path("lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX | unix.LOCK_NB
	}
	for {
		err = unix.Flock(int(lock.Fd()), how)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	s.lock = lock
	return s, nil
}

func (s *Store) Close() error { return s.lock.Close() }

func (s *Store) path(elem ...string) string {
	return filepath.Join(append([]string{s.dir}, elem...)...)
}

func (s *Store) hasLayer(id string) bool {
	_, err := os.Stat(s.path("layers", id))
	return err == nil
}

// addLayer makes the layer id of what fill writes in a directory, all of it or none.
func (s *Store) addLayer(id string, fill func(dir string) error) error {
	tmp, err := os.MkdirTemp(s.path("tmp"), "")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := fill(tmp); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	// Its files are on the disk before it has its name, which says it is whole.
	d, err := os.Open(tmp)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := unix.Syncfs(int(d.Fd())); err != nil {
		return err
	}
	// Another brig may have made it meanwhile.
	if err := os.Rename(tmp, s.path("layers", id)); err != nil && !s.hasLayer(id) {
		return err
	}
	return nil
}

// load is the image kept at path, or nil if the store doesn't have it, or not all its layers.
func (s *Store) load(path string) (*Image, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var img Image
	if err := json.Unmarshal(b, &img); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, id := range img.Layers {
		if !s.hasLayer(id) {
			return nil, nil
		}
	}
	return &img, nil
}

func (s *Store) save(path string, img *Image) error {
	b, err := json.Marshal(img)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.path("tmp"), "")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = cmp.Or(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// List lists the images, by name.
func (s *Store) List() ([]*Image, error) {
	pulls, _ := filepath.Glob(s.path("pulls", "*.json"))
	builds, _ := filepath.Glob(s.path("builds", "*.json"))
	var images []*Image
	for _, p := range append(pulls, builds...) {
		img, err := s.load(p)
		if err != nil {
			return nil, err
		}
		if img != nil {
			images = append(images, img)
		}
	}
	slices.SortFunc(images, func(a, b *Image) int { return cmp.Compare(a.Name, b.Name) })
	return images, nil
}

// Prune removes the layers that no image has, and what was left unfinished, and says how many layers it removed.
// The store must be open exclusively.
func (s *Store) Prune() (int, error) {
	images, err := s.List()
	if err != nil {
		return 0, err
	}
	used := map[string]bool{}
	for _, img := range images {
		for _, id := range img.Layers {
			used[id] = true
		}
	}
	if err := os.RemoveAll(s.path("tmp")); err != nil {
		return 0, err
	}
	if err := os.Mkdir(s.path("tmp"), 0o700); err != nil {
		return 0, err
	}
	layers, err := os.ReadDir(s.path("layers"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, l := range layers {
		if used[l.Name()] {
			continue
		}
		if err := os.RemoveAll(s.path("layers", l.Name())); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
