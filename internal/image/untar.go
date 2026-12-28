package image

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/lachaloupe/brig/internal/userns"
	"golang.org/x/sys/unix"
)

const (
	// whiteoutPrefix starts the name of an entry that hides, in the layers under it, the file its name goes on with.
	whiteoutPrefix = ".wh."
	// whiteoutOpaque hides all that the layers under it have in its directory.
	whiteoutOpaque = ".wh..wh..opq"
	// whiteoutMeta starts the names of aufs's own files.
	whiteoutMeta = ".wh..wh."

	opaqueXattr = "trusted.overlay.opaque"
	// userOpaqueXattr is overlayfs's without root.
	userOpaqueXattr = "user.overlay.opaque"
)

// untar writes the layer that r reads, an OCI image's, in root, as overlayfs takes it, or, with an owner, an archive like any other, whose files are all the owner's.
// Nothing it has, a path, a link or a whiteout, reaches out of root.
// It leaves out devices and pipes, which a sandbox has no use for.
func untar(r io.Reader, root *os.Root, o *owner) error {
	// Not their headers, whose attributes may be large.
	type dir struct {
		name string
		time time.Time
	}
	var dirs []dir
	var whiteouts []string
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		h.Name = clean(h.Name)
		if o != nil {
			h.Uid, h.Gid = o.uid, o.gid
		} else if strings.HasPrefix(path.Base(h.Name), whiteoutPrefix) {
			whiteouts = append(whiteouts, h.Name)
			continue
		}
		if err := extract(tr, h, root); err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		if h.Typeflag == tar.TypeDir {
			dirs = append(dirs, dir{h.Name, h.ModTime})
		}
	}
	// Whiteouts are about the layers under this one, wherever they are in it: once it is whole, what it has itself stays.
	for _, name := range whiteouts {
		if err := whiteout(root, name); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	// A directory's time changes with what it has.
	for _, d := range slices.Backward(dirs) {
		if err := root.Chtimes(d.name, d.time, d.time); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// owner is who a file belongs to.
type owner struct{ uid, gid int }

// clean is an archive's path, relative to its root.
func clean(p string) string {
	return strings.TrimPrefix(path.Join("/", p), "/")
}

func extract(r io.Reader, h *tar.Header, root *os.Root) error {
	if h.Typeflag == tar.TypeDir {
		return extractDir(h, root)
	}
	if h.Name == "" {
		return errors.New("not a directory")
	}
	if err := mkdirAll(root, path.Dir(h.Name)); err != nil {
		return err
	}
	if err := root.RemoveAll(h.Name); err != nil {
		return err
	}
	switch h.Typeflag {
	case tar.TypeReg:
		f, err := root.OpenFile(h.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := io.Copy(f, r); err != nil {
			return err
		}
		if err := setMeta(f, h); err != nil {
			return err
		}
		return root.Chtimes(h.Name, h.ModTime, h.ModTime)
	case tar.TypeSymlink:
		if err := root.Symlink(h.Linkname, h.Name); err != nil {
			return err
		}
		return userns.Chowned(root.Lchown(h.Name, h.Uid, h.Gid), h.Uid, h.Gid)
	case tar.TypeLink:
		return root.Link(clean(h.Linkname), h.Name)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return nil
	}
	return fmt.Errorf("an entry of unknown type %q", h.Typeflag)
}

func extractDir(h *tar.Header, root *os.Root) error {
	if h.Name == "" {
		h.Name = "."
	}
	if fi, err := root.Lstat(h.Name); err == nil && !fi.IsDir() {
		if err := root.Remove(h.Name); err != nil {
			return err
		}
	}
	if err := mkdirAll(root, h.Name); err != nil {
		return err
	}
	d, err := root.Open(h.Name)
	if err != nil {
		return err
	}
	defer d.Close()
	return setMeta(d, h)
}

// mkdirAll makes the directory p, and those it is in, that don't exist, whatever the umask.
func mkdirAll(root *os.Root, p string) error {
	if p == "." {
		return nil
	}
	if err := mkdirAll(root, path.Dir(p)); err != nil {
		return err
	}
	if err := root.Mkdir(p, 0o755); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		return err
	}
	return root.Chmod(p, 0o755)
}

// setMeta gives f the owner, the mode and the attributes of h.
func setMeta(f *os.File, h *tar.Header) error {
	if err := f.Chown(h.Uid, h.Gid); err != nil {
		return userns.Chowned(err, h.Uid, h.Gid)
	}
	// After the owner, whose change clears setuid and setgid.
	if err := f.Chmod(h.FileInfo().Mode()); err != nil {
		return err
	}
	for k, v := range h.PAXRecords {
		name, ok := strings.CutPrefix(k, "SCHILY.xattr.")
		// Not overlayfs's own, nor the host's security modules'.
		if !ok || strings.HasPrefix(name, "user.overlay.") || name != "security.capability" && !strings.HasPrefix(name, "user.") {
			continue
		}
		if err := unix.Fsetxattr(int(f.Fd()), name, []byte(v), 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
			return fmt.Errorf("attribute %s: %w", name, err)
		}
	}
	return nil
}

// whiteout does what the entry name says, as overlayfs has it.
func whiteout(root *os.Root, name string) error {
	dir, base := path.Dir(name), path.Base(name)
	if err := mkdirAll(root, dir); err != nil {
		return err
	}
	if base == whiteoutOpaque {
		return setOpaque(root, dir)
	}
	if strings.HasPrefix(base, whiteoutMeta) {
		return nil
	}
	hidden := strings.TrimPrefix(base, whiteoutPrefix)
	if hidden == "" || hidden == "." || hidden == ".." {
		return errors.New("a whiteout of no file")
	}
	fi, err := root.Lstat(path.Join(dir, hidden))
	if err == nil {
		// The layer's own file hides the others'; its own directory has to hide what theirs have.
		if fi.IsDir() {
			return setOpaque(root, path.Join(dir, hidden))
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return unix.Mknodat(int(d.Fd()), hidden, unix.S_IFCHR, 0)
}

func setOpaque(root *os.Root, dir string) error {
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	name := opaqueXattr
	if userns.Rootless() {
		name = userOpaqueXattr
	}
	return unix.Fsetxattr(int(d.Fd()), name, []byte("y"), 0)
}
