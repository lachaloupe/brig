package image

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/lachaloupe/brig/internal/userns"
	"github.com/moby/patternmatcher"
	"golang.org/x/sys/unix"
)

// copier copies files as COPY and ADD do, from a build's context or an image to another, and hashes them.
type copier struct {
	src *os.File
	// ignore, for a context, matches what .dockerignore leaves out.
	ignore *patternmatcher.PatternMatcher
	// hash gets all that is copied.
	hash hash.Hash
	// dst, if it is nil, has them hashed only.
	dst *os.File
	// owner is who gets the files; without one, they keep theirs.
	owner *owner
	// mode, if set, is the files' and the directories'.
	mode *fs.FileMode
	// unpack has archives extracted.
	unpack bool
}

func (c *copier) ignored(p string) bool {
	if c.ignore == nil || p == "." {
		return false
	}
	ok, err := c.ignore.MatchesOrParentMatches(p)
	return ok || err != nil
}

// match is the paths that pattern names, relative to the root.
func (c *copier) match(pattern string) ([]string, error) {
	p := path.Join(".", clean(pattern))
	paths := []string{p}
	if strings.ContainsAny(p, `*?[\`) {
		root, err := rootAt(c.src, ".")
		if err != nil {
			return nil, err
		}
		defer root.Close()
		if paths, err = fs.Glob(root.FS(), p); err != nil {
			return nil, fmt.Errorf("%s: %w", pattern, err)
		}
	}
	var found []string
	for _, p := range paths {
		if !c.ignored(p) {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%s: no such file, but for .dockerignore", pattern)
	}
	return found, nil
}

// copy copies the files that patterns name to dest: what a directory has goes in dest, and a file goes in dest if that is a directory, or else is dest.
func (c *copier) copy(patterns []string, dest string) error {
	var paths []string
	for _, pattern := range patterns {
		found, err := c.match(pattern)
		if err != nil {
			return err
		}
		paths = append(paths, found...)
	}
	toDir := strings.HasSuffix(dest, "/")
	if c.dst != nil && !toDir {
		if d, err := openIn(c.dst, dest, unix.O_PATH|unix.O_DIRECTORY); err == nil {
			d.Close()
			toDir = true
		}
		if len(paths) > 1 && !toDir {
			return fmt.Errorf("%s: more than one file wants a directory, ending with /", dest)
		}
	}
	for _, p := range paths {
		if err := c.path(p, dest, toDir); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

func (c *copier) path(p, dest string, toDir bool) error {
	f, err := openIn(c.src, p, unix.O_PATH)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() {
		src, err := rootAt(c.src, p)
		if err != nil {
			return err
		}
		defer src.Close()
		dst, err := c.makeDir(dest)
		if err != nil {
			return err
		}
		if dst != nil {
			defer dst.Close()
		}
		return c.children(src, ".", p, dst)
	}
	if !fi.Mode().IsRegular() {
		return errors.New("neither a file nor a directory")
	}
	in, err := openIn(c.src, p, os.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return err
	}
	defer in.Close()
	if c.unpack && c.dst != nil {
		if ok, err := isArchive(in); err != nil {
			return err
		} else if ok {
			return c.extract(in, p, dest)
		}
	}
	dir, base := dest, path.Base(p)
	if !toDir {
		dir, base = path.Split(dest)
	}
	dst, err := c.makeDir(dir)
	if err != nil {
		return err
	}
	if dst != nil {
		defer dst.Close()
	}
	return c.file(in, p, dst, base)
}

// makeDir is the directory p of dst, or nil if there is no dst.
func (c *copier) makeDir(p string) (*os.Root, error) {
	if c.dst == nil {
		return nil, nil
	}
	return makeDir(c.dst, p, c.ownerOr(owner{}))
}

func (c *copier) ownerOr(o owner) owner {
	if c.owner != nil {
		return *c.owner
	}
	return o
}

// meta is the owner and the mode of what fi, of the source, is copied to.
func (c *copier) meta(fi fs.FileInfo) (owner, fs.FileMode) {
	st := fi.Sys().(*syscall.Stat_t)
	mode := fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	if c.mode != nil {
		mode = *c.mode
	}
	return c.ownerOr(owner{int(st.Uid), int(st.Gid)}), mode
}

// children copies what the directory dir of src has, whose path is p for .dockerignore, to the same directory of dst.
func (c *copier) children(src *os.Root, dir, p string, dst *os.Root) error {
	d, err := src.Open(dir)
	if err != nil {
		return err
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return err
	}
	// In order, for the hash.
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	for _, name := range sorted(names) {
		if err := c.entry(src, path.Join(dir, name), path.Join(p, name), dst); err != nil {
			return err
		}
	}
	return nil
}

func (c *copier) entry(src *os.Root, name, p string, dst *os.Root) error {
	fi, err := src.Lstat(name)
	if err != nil {
		return err
	}
	if c.ignored(p) {
		// It may have files that .dockerignore keeps.
		if fi.IsDir() && c.ignore.Exclusions() {
			return c.children(src, name, p, dst)
		}
		return nil
	}
	if dst != nil {
		// The directory it is in may be left out.
		if err := mkdirAll(dst, path.Dir(name)); err != nil {
			return err
		}
	}
	switch {
	case fi.IsDir():
		return c.dir(src, name, p, dst, fi)
	case fi.Mode().IsRegular():
		in, err := src.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer in.Close()
		return c.file(in, p, dst, name)
	case fi.Mode()&fs.ModeSymlink != 0:
		target, err := src.Readlink(name)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.hash, "link %q %q\n", p, target)
		if dst == nil {
			return nil
		}
		if err := remove(dst, name); err != nil {
			return err
		}
		if err := dst.Symlink(target, name); err != nil {
			return err
		}
		o, _ := c.meta(fi)
		return userns.Chowned(dst.Lchown(name, o.uid, o.gid), o.uid, o.gid)
	}
	return fmt.Errorf("%s: neither a file, a directory nor a link", p)
}

func (c *copier) dir(src *os.Root, name, p string, dst *os.Root, fi fs.FileInfo) error {
	o, mode := c.meta(fi)
	fmt.Fprintf(c.hash, "dir %q %o\n", p, mode)
	if dst == nil {
		return c.children(src, name, p, dst)
	}
	// One that is there keeps its owner and its mode.
	made := true
	if err := dst.Mkdir(name, 0o700); errors.Is(err, fs.ErrExist) {
		made = false
		if fi, err := dst.Lstat(name); err != nil {
			return err
		} else if !fi.IsDir() {
			return fmt.Errorf("%s: a directory, where the image has none", p)
		}
	} else if err != nil {
		return err
	}
	if err := c.children(src, name, p, dst); err != nil || !made {
		return err
	}
	if err := dst.Lchown(name, o.uid, o.gid); err != nil {
		return userns.Chowned(err, o.uid, o.gid)
	}
	if err := dst.Chmod(name, mode); err != nil {
		return err
	}
	return dst.Chtimes(name, fi.ModTime(), fi.ModTime())
}

// remove removes name, for a file to be there, but not a directory that has files.
func remove(dst *os.Root, name string) error {
	if err := dst.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// file copies in, whose path is p, to name in dst.
func (c *copier) file(in *os.File, p string, dst *os.Root, name string) error {
	fi, err := c.hashHeader(in, p)
	if err != nil {
		return err
	}
	var out io.Writer = c.hash
	if dst != nil {
		if err := remove(dst, name); err != nil {
			return err
		}
		f, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		out = io.MultiWriter(f, c.hash)
	}
	if n, err := io.Copy(out, in); err != nil {
		return err
	} else if n != fi.Size() {
		return errChanged
	}
	if dst == nil {
		return nil
	}
	o, mode := c.meta(fi)
	if err := dst.Lchown(name, o.uid, o.gid); err != nil {
		return userns.Chowned(err, o.uid, o.gid)
	}
	// After the content and the owner, which clear setuid and setgid.
	if err := dst.Chmod(name, mode); err != nil {
		return err
	}
	return dst.Chtimes(name, fi.ModTime(), fi.ModTime())
}

var errChanged = errors.New("it changed during the build")

// hashHeader hashes what in is, before its content.
func (c *copier) hashHeader(in *os.File, p string) (fs.FileInfo, error) {
	fi, err := in.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errChanged
	}
	_, mode := c.meta(fi)
	fmt.Fprintf(c.hash, "file %q %o %d\n", p, mode, fi.Size())
	return fi, nil
}

// extract extracts the archive in, whose path is p, in the directory dest.
func (c *copier) extract(in *os.File, p, dest string) error {
	fi, err := c.hashHeader(in, p)
	if err != nil {
		return err
	}
	dst, err := c.makeDir(dest)
	if err != nil {
		return err
	}
	defer dst.Close()
	content := io.TeeReader(in, c.hash)
	r, err := decompress(content)
	if err != nil {
		return err
	}
	o := c.ownerOr(owner{})
	if err := untar(r, dst, &o); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, content); err != nil {
		return err
	}
	if n, err := in.Seek(0, io.SeekCurrent); err != nil || n != fi.Size() {
		return errors.Join(errChanged, err)
	}
	return nil
}

var gzipMagic, bzip2Magic = []byte{0x1f, 0x8b}, []byte("BZh")

// isArchive reports whether in is a tar archive, by its first bytes, as they are or compressed, and refuses those brig can't extract.
func isArchive(in *os.File) (bool, error) {
	head := make([]byte, 262)
	n, err := in.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return false, err
	}
	head = head[:n]
	for _, magic := range [][]byte{{0xfd, '7', 'z', 'X', 'Z', 0}, {0x28, 0xb5, 0x2f, 0xfd}} {
		if bytes.HasPrefix(head, magic) {
			return false, unsupported("ADD of an xz or zstd archive: extract it with RUN")
		}
	}
	return bytes.HasPrefix(head, gzipMagic) || bytes.HasPrefix(head, bzip2Magic) || bytes.HasSuffix(head, []byte("ustar")) && n == 262, nil
}

func decompress(r io.Reader) (io.Reader, error) {
	b := bufio.NewReader(r)
	head, _ := b.Peek(3)
	switch {
	case bytes.HasPrefix(head, gzipMagic):
		return gzip.NewReader(b)
	case bytes.HasPrefix(head, bzip2Magic):
		return bzip2.NewReader(b), nil
	}
	return b, nil
}

// write writes content, a heredoc's, to dest, or as name in it if it is a directory.
func (c *copier) write(name, content, dest string) error {
	dir, base := path.Split(dest)
	if d, err := openIn(c.dst, dest, unix.O_PATH|unix.O_DIRECTORY); err == nil || strings.HasSuffix(dest, "/") {
		if err == nil {
			d.Close()
		}
		dir, base = dest, name
	}
	dst, err := c.makeDir(dir)
	if err != nil {
		return err
	}
	defer dst.Close()
	if err := remove(dst, base); err != nil {
		return err
	}
	f, err := dst.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.WriteString(f, content); err != nil {
		return err
	}
	o, mode := c.ownerOr(owner{}), fs.FileMode(0o644)
	if c.mode != nil {
		mode = *c.mode
	}
	if err := f.Chown(o.uid, o.gid); err != nil {
		return userns.Chowned(err, o.uid, o.gid)
	}
	return f.Chmod(mode)
}

func newHash() hash.Hash { return sha256.New() }

func sorted(s []string) []string {
	slices.Sort(s)
	return s
}

// fileMode is m, a Unix mode, as a FileMode.
func fileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	for bit, f := range map[uint32]fs.FileMode{unix.S_ISUID: fs.ModeSetuid, unix.S_ISGID: fs.ModeSetgid, unix.S_ISVTX: fs.ModeSticky} {
		if m&bit != 0 {
			mode |= f
		}
	}
	return mode
}
