// Package mount gives a sandbox files of the host's, but for those it must not reach.
package mount

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lachaloupe/brig/internal/sandbox"
	"github.com/lachaloupe/brig/internal/userns"
	"golang.org/x/sys/unix"
)

// Parse parses HOST_PATH[:SANDBOX_PATH][:ro|:rw]: at the same path in the sandbox, and read-write, by default.
func Parse(arg string) (sandbox.Mount, error) {
	parts := strings.Split(arg, ":")
	var m sandbox.Mount
	if n := len(parts); n > 1 && (parts[n-1] == "ro" || parts[n-1] == "rw") {
		m.ReadOnly = parts[n-1] == "ro"
		parts = parts[:n-1]
	}
	if len(parts) > 2 || parts[0] == "" {
		return m, fmt.Errorf("mount %q: want HOST_PATH[:SANDBOX_PATH][:ro|:rw]", arg)
	}
	var err error
	if m.Source, err = filepath.Abs(parts[0]); err != nil {
		return m, err
	}
	m.Target = m.Source
	if len(parts) == 2 {
		m.Target = filepath.Clean(parts[1])
	}
	if !filepath.IsAbs(m.Target) {
		return m, fmt.Errorf("mount %q: the sandbox's path must be absolute", arg)
	}
	for _, p := range []string{"/proc", "/sys", "/dev"} {
		if m.Target == "/" || m.Target == p || strings.HasPrefix(m.Target, p+"/") {
			return m, fmt.Errorf("mount %q: not on %s", arg, m.Target)
		}
	}
	return m, nil
}

// ParseAll parses each of args, which must have paths of their own in the sandbox.
func ParseAll(args []string) ([]sandbox.Mount, error) {
	var ms []sandbox.Mount
	seen := map[string]bool{}
	for _, a := range args {
		m, err := Parse(a)
		if err != nil {
			return nil, err
		}
		if seen[m.Target] {
			return nil, fmt.Errorf("mount %q: another mount is on %s", a, m.Target)
		}
		seen[m.Target] = true
		ms = append(ms, m)
	}
	return ms, nil
}

// Check refuses path, a file or a directory of the host's, with its links resolved, if it holds one of protected, is one, or is in one: the sandbox could read a key there, or change what brig does next.
// It compares files, not names, so that a directory mounted elsewhere too is the same.
func Check(path string, protected []string) error {
	above, err := ancestors(path)
	if err != nil {
		return err
	}
	for _, p := range protected {
		if p == "" {
			continue
		}
		aboveP, err := ancestors(p)
		if err != nil {
			return err
		}
		if contains(aboveP, above[0]) {
			return fmt.Errorf("%s holds %s, which the sandbox must not reach", path, p)
		}
		if fi, err := os.Stat(p); err == nil && contains(above, fi) {
			return fmt.Errorf("%s is in %s, which the sandbox must not reach", path, p)
		}
	}
	return nil
}

// ancestors are path, with its links resolved, and the directories it is in, its own first, as far as they exist and brig may see them.
func ancestors(path string) ([]fs.FileInfo, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	for {
		real, err := filepath.EvalSymlinks(path)
		if err == nil {
			path = real
			break
		}
		// What the user who runs brig may not reach, nor may the sandbox: only the directories above it matter.
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return nil, err
		}
		path = filepath.Dir(path)
	}
	var infos []fs.FileInfo
	for {
		fi, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		infos = append(infos, fi)
		if path == "/" {
			return infos, nil
		}
		path = filepath.Dir(path)
	}
}

func contains(infos []fs.FileInfo, fi fs.FileInfo) bool {
	for _, i := range infos {
		if os.SameFile(i, fi) {
			return true
		}
	}
	return false
}

// Pin opens each of ms's sources, checks it against protected, and mounts it in dir, a new directory that no sandbox reaches; the mounts it returns name it there.
// What it checked is thus what the sandbox gets, whatever becomes of the source's path; it doesn't get what is mounted in the source, which wasn't checked.
// It refuses a source whose path goes through a link in one of untrusted, directories that sandboxes may write to.
// workdir.Remove unmounts them.
func Pin(dir string, ms []sandbox.Mount, protected, untrusted []string) ([]sandbox.Mount, error) {
	if len(ms) == 0 {
		return nil, nil
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	// A private mount: what is mounted in it is nowhere else.
	if err := unix.Mount(dir, dir, "", unix.MS_BIND, ""); err != nil {
		return nil, fmt.Errorf("pin the mounts: %w", err)
	}
	if err := unix.Mount("", dir, "", unix.MS_PRIVATE, ""); err != nil {
		return nil, fmt.Errorf("pin the mounts: %w", err)
	}
	var pinned []sandbox.Mount
	for i, m := range ms {
		target := filepath.Join(dir, strconv.Itoa(i))
		if err := pin(m, target, protected, untrusted); err != nil {
			return nil, fmt.Errorf("mount %s: %w", m.Source, err)
		}
		m.Source = target
		pinned = append(pinned, m)
	}
	return pinned, nil
}

func pin(m sandbox.Mount, target string, protected, untrusted []string) error {
	real, _, err := walk(m.Source, untrusted)
	if err != nil {
		return err
	}
	fd, err := unix.Open(m.Source, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	source := os.NewFile(uintptr(fd), m.Source)
	defer source.Close()

	self := fmt.Sprintf("/proc/self/fd/%d", fd)
	path, err := os.Readlink(self)
	if err != nil {
		return err
	}
	fi, err := source.Stat()
	if err != nil {
		return err
	}
	// The path is still the file that is open, and so what Check checks.
	if now, err := os.Lstat(path); path != real || err != nil || !os.SameFile(fi, now) {
		return errors.New("it changed as brig opened it")
	}
	if err := Check(path, protected); err != nil {
		return err
	}

	switch {
	case fi.IsDir():
		err = os.Mkdir(target, 0o700)
	case fi.Mode().IsRegular():
		err = os.WriteFile(target, nil, 0o600)
	default:
		err = errors.New("not a directory or a regular file")
	}
	if err != nil {
		return err
	}
	if err := unix.Mount(self, target, "", unix.MS_BIND, ""); err != nil {
		if userns.Rootless() && errors.Is(err, unix.EINVAL) {
			// The kernel doesn't let a user see what a mount hides.
			return errors.New("something is mounted in it, which only root can leave out: mount folders in it that hold no mount")
		}
		return err
	}
	// Nor does it get what is mounted in the source later.
	if err := unix.Mount("", target, "", unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if !m.ReadOnly {
		return nil
	}
	// gVisor holds the sandbox to it too.
	return unix.MountSetattr(unix.AT_FDCWD, target, 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
}

// CheckOwn refuses paths, brig's own files, that go through one of untrusted, directories that sandboxes may write to: they could change them.
func CheckOwn(paths, untrusted []string) error {
	for _, path := range paths {
		if path == "" {
			continue
		}
		_, through, err := walk(path, untrusted)
		// Where the user who runs brig may not go, nor may a sandbox.
		if err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
		if through {
			return fmt.Errorf("%s: a sandbox may change it", path)
		}
	}
	return nil
}

// walk is path with its links resolved, as far as it exists, and whether it goes through one of untrusted: it follows no link there.
// With an error, through is as far as brig may see.
func walk(path string, untrusted []string) (real string, through bool, err error) {
	if path, err = filepath.Abs(path); err != nil {
		return "", false, err
	}
	var writable []fs.FileInfo
	for _, dir := range untrusted {
		fi, err := os.Stat(dir)
		if err != nil {
			return "", false, err
		}
		writable = append(writable, fi)
	}
	real = "/"
	links := 0
	for names := strings.Split(path, "/"); len(names) > 0; {
		name := names[0]
		names = names[1:]
		if name == "" || name == "." {
			continue
		}
		next := filepath.Join(real, name)
		fi, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return filepath.Join(append([]string{next}, names...)...), through, nil
		}
		if err != nil {
			return "", through, err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			real, through = next, through || contains(writable, fi)
			continue
		}
		if through {
			return "", false, fmt.Errorf("%s is a link that a sandbox may have made", next)
		}
		if links++; links > 40 {
			return "", false, fmt.Errorf("%s: too many links", path)
		}
		to, err := os.Readlink(next)
		if err != nil {
			return "", false, err
		}
		if filepath.IsAbs(to) {
			real = "/"
		}
		names = append(strings.Split(to, "/"), names...)
	}
	return real, through, nil
}
