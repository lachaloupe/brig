package image

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/lachaloupe/brig/internal/userns"
	"golang.org/x/sys/unix"
)

// openIn opens p in root, a directory taken as a root filesystem: links resolve in it, as they do in a sandbox, so that none leads out of it.
func openIn(root *os.File, p string, flags int) (*os.File, error) {
	how := &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS}
	for try := 0; ; try++ {
		fd, err := unix.Openat2(int(root.Fd()), path.Join(".", clean(p)), how)
		// EAGAIN is for a rename meanwhile, which could have led out; what renames all the time doesn't hold brig.
		if err == unix.EINTR || err == unix.EAGAIN && try < 1000 {
			continue
		}
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: p, Err: err}
		}
		return os.NewFile(uintptr(fd), p), nil
	}
}

// openRootfs opens dir, to look in it with openIn.
func openRootfs(dir string) (*os.File, error) {
	return os.OpenFile(dir, unix.O_PATH|unix.O_DIRECTORY, 0)
}

// rootAt is the directory p in root, as an os.Root.
func rootAt(root *os.File, p string) (*os.Root, error) {
	d, err := openIn(root, p, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", d.Fd()))
}

// makeDir is the directory p in root, which it makes, with those it is in, for o, if they don't exist.
func makeDir(root *os.File, p string, o owner) (*os.Root, error) {
	p = path.Join("/", p)
	d, err := rootAt(root, p)
	if err == nil || p == "/" || !errors.Is(err, fs.ErrNotExist) {
		return d, err
	}
	parent, err := makeDir(root, path.Dir(p), o)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	base := path.Base(p)
	if err := parent.Mkdir(base, 0o755); err != nil {
		return nil, err
	}
	if err := parent.Chmod(base, 0o755); err != nil {
		return nil, err
	}
	if err := userns.Chowned(parent.Lchown(base, o.uid, o.gid), o.uid, o.gid); err != nil {
		return nil, err
	}
	return rootAt(root, p)
}

// lookupUser finds spec, NAME|UID[:GROUP|GID], in root's /etc/passwd and /etc/group, and the user's home.
// Without a group, it is the user's, or 0.
func lookupUser(root *os.File, spec string) (o owner, home string, err error) {
	name, group, hasGroup := strings.Cut(spec, ":")
	if name == "" {
		name = "0"
	}
	e, err := findEntry(root, "/etc/passwd", name)
	if err != nil {
		return o, "", err
	}
	if o.uid, err = parseID(e[2]); err != nil {
		return o, "", fmt.Errorf("user %s: %w", name, err)
	}
	// An ID with no entry has no group either.
	if len(e) > 3 {
		if o.gid, err = parseID(e[3]); err != nil {
			return o, "", fmt.Errorf("user %s: %w", name, err)
		}
	} else if e[0] != e[2] {
		return o, "", fmt.Errorf("user %s: no group in /etc/passwd", name)
	}
	if len(e) > 5 {
		home = e[5]
	}
	if home == "" {
		home = "/"
		if o.uid == 0 {
			home = "/root"
		}
	}
	if hasGroup {
		if e, err = findEntry(root, "/etc/group", group); err != nil {
			return o, "", err
		}
		if o.gid, err = parseID(e[2]); err != nil {
			return o, "", fmt.Errorf("group %s: %w", group, err)
		}
	}
	return o, home, nil
}

func parseID(s string) (int, error) {
	// The last one is chown's for no change.
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 1<<32-1 {
		return 0, fmt.Errorf("%q isn't an ID", s)
	}
	return int(n), nil
}

// findEntry is the line of the file p, /etc/passwd or /etc/group, for name, or else for the ID name, split at each colon; an ID may have none.
func findEntry(root *os.File, p, name string) ([]string, error) {
	noEntry := []string{name, "", name}
	_, idErr := parseID(name)
	f, err := openIn(root, p, os.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && idErr == nil {
			return noEntry, nil
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	defer f.Close()
	var byID []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		e := strings.Split(sc.Text(), ":")
		if len(e) < 3 {
			continue
		}
		if e[0] == name {
			return e, nil
		}
		if byID == nil && e[2] == name {
			byID = e
		}
	}
	switch {
	case sc.Err() != nil:
		return nil, fmt.Errorf("%s: %w", p, sc.Err())
	case byID != nil:
		return byID, nil
	case idErr == nil:
		return noEntry, nil
	}
	return nil, fmt.Errorf("%s: not in %s", name, p)
}
