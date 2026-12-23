// Package workdir gives each brig a directory for its working files: its sandboxes' bundles, and what it mounts for them.
//
// The directories are in Base, which only root reaches: a sandbox that reached them could change a bundle before runsc reads it.
// A brig holds a lock on its own as long as it lives, so that the next brig removes those of brigs that died.
package workdir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Base is where the directories are.
const Base = "/run/brig"

const (
	// lockName is the file, in Base, that a brig locks while it makes or removes directories.
	lockName = "lock"
	// prefix is that of the directories' names; a directory's lock is the file of its name with lockSuffix.
	prefix     = "run-"
	lockSuffix = ".lock"
)

// Dir is a brig's directory.
type Dir struct {
	Path string
	base string
	lock *os.File
}

// New removes the directories of the brigs that died, and makes a new one.
func New() (*Dir, error) {
	return newIn(Base)
}

func newIn(base string) (*Dir, error) {
	if err := checkBase(base); err != nil {
		return nil, err
	}
	unlock, err := lockBase(base)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := sweep(base); err != nil {
		return nil, err
	}
	path, err := os.MkdirTemp(base, prefix)
	if err != nil {
		return nil, err
	}
	lock, err := tryLock(path + lockSuffix)
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return &Dir{Path: path, base: base, lock: lock}, nil
}

// checkBase makes base if it doesn't exist, and refuses one that isn't a directory of brig's own, or that others reach.
func checkBase(base string) error {
	if err := os.Mkdir(base, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(base)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s: not a directory of brig's", base)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: others than its owner reach it (mode %#o)", base, fi.Mode().Perm())
	}
	return nil
}

func lockBase(base string) (unlock func(), err error) {
	f, err := os.OpenFile(filepath.Join(base, lockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", base, err)
	}
	return func() { f.Close() }, nil
}

// tryLock locks the file at path, which it makes if it doesn't exist, until it is closed; it fails if another process has it.
func tryLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return f, nil
}

// sweep removes the directories in base that no brig locks.
// One it can't remove stays, for the next brig: it stops no brig from running.
func sweep(base string) error {
	paths, err := filepath.Glob(filepath.Join(base, prefix+"*"))
	if err != nil {
		return err
	}
	for _, path := range paths {
		// A lock may be all that is left of its directory.
		path = strings.TrimSuffix(path, lockSuffix)
		lock, err := tryLock(path + lockSuffix)
		if err != nil {
			continue
		}
		if Remove(path) == nil {
			os.Remove(path + lockSuffix)
		}
		lock.Close()
	}
	return nil
}

// Close removes the directory.
func (d *Dir) Close() error {
	unlock, err := lockBase(d.base)
	if err != nil {
		return err
	}
	defer unlock()
	defer d.lock.Close()
	if err := Remove(d.Path); err != nil {
		return err
	}
	return os.Remove(d.Path + lockSuffix)
}

// Remove unmounts what is mounted at path and in it, then removes path: never what a mount holds, as it leaves path if anything is still mounted there.
func Remove(path string) error {
	mounts, err := mountsIn(path)
	if err != nil {
		return err
	}
	// The deepest first, and the last mounted first at a same path: a mount may be in another.
	slices.SortStableFunc(mounts, func(a, b string) int { return len(a) - len(b) })
	for _, m := range slices.Backward(mounts) {
		if err := unix.Unmount(m, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW); err != nil {
			return fmt.Errorf("unmount %s: %w", m, err)
		}
	}
	if mounts, err = mountsIn(path); err != nil {
		return err
	}
	if len(mounts) > 0 {
		return fmt.Errorf("%s: still mounted", mounts[0])
	}
	return os.RemoveAll(path)
}

// mountsIn are the mount points at path and in it, in the order they were mounted.
func mountsIn(path string) ([]string, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return parseMounts(string(b), path), nil
}

func parseMounts(mountinfo, path string) []string {
	var mounts []string
	for line := range strings.Lines(mountinfo) {
		// The fifth field is the mount point.
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		if p := unescape(f[4]); p == path || strings.HasPrefix(p, path+"/") {
			mounts = append(mounts, p)
		}
	}
	return mounts
}

// unescape is a path as mountinfo has it, with \ooo for a space and such.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
