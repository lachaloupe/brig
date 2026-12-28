package image

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lachaloupe/brig/internal/userns"
	"golang.org/x/sys/unix"
)

// Mount mounts img in dir, as MountDir does a directory.
func (s *Store) Mount(dir string, img *Image) (string, error) {
	lower, err := lowerdir(img.Layers)
	if err != nil {
		return "", fmt.Errorf("image %s: %w", img.Name, err)
	}
	root, err := mountLayers(dir, s.path("layers"), lower)
	if err != nil {
		return "", fmt.Errorf("image %s: %w", img.Name, err)
	}
	return root, nil
}

// MountDir mounts the root filesystem rootfs in dir, a new directory that no sandbox reaches, and returns where.
// What is written there, such as what runsc makes to mount files on, stays in memory: rootfs never changes.
// workdir.Remove unmounts it.
func MountDir(dir, rootfs string) (string, error) {
	root, err := mountLayers(dir, rootfs, ".")
	if err != nil {
		return "", fmt.Errorf("root filesystem %s: %w", rootfs, err)
	}
	return root, nil
}

// mountLayers mounts lower, overlayfs's option, whose paths are in from.
func mountLayers(dir, from, lower string) (string, error) {
	root, err := newRoot(dir)
	if err != nil {
		return "", err
	}
	// overlayfs can't write to every file system, but can to a tmpfs.
	upper, work := filepath.Join(dir, "upper"), filepath.Join(dir, "work")
	if err := os.Mkdir(upper, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(upper, 0o755); err != nil {
		return "", err
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return "", err
	}
	return root, overlay(root, from, lower, upper, work)
}

// newRoot is a directory to mount a root filesystem on, in dir, which it makes: a tmpfs, whose mounts are nowhere else.
func newRoot(dir string) (string, error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NODEV|unix.MS_NOSUID, "mode=700"); err != nil {
		return "", fmt.Errorf("mount %s: %w", dir, err)
	}
	if err := unix.Mount("", dir, "", unix.MS_PRIVATE, ""); err != nil {
		return "", fmt.Errorf("mount %s: %w", dir, err)
	}
	root := filepath.Join(dir, "root")
	return root, os.Mkdir(root, 0o700)
}

// overlay mounts an overlayfs at root, with its relative paths in from: they are shorter, as they must fit in a page, and from may have a : or a comma.
func overlay(root, from, lower, upper, work string) error {
	options := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work + ",index=off,metacopy=off"
	if userns.Rootless() {
		// The attributes that a user may set; overlayfs then takes no redirect_dir=off, which nofollow is stricter than.
		options += ",userxattr,redirect_dir=nofollow"
	} else {
		options += ",redirect_dir=off"
	}
	if len(options) >= os.Getpagesize() {
		return errors.New("too many layers for overlayfs")
	}
	errs := make(chan error)
	go func() {
		// The thread has a working directory of its own, and ends with the goroutine, as it stays locked.
		runtime.LockOSThread()
		err := unix.Unshare(unix.CLONE_FS)
		if err == nil {
			err = unix.Chdir(from)
		}
		if err == nil {
			err = unix.Mount("overlay", root, "overlay", unix.MS_NODEV|unix.MS_NOSUID, options)
		}
		errs <- err
	}()
	if err := <-errs; err != nil {
		return fmt.Errorf("mount overlay: %w", err)
	}
	return nil
}

// lowerdir is overlayfs's option for layers, relative to their directory, the top one first.
// overlayfs refuses a layer that is there twice; the top one hides the other.
func lowerdir(layers []string) (string, error) {
	var ids []string
	for _, id := range slices.Backward(layers) {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return "", errors.New("an image with no layers")
	}
	return strings.Join(ids, ":"), nil
}
