package image

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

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
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	// overlayfs can't write to every file system, but can to a tmpfs.
	if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NODEV, "mode=700"); err != nil {
		return "", fmt.Errorf("mount %s: %w", dir, err)
	}
	// What is mounted in it is nowhere else.
	if err := unix.Mount("", dir, "", unix.MS_PRIVATE, ""); err != nil {
		return "", fmt.Errorf("mount %s: %w", dir, err)
	}
	root, upper, work := filepath.Join(dir, "root"), filepath.Join(dir, "upper"), filepath.Join(dir, "work")
	for _, d := range []string{root, upper, work} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(upper, 0o755); err != nil {
		return "", err
	}
	options := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work + ",redirect_dir=off,index=off,metacopy=off"
	if len(options) >= os.Getpagesize() {
		return "", errors.New("too many layers for overlayfs")
	}
	if err := mountFrom(from, root, options); err != nil {
		return "", fmt.Errorf("mount overlay: %w", err)
	}
	return root, nil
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

// mountFrom mounts an overlayfs at target, with the relative paths of options in dir: they are shorter, as the options must fit in a page, and dir's may have a : or a comma.
func mountFrom(dir, target, options string) error {
	errs := make(chan error)
	go func() {
		// The thread has a working directory of its own, and ends with the goroutine, as it stays locked.
		runtime.LockOSThread()
		err := unix.Unshare(unix.CLONE_FS)
		if err == nil {
			err = unix.Chdir(dir)
		}
		if err == nil {
			err = unix.Mount("overlay", target, "overlay", unix.MS_NODEV, options)
		}
		errs <- err
	}()
	return <-errs
}
