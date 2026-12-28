package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lachaloupe/brig/internal/release"
	"github.com/lachaloupe/brig/internal/upgrade"
	"github.com/lachaloupe/cli"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type UpgradeArgs struct {
	// Only say what it would do.
	Check bool

	// Release to install, such as v1.2.3, even an older one: by default, the latest, if it is newer.
	To string

	// gVisor's runsc, which goes with the release too, unless it is newer than the one the release was tested with.
	//cli:default=/usr/local/bin/runsc
	Runsc string
}

// RunUpgrade upgrades brig, its plugins and gVisor's runsc to a release, if brig's release key signed it.
func RunUpgrade(ctx context.Context, args UpgradeArgs) error {
	pub, err := release.PublicKey()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	tag := args.To
	if tag == "" {
		if tag, err = upgrade.Latest(ctx, releases()); err != nil {
			return err
		}
	}
	r, err := upgrade.Open(ctx, releases(), tag, pub)
	if err != nil {
		return err
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	gvisor, version, err := r.GVisor(arch)
	if err != nil {
		return err
	}
	w := cli.Stdout(ctx)
	have := runscVersion(ctx, args.Runsc)
	for _, u := range []step{
		{
			what: "brig", from: cli.Version, to: tag,
			skip:    tag == cli.Version || args.To == "" && !upgrade.Newer(tag, cli.Version),
			archive: "brig_linux_" + runtime.GOARCH + ".tar.gz", dir: filepath.Dir(exe), files: brigFiles, last: "brig",
		},
		{
			what: "runsc", from: have, to: version,
			skip:    !upgrade.OlderGVisor(have, version),
			archive: gvisor, dir: filepath.Dir(args.Runsc), files: gvisorFiles, last: "runsc",
		},
	} {
		if err := u.do(ctx, r, args.Check, w); err != nil {
			return err
		}
	}
	return nil
}

// releases is where brig's releases are: $BRIG_RELEASES, such as a mirror, by default brig's own.
func releases() string {
	return strings.TrimRight(cmp.Or(os.Getenv("BRIG_RELEASES"), upgrade.DefaultURL), "/")
}

// runscVersion is the gVisor version of the runsc at path, such as 20261214.0, or empty if there is none.
func runscVersion(ctx context.Context, path string) string {
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(string(out), "\n")
	_, version, _ := strings.Cut(first, "release-")
	return version
}

var (
	brigFiles   = regexp.MustCompile(`^brig(-[a-z0-9]+)?$`)
	gvisorFiles = regexp.MustCompile(`^(runsc|gvisor-bin/[^/]+)$`)
)

// step is the upgrade of brig, or of gVisor, from one version to another.
type step struct {
	what, from, to string
	// skip keeps from.
	skip bool
	// archive is the release's, whose files go to dir, last after those it runs.
	archive, dir string
	files        *regexp.Regexp
	last         string
}

func (u step) do(ctx context.Context, r *upgrade.Release, check bool, w io.Writer) error {
	from := cmp.Or(u.from, "none")
	switch {
	case u.skip:
		fmt.Fprintf(w, "%s: %s, which it keeps: the release has %s\n", u.what, from, u.to)
		return nil
	case check:
		fmt.Fprintf(w, "%s: %s, which it would upgrade to %s\n", u.what, from, u.to)
		return nil
	}
	if err := writable(u.dir); err != nil {
		return fmt.Errorf("%s: %w: upgrade as who may write there, such as with sudo", u.dir, err)
	}
	b, err := r.Download(ctx, u.archive)
	if err != nil {
		return err
	}
	files, err := unpack(u.archive, b, u.files)
	if err != nil {
		return fmt.Errorf("%s: %w", u.archive, err)
	}
	i := slices.IndexFunc(files, func(f unpacked) bool { return f.name == u.last })
	if i < 0 {
		return fmt.Errorf("%s: no %s", u.archive, u.last)
	}
	for _, f := range append(slices.Delete(slices.Clone(files), i, i+1), files[i]) {
		if err := replaceFile(filepath.Join(u.dir, f.name), f.content); err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "%s: %s, upgraded from %s\n", u.what, u.to, from)
	return nil
}

type unpacked struct {
	name    string
	content []byte
}

// unpack is the regular files of the archive b, a .tar.gz or a .tar.bz2 by its name, whose path files matches.
func unpack(name string, b []byte, files *regexp.Regexp) ([]unpacked, error) {
	var r io.Reader = bzip2.NewReader(bytes.NewReader(b))
	if strings.HasSuffix(name, ".gz") {
		var err error
		if r, err = gzip.NewReader(bytes.NewReader(b)); err != nil {
			return nil, err
		}
	}
	var all []unpacked
	for tr := tar.NewReader(r); ; {
		h, err := tr.Next()
		if err == io.EOF {
			return all, nil
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || !files.MatchString(name) || !fs.ValidPath(name) {
			continue
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		all = append(all, unpacked{name, content})
	}
}

// replaceFile has path be an executable of content, whole, even one that runs.
func replaceFile(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(content)
	if err = errors.Join(err, f.Chmod(0o755), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// writable is why brig can't write in dir, or make it.
func writable(dir string) error {
	err := unix.Access(dir, unix.W_OK)
	if errors.Is(err, unix.ENOENT) && dir != filepath.Dir(dir) {
		return writable(filepath.Dir(dir))
	}
	return err
}

// upgradeCommand is what upgrades this brig, for its user.
func upgradeCommand() string {
	if exe, err := os.Executable(); err == nil && writable(filepath.Dir(exe)) != nil {
		return "sudo brig upgrade"
	}
	return "brig upgrade"
}

// newerRelease looks for a release newer than this one, once a day, and only for a release's brig on a terminal, unless $BRIG_NO_UPDATE_CHECK is set.
// The function it returns says on w if it found one: it doesn't wait for the answer.
func newerRelease(ctx context.Context, w io.Writer) (say func()) {
	say = func() {}
	if os.Getenv("BRIG_NO_UPDATE_CHECK") != "" || cli.Version == "" || !term.IsTerminal(int(os.Stderr.Fd())) {
		return say
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return say
	}
	return checkRelease(ctx, filepath.Join(dir, "brig", "release-check"), w)
}

// checkRelease is newerRelease, with the file whose time is that of the last answer.
func checkRelease(ctx context.Context, stamp string, w io.Writer) (say func()) {
	if fi, err := os.Stat(stamp); err == nil && time.Since(fi.ModTime()) < 24*time.Hour {
		return func() {}
	}
	latest := make(chan string, 1)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if tag, err := upgrade.Latest(ctx, releases()); err == nil {
			latest <- tag
		}
	}()
	return func() {
		select {
		case tag := <-latest:
			if upgrade.Newer(tag, cli.Version) {
				fmt.Fprintf(w, "brig: %s is out, and this is %s: %s installs it (BRIG_NO_UPDATE_CHECK=1 stops these checks)\n", tag, cli.Version, upgradeCommand())
			}
			// Without the file, the next brig run asks again.
			// A new one: a link there, of who isn't root perhaps, has brig change nothing else.
			os.MkdirAll(filepath.Dir(stamp), 0o755)
			os.Remove(stamp)
			if f, err := os.OpenFile(stamp, os.O_CREATE|os.O_EXCL, 0o644); err == nil {
				f.Close()
			}
		default:
		}
	}
}
