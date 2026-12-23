package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/lachaloupe/brig/internal/mount"
	"github.com/lachaloupe/brig/internal/sandbox"
	"github.com/lachaloupe/brig/internal/workdir"
	"github.com/lachaloupe/cli"
	"golang.org/x/term"
)

type RunArgs struct {
	// Command to run in the sandbox, and its arguments: the flags after it are its own.
	//cli:rest
	//cli:default=/bin/sh
	Command []string

	// Directories or files of the host mounted in the sandbox: HOST_PATH[:SANDBOX_PATH][:ro|:rw], at the same path and read-write by default.
	// What the sandbox writes there is on the host, not in the in-memory layer: mount nothing that holds credentials.
	Mount []string

	// Variables set in the sandbox's environment: NAME=VALUE.
	Env []string

	// Directory mounted as the sandbox's root filesystem, read-only under an in-memory layer.
	//cli:path=dir
	//cli:default=/var/lib/brig/rootfs
	Rootfs string

	// gVisor's runsc.
	//cli:path=exec
	//cli:default=/usr/local/bin/runsc
	Runsc string

	// Working directory of the command in the sandbox.
	//cli:alias=w
	//cli:default=/root
	Dir string

	// Directory for runsc's debug logs.
	//cli:path=dir
	Debug string
}

// RunRun runs a command in a new sandbox and exits with its exit status.
func RunRun(ctx context.Context, args RunArgs) error {
	err := run(ctx, args)
	if exit, ok := errors.AsType[*sandbox.ExitError](err); ok {
		// The command's own failure, which it reported itself.
		os.Exit(exit.Code)
	}
	return err
}

func run(ctx context.Context, args RunArgs) (err error) {
	mounts, err := mount.ParseAll(args.Mount)
	if err != nil {
		return err
	}
	var tty *os.File
	if term.IsTerminal(int(os.Stdin.Fd())) {
		tty = os.Stdin
	}
	env, err := setEnv(environ(tty != nil), args.Env)
	if err != nil {
		return err
	}
	protected, err := protectedPaths(args)
	if err != nil {
		return err
	}
	if err := mount.Check(args.Rootfs, protected); err != nil {
		return fmt.Errorf("root filesystem: %w", err)
	}
	// Nor may the sandbox write its root filesystem, which is the next one's too.
	protected = append(protected, args.Rootfs)

	work, err := workdir.New()
	if err != nil {
		return err
	}
	defer func() {
		if cerr := work.Close(); err == nil {
			err = cerr
		}
	}()

	if mounts, err = mount.Pin(filepath.Join(work.Path, "mounts"), mounts, protected); err != nil {
		return err
	}
	return sandbox.Run(ctx, sandbox.Config{
		Runsc:    args.Runsc,
		Work:     work.Path,
		Rootfs:   args.Rootfs,
		Args:     args.Command,
		Env:      env,
		Dir:      args.Dir,
		Hostname: "brig",
		ID:       sandbox.NewID(),
		TTY:      tty,
		Mounts:   mounts,
		Debug:    args.Debug,
		Stdin:    cli.Stdin(ctx),
		Stdout:   cli.Stdout(ctx),
		Stderr:   cli.Stderr(ctx),
	})
}

// environ is the sandbox's environment: nothing of brig's own but the terminal's type.
func environ(tty bool) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
	}
	if t := os.Getenv("TERM"); tty && t != "" {
		env = append(env, "TERM="+t)
	}
	return env
}

var envRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// setEnv is env with vars, NAME=VALUE, set: each replaces the variable of its name.
func setEnv(env, vars []string) ([]string, error) {
	for _, v := range vars {
		name := envRE.FindString(v)
		if name == "" {
			return nil, fmt.Errorf("env %q: want NAME=VALUE", v)
		}
		env = append(slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, name) }), v)
	}
	return env, nil
}

// protectedPaths are the host's files that brig reads, runs or writes, and the processes' own, with their environment: a mount must give the sandbox none.
func protectedPaths(args RunArgs) ([]string, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return []string{workdir.Base, "/proc", "/sys", exe, args.Runsc, args.Debug}, nil
}
