package main

import (
	"context"
	"errors"
	"os"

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
	work, err := workdir.New()
	if err != nil {
		return err
	}
	defer func() {
		if cerr := work.Close(); err == nil {
			err = cerr
		}
	}()

	var tty *os.File
	if term.IsTerminal(int(os.Stdin.Fd())) {
		tty = os.Stdin
	}
	return sandbox.Run(ctx, sandbox.Config{
		Runsc:    args.Runsc,
		Work:     work.Path,
		Rootfs:   args.Rootfs,
		Args:     args.Command,
		Env:      environ(tty != nil),
		Dir:      args.Dir,
		Hostname: "brig",
		ID:       sandbox.NewID(),
		TTY:      tty,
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
