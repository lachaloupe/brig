// Command brig runs coding agents in gVisor sandboxes.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/lachaloupe/brig/internal/userns"
	"github.com/lachaloupe/cli"
)

//go:generate go tool cligen

var CLI = cli.Command{
	// A terminal that closes ends brig as an interrupt does, after it cleans up, unless nohup has it go on.
	Context: func(ctx context.Context) context.Context {
		if !signal.Ignored(syscall.SIGHUP) {
			ctx, _ = signal.NotifyContext(ctx, syscall.SIGHUP)
		}
		return ctx
	},
	Help: "Runs coding agents in gVisor sandboxes.",
	Commands: []*cli.Command{
		{Name: "run", Handler: RunRun},
		{Name: "build", Handler: RunBuild},
		{Name: "image", Help: "Manages the images that sandboxes run on.", Commands: []*cli.Command{
			{Name: "pull", Handler: RunImagePull},
			{Name: "list", Handler: RunImageList},
			{Name: "remove", Handler: RunImageRemove},
			{Name: "prune", Handler: RunImagePrune},
		}},
		{Name: "install", Handler: RunInstall},
		{Name: "profile", Help: "Shows the profiles, brig run's flags and commands by name.", Commands: []*cli.Command{
			{Name: "list", Handler: RunProfileList},
			{Name: "show", Handler: RunProfileShow},
		}},
		{Name: "upgrade", Handler: RunUpgrade},
		{Name: "version", Handler: RunVersion},
	},
}

func main() {
	if err := userns.Stage(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	// A write to a stdout or stderr that is a pipe its reader closed, such as brig run ... | head, fails rather than kills brig, which then cleans up after its sandbox.
	// A handler, not SIGPIPE ignored, which runsc would inherit.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	rerun = func(ctx context.Context, argv []string) error {
		_, err := CLI.Run(ctx, argv)
		return err
	}
	CLI.Main()
}

// RunVersion prints brig's version.
func RunVersion(ctx context.Context) error {
	v := cli.Version
	if v == "" {
		v = "devel"
	}
	_, err := fmt.Fprintln(cli.Stdout(ctx), v)
	return err
}
