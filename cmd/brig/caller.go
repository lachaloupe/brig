package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/lachaloupe/brig/internal/child"
	"github.com/lachaloupe/brig/internal/mount"
	"github.com/lachaloupe/cli"
)

// caller is what a brig run that an action started has from the one it runs in.
type caller struct {
	// id is its sandbox's, and depth how many sandboxes started the next one, up to it.
	id    string
	depth int
	// slots are those of all the sandboxes of actions.
	slots *child.Slots
	// untrusted are the directories of the host's that the sandboxes that called it may write to, as brig mounted them: they may have made links there.
	untrusted []string
	// log is where it logs, unless its profile says.
	log *slog.Logger
}

type callerKey struct{}

// callerOf is what started the brig run of ctx, or nil if the operator did.
func callerOf(ctx context.Context) *caller {
	c, _ := ctx.Value(callerKey{}).(*caller)
	return c
}

// runCalled runs a sandbox of the profile that an action names, as brig run would, with p's arguments after the profile's command.
func runCalled(ctx context.Context, p child.Profile, by caller) error {
	found, err := findProfile(p.Name)
	if err != nil {
		return err
	}
	if found == nil {
		return fmt.Errorf("no profile %s", p.Name)
	}
	if err := mount.CheckOwn([]string{found.state}, by.untrusted); err != nil {
		return err
	}
	if err := found.makeState(); err != nil {
		return err
	}
	by.id, by.depth = p.ID, p.Depth
	ctx = context.WithValue(ctx, profileKey{}, found)
	ctx = context.WithValue(ctx, callerKey{}, &by)
	ctx = cli.WithStdin(cli.WithStdout(cli.WithStderr(ctx, p.Stderr), p.Stdout), strings.NewReader(""))
	return rerun(ctx, found.run(nil, append(found.Command, p.Args...)))
}
