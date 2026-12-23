// Command brig runs coding agents in gVisor sandboxes.
package main

import (
	"context"
	"fmt"

	"github.com/lachaloupe/cli"
)

//go:generate go tool cligen

var CLI = cli.Command{
	Help: "Runs coding agents in gVisor sandboxes.",
	Commands: []*cli.Command{
		{Name: "version", Handler: RunVersion},
	},
}

func main() {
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
