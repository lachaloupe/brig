package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/internal/child"
	"github.com/lachaloupe/cli"
)

func TestRunCalled(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	profiles := filepath.Join(home, ".config", "brig", "profiles")
	os.MkdirAll(profiles, 0o700)
	os.WriteFile(filepath.Join(profiles, "tool.yaml"), []byte("command: [tool]\nnet: none\nmount: '${state}/data'\n"), 0o600)

	var line []string
	old := rerun
	defer func() { rerun = old }()
	rerun = func(ctx context.Context, argv []string) error {
		line = argv
		if by := callerOf(ctx); by == nil || by.id != "brig-1" || by.depth != 2 {
			t.Errorf("called by %+v", by)
		}
		if profileName(ctx) != "tool" {
			t.Errorf("profile %q", profileName(ctx))
		}
		if b, err := io.ReadAll(cli.Stdin(ctx)); len(b) > 0 || err != nil {
			t.Errorf("stdin %q, %v", b, err)
		}
		io.WriteString(cli.Stdout(ctx), "out")
		io.WriteString(cli.Stderr(ctx), "err")
		return nil
	}
	var stdout, stderr strings.Builder
	p := child.Profile{Name: "tool", Args: []string{"--", "--env=X=1", "sh"}, ID: "brig-1", Depth: 2, Stdout: &stdout, Stderr: &stderr}
	if err := runCalled(t.Context(), p, caller{}); err != nil {
		t.Fatal(err)
	}
	// The arguments are the command's, never brig's.
	if i := slices.Index(line, "--"); i < 0 || !slices.Equal(line[i:], []string{"--", "tool", "--", "--env=X=1", "sh"}) {
		t.Errorf("runs %q", line)
	}
	if stdout.String() != "out" || stderr.String() != "err" {
		t.Errorf("output %q, %q", &stdout, &stderr)
	}

	line = nil
	state := filepath.Join(home, ".local", "state")
	if err := runCalled(t.Context(), p, caller{untrusted: []string{state}}); err == nil || line != nil {
		t.Errorf("its state is where a sandbox may write: %v, ran %q", err, line)
	}
	p.Name = "none"
	if err := runCalled(t.Context(), p, caller{}); err == nil || line != nil {
		t.Errorf("no profile: %v, ran %q", err, line)
	}
}
