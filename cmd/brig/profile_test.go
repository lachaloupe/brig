package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lachaloupe/cli"
)

// inHome has brig's home, configuration and state in a new directory, with files, and its working directory there too.
func inHome(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", filepath.Join(dir, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_STATE_HOME", "")
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	return dir
}

const agentYAML = `
description: "An\nagent."
command: [agent, --fast, "${cwd}"]
mount: ["${cwd}", "${state}/home:/root"]
rootfs: ~/rootfs
dir: ${cwd}
header: "api.test Authorization: Bearer $TOKEN"
children: 2
actions: []
default: deny
`

func TestProfile(t *testing.T) {
	dir := inHome(t, map[string]string{"config/brig/profiles/agent.yaml": agentYAML})
	work, state := filepath.Join(dir, "work"), filepath.Join(dir, "home/.local/state/brig/agent")
	p, err := findProfile("agent")
	if err != nil || p == nil {
		t.Fatalf("%v, %v", p, err)
	}
	flags := []string{
		"--children=2", "--default=deny", "--dir=" + work, "--header=api.test Authorization: Bearer $TOKEN",
		"--mount=" + work, "--mount=" + state + "/home:/root", "--rootfs=" + dir + "/home/rootfs",
	}
	if !slices.Equal(p.Flags, flags) || !slices.Equal(p.Command, []string{"agent", "--fast", work}) || p.Description != "An agent." {
		t.Errorf("%+v", p)
	}
	for _, name := range []string{"other", "third"} {
		if err := os.MkdirAll(filepath.Join(filepath.Dir(state), name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	others, err := otherStates("agent")
	if err != nil || !slices.Equal(others, []string{filepath.Join(filepath.Dir(state), "other"), filepath.Join(filepath.Dir(state), "third"), filepath.Join(filepath.Dir(state), "*")}) {
		t.Errorf("the others' states: %q, %v", others, err)
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"none", "../agent", "Agent", ""} {
		if p, err := findProfile(name); p != nil || err != nil {
			t.Errorf("%q: %v, %v", name, p, err)
		}
	}

	for _, c := range []struct{ argv, args, want []string }{
		{[]string{"run", "agent"}, []string{"agent"}, []string{"agent", "--fast", work}},
		{[]string{"run", "--default", "allow", "agent", "-p", "hi"}, []string{"agent", "-p", "hi"}, []string{"--default", "allow", "--", "agent", "--fast", work, "-p", "hi"}},
		{[]string{"run", "agent", "--", "sh", "-c", "id"}, []string{"agent", "--", "sh", "-c", "id"}, []string{"sh", "-c", "id"}},
		{[]string{"run", "agent", "--", "--plugin=/x"}, []string{"agent", "--", "--plugin=/x"}, []string{"--plugin=/x"}},
	} {
		if !slices.Contains(c.want, "--") {
			c.want = append([]string{"--"}, c.want...)
		}
		want := slices.Concat([]string{"run"}, flags, c.want)
		if got, err := p.line(c.argv, c.args); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q, %v; want %q", c.argv, got, err, want)
		}
	}
	for _, argv := range [][]string{{"run", "other"}, {"agent"}, {"build", "agent"}, nil} {
		if got, err := p.line(argv, []string{"agent"}); err == nil {
			t.Errorf("%q: %q, no error", argv, got)
		}
	}

	// Nothing is made until it runs.
	if _, err := os.Stat(state); err == nil {
		t.Error("its state is there before it runs")
	}
	if err := p.makeState(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(state, "home")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("its state: %v, %v", fi, err)
	}
}

// TestMakeState checks that a link that a sandbox left in its state has brig make nothing elsewhere.
func TestMakeState(t *testing.T) {
	dir := inHome(t, nil)
	p, err := parseProfile("p", []byte("command: x\nmount: ['${state}/home:/root', '${state}/home/out/new:/x']"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p.state, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(p.state, "home/out")); err != nil {
		t.Fatal(err)
	}
	if err := p.makeState(); err == nil {
		t.Error("no error")
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); err == nil {
		t.Error("made a directory out of the state")
	}
}

func TestParseProfileFails(t *testing.T) {
	inHome(t, nil)
	for yaml, want := range map[string]string{
		"":                                 "no command",
		"command: []":                      "no command",
		"[a]":                              "cannot unmarshal",
		"command: x\ndir: {a: b}":          "dir: want a string",
		"command: \"a\\e[2K\"":             "control character",
		"command: x\ndescription: \"\\r\"": "control character",
		"command: x\ndir: 1.5":             "dir: want a string",
		"command: x\nBad_Flag: x":          "isn't a flag",
		"command: x\n--dir: x":             "isn't a flag",
		"command: x\ndir: a\ndir: b":       "already defined",
		"command: x\nmount: [[a]]":         "a list in a list",
		"command: x\nmount: [a, {b: c}]":   "want a string",
	} {
		if p, err := parseProfile("bad", []byte(yaml)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, %v; want %s", yaml, p, err, want)
		}
	}
	// It would mount another directory.
	if err := os.MkdirAll("a:/etc", 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir("a:/etc")
	if _, err := parseProfile("p", []byte("command: x\nmount: ${cwd}")); err == nil || !strings.Contains(err.Error(), "colon") {
		t.Errorf("a colon in the directory: %v", err)
	}
}

func TestRunProfile(t *testing.T) {
	dir := inHome(t, map[string]string{
		"config/brig/profiles/agent.yaml": agentYAML,
		"config/brig/profiles/bad.yaml":   "command: []",
		// Not a profile: the working directory's.
		"work/.config/brig/profiles/local.yaml": agentYAML,
	})
	t.Setenv("BRIG_SOURCE", dir)
	var line []string
	rerun = func(ctx context.Context, argv []string) error {
		line = argv
		if profileName(ctx) != "agent" {
			t.Errorf("runs profile %q", profileName(ctx))
		}
		if ran, err := runProfile(ctx, []string{"agent"}); ran || err != nil {
			t.Errorf("again: %v, %v", ran, err)
		}
		return nil
	}
	defer func(argv []string) { os.Args = argv }(os.Args)
	for _, c := range []struct {
		argv, args string
		ran        bool
		err        string
	}{
		{"brig run agent", "agent", true, ""},
		{"brig run -- agent", "agent", false, ""},
		{"brig run local", "local", false, ""},
		{"brig run bad", "bad", false, "no command"},
		{"brig run", "/bin/sh", false, ""},
		{"brig run claude", "claude", true, "no profile claude in "},
	} {
		line, os.Args = nil, strings.Fields(c.argv)
		ran, err := runProfile(t.Context(), strings.Fields(c.args))
		if ran != c.ran || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) || (line != nil) != (c.ran && c.err == "") {
			t.Errorf("%s: %v, %v, %q", c.argv, ran, err, line)
		}
	}

	var out strings.Builder
	ctx := cli.WithStdout(t.Context(), &out)
	if err := RunProfileList(ctx); err != nil || !strings.Contains(out.String(), "An agent.") || !strings.Contains(out.String(), "error: profile") {
		t.Errorf("%v\n%s", err, out.String())
	}
	out.Reset()
	if err := RunProfileShow(ctx, ProfileShowArgs{Name: "agent"}); err != nil || !strings.Contains(out.String(), "brig run '--children=2' '--default=deny'") {
		t.Errorf("%v\n%s", err, out.String())
	}
	if err := RunProfileShow(ctx, ProfileShowArgs{Name: "none"}); err == nil {
		t.Error("show none: no error")
	}
	if _, err := os.Stat(filepath.Join(dir, "home/.local/state/brig/agent/home")); err != nil {
		t.Errorf("its state isn't there once it ran: %v", err)
	}
}
