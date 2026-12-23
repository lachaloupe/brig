package main

import (
	"slices"
	"testing"
)

func TestEnviron(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("SECRET", "s3cret")
	env := environ(false)
	if len(env) != 2 {
		t.Errorf("without a terminal: %q", env)
	}
	if env = environ(true); len(env) != 3 || !slices.Contains(env, "TERM=xterm") {
		t.Errorf("with a terminal: %q", env)
	}
}
