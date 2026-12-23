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

func TestSetEnv(t *testing.T) {
	env, err := setEnv([]string{"PATH=/bin", "HOME=/root", "HOMEDIR=x"}, []string{"HOME=/work", "KEY=a=b", "EMPTY="})
	if want := []string{"PATH=/bin", "HOMEDIR=x", "HOME=/work", "KEY=a=b", "EMPTY="}; err != nil || !slices.Equal(env, want) {
		t.Errorf("got %q, %v, want %q", env, err, want)
	}
	for _, bad := range []string{"KEY", "=x", "1A=x", "A-B=x"} {
		if _, err := setEnv(nil, []string{bad}); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}
