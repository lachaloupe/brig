package main

import (
	"errors"
	"slices"
	"testing"

	"github.com/lachaloupe/brig/internal/sandbox"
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

func TestEnums(t *testing.T) {
	n, d, f := NetTAP, DefaultAllow, LogText
	if err := errors.Join(n.UnmarshalText([]byte("none")), d.UnmarshalText([]byte("deny")), f.UnmarshalText([]byte("json"))); err != nil {
		t.Fatal(err)
	}
	if n != NetNone || d != DefaultDeny || f != LogJSON {
		t.Errorf("got %s, %s, %s", n, d, f)
	}
	if d.UnmarshalText([]byte("Deny")) == nil || d != DefaultDeny {
		t.Errorf("another value: %s", d)
	}
}

func TestStatus(t *testing.T) {
	for want, err := range map[int]error{0: nil, 3: &sandbox.ExitError{Code: 3}, -1: errors.New("killed")} {
		if got := status(err); got != want {
			t.Errorf("status(%v) = %d, want %d", err, got, want)
		}
	}
}
