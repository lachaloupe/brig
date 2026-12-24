package main

import (
	"errors"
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
