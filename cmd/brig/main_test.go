package main

import (
	"bytes"
	"testing"

	"github.com/lachaloupe/cli"
)

func TestVersion(t *testing.T) {
	defer func(v string) { cli.Version = v }(cli.Version)
	for set, want := range map[string]string{"": "devel\n", "v1.2.3": "v1.2.3\n"} {
		cli.Version = set
		var out bytes.Buffer
		if _, err := CLI.Run(cli.WithStdout(t.Context(), &out), []string{"version"}); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("version %q: got %q, want %q", set, out.String(), want)
		}
	}
}
