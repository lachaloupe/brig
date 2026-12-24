package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/internal/release"
)

func TestRelease(t *testing.T) {
	dir := t.TempDir()
	pubFile, sums := filepath.Join(dir, "pub"), filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sums, []byte("sums"), 0o600); err != nil {
		t.Fatal(err)
	}
	var key, other strings.Builder
	if err := run([]string{"keygen", filepath.Join(dir, "other")}, "", nil, &other); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", pubFile}, "", nil, &key); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := release.ParseKey(string(b))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"", other.String()} {
		if err := run([]string{"sign", sums}, k, pub, nil); err == nil {
			t.Errorf("signed with the key %q", k)
		}
	}
	if _, err := os.Stat(sums + ".sig"); err == nil {
		t.Error("it wrote a signature by another key")
	}
	if err := run([]string{"sign", sums}, key.String(), pub, nil); err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(sums + ".sig")
	if err != nil || !release.Verify(pub, []byte("sums"), sig) {
		t.Errorf("signature %s, %v", sig, err)
	}
	for _, args := range [][]string{nil, {"sign"}, {"sign", filepath.Join(dir, "none")}, {"check", sums}} {
		if err := run(args, key.String(), pub, nil); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}
