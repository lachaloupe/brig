package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lachaloupe/cli"
)

func TestUnpack(t *testing.T) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, h := range []tar.Header{
		{Name: "./brig", Size: 1}, {Name: "brig-aws", Size: 1},
		{Name: "../brig", Size: 1}, {Name: "/brig", Size: 1}, {Name: "sub/brig", Size: 1}, {Name: "README", Size: 1},
		{Name: "brig-link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
	} {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("xyz")[:h.Size])
	}
	w.Close()
	z.Close()
	files, err := unpack("a.tar.gz", b.Bytes(), brigFiles)
	if err != nil || len(files) != 2 || files[0].name != "brig" || files[1].name != "brig-aws" {
		t.Errorf("%v, %v", files, err)
	}
	for _, name := range []string{"a.tar.gz", "a.tar.bz2"} {
		if _, err := unpack(name, []byte("not one"), brigFiles); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if gvisorFiles.MatchString("gvisor-bin/a/b") || !gvisorFiles.MatchString("gvisor-bin/a") {
		t.Error("gVisor's files")
	}
}

func TestReplaceFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "brig")
	for _, content := range []string{"old", "new"} {
		if err := replaceFile(path, []byte(content)); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%v, %v", fi, err)
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != content {
			t.Errorf("%q, %v", b, err)
		}
	}
	if left, err := os.ReadDir(filepath.Dir(path)); err != nil || len(left) != 1 {
		t.Errorf("left %v, %v", left, err)
	}
}

func TestCheckRelease(t *testing.T) {
	asked := make(chan struct{}, 10)
	tag := "v1.1.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/latest/download/VERSION" {
			t.Errorf("asked for %s", r.URL)
		}
		if tag == "" {
			http.NotFound(w, r)
		} else {
			w.Write([]byte(tag))
		}
		asked <- struct{}{}
	}))
	defer srv.Close()
	t.Setenv("BRIG_RELEASES", srv.URL+"/")
	defer func(v string) { cli.Version = v }(cli.Version)
	cli.Version = "v1.0.0"
	stamp := filepath.Join(t.TempDir(), "brig", "check")

	// check asks, and says until it says something, or keeps the time of the answer.
	check := func() string {
		t.Helper()
		var out strings.Builder
		say := checkRelease(t.Context(), stamp, &out)
		<-asked
		for range 100 {
			say()
			if _, err := os.Stat(stamp); err == nil || tag == "" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return out.String()
	}
	tag = ""
	if got := check(); got != "" {
		t.Errorf("no answer: %q", got)
	}
	if _, err := os.Stat(stamp); err == nil {
		t.Error("no answer: it won't ask again")
	}
	tag = "v1.1.0"
	if got := check(); !strings.Contains(got, "v1.1.0 is out, and this is v1.0.0") {
		t.Errorf("a newer one: %q", got)
	}
	checkRelease(t.Context(), stamp, nil)()
	if len(asked) != 0 {
		t.Error("it asked twice in a day")
	}
	// A link where brig keeps the time.
	kept := filepath.Join(t.TempDir(), "kept")
	if err := errors.Join(os.WriteFile(kept, []byte("kept"), 0o600), os.Remove(stamp), os.Symlink(kept, stamp)); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(stamp, old, old); err != nil {
		t.Fatal(err)
	}
	cli.Version = "v1.1.0"
	if got := check(); got != "" {
		t.Errorf("the same: %q", got)
	}
	for range 100 {
		if fi, err := os.Lstat(stamp); err == nil && fi.Mode().IsRegular() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if b, err := os.ReadFile(kept); err != nil || string(b) != "kept" {
		t.Errorf("the file it links to: %q, %v", b, err)
	}

	// Not in a test, whose stderr is no terminal.
	newerRelease(context.Background(), nil)()
}

func TestWritable(t *testing.T) {
	dir := t.TempDir()
	if err := writable(filepath.Join(dir, "a", "b")); err != nil {
		t.Error(err)
	}
	if err := writable("/proc/none/x"); err == nil {
		t.Error("/proc: writable")
	}
}
