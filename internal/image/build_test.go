package image

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/lachaloupe/brig/internal/workdir"
)

// testBuild builds dockerfile in a store, with a context of files, and RUN steps that write their command to /ran.
type testBuild struct {
	Build
	store *Store
	steps []Step
	out   strings.Builder
}

func newBuild(t *testing.T, files map[string]string) *testBuild {
	t.Helper()
	b := &testBuild{store: openStore(t, t.TempDir())}
	b.Name, b.Context, b.Progress = "test", tree(t, files), &b.out
	b.Run = func(_ context.Context, step Step) error {
		b.steps = append(b.steps, step)
		if step.Args[len(step.Args)-1] == "fail" {
			return errors.New("it failed")
		}
		f, err := os.OpenFile(filepath.Join(step.Rootfs, "ran"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.WriteString(f, step.Args[len(step.Args)-1]+"\n")
		return err
	}
	return b
}

func (b *testBuild) build(t *testing.T, dockerfile string) (*Image, error) {
	t.Helper()
	b.steps = nil
	b.out.Reset()
	b.Work = t.TempDir()
	b.Dockerfile = filepath.Join(b.Work, "Dockerfile")
	if err := os.WriteFile(b.Dockerfile, []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	return b.store.Build(t.Context(), b.Build)
}

func (b *testBuild) mustBuild(t *testing.T, dockerfile string) *Image {
	t.Helper()
	img, err := b.build(t, dockerfile)
	if err != nil {
		t.Fatalf("%v\n%s", err, b.out.String())
	}
	return img
}

// read is the file p of img.
func (b *testBuild) read(t *testing.T, img *Image, p string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "image")
	root, err := b.store.Mount(dir, img)
	defer workdir.Remove(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		return err.Error()
	}
	return string(c)
}

func TestBuild(t *testing.T) {
	wantRoot(t)
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	ref := newRegistry(t) + "/base:1"
	push(t, ref, nil, mutate.Addendum{Layer: layer(t, tar.Header{Name: "from-base"}, tar.Header{Name: "home/", Typeflag: tar.TypeDir})})
	b := newBuild(t, map[string]string{
		"a": "a", "b": "b", "passwd": "app:x:1000:1001::/home/app:\n", "sub/c": "c", "secret": "s", ".dockerignore": "secret\n",
	})
	b.Args = map[string]string{"GREETING": "bonjour", "TYPO": "x"}
	img := b.mustBuild(t, `# syntax=docker/dockerfile:1
ARG BASE=`+ref+`
ARG KIND=global
FROM $BASE AS Tools
COPY sub /sub
RUN tools

FROM --platform=linux/$TARGETARCH ${BASE} AS other
RUN fail

FROM $BASE
ARG GREETING=hi
ARG KIND
ARG NONE
ENV NAME=world LANG=fr
COPY passwd /etc/
WORKDIR /work
WORKDIR sub
COPY a b ./
COPY --from=tools --chown=app /sub/c /ran /tools/
COPY --chmod=600 <<EOT /note
$GREETING
EOT
USER app
RUN echo $NAME
RUN <<EOT
line 1
EOT
RUN cat <<A <<B
a
A
b
B
SHELL ["/bin/bash", "-c"]
RUN shell
RUN ["exec", "form"]
CMD ["ignored"]
`)
	for p, want := range map[string]string{
		"from-base": "from-base", "work/sub/a": "a", "work/sub/b": "b", "tools/c": "c", "tools/ran": "tools\n", "note": "bonjour\n",
		"ran": "echo $NAME\nline 1\n\ncat <<A <<B\na\nA\nb\nB\nshell\nform\n",
	} {
		if got := b.read(t, img, p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	// Nothing is left of what brig mounts in a step's sandbox.
	for _, id := range img.Layers {
		for _, p := range []string{"proc", "dev", "etc/resolv.conf", "run"} {
			if _, err := os.Lstat(b.store.path("layers", id, p)); err == nil {
				t.Errorf("a layer has /%s", p)
			}
		}
	}
	if len(b.steps) != 6 {
		t.Fatalf("%d steps, want 6: the stage other isn't wanted", len(b.steps))
	}
	s := b.steps[1]
	wantEnv := []string{"GREETING=bonjour", "KIND=global", "LANG=fr", "NAME=world", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/home/app"}
	if got := slices.Sorted(slices.Values(s.Env)); !slices.Equal(got, slices.Sorted(slices.Values(wantEnv))) || s.Dir != "/work/sub" || s.UID != 1000 || s.GID != 1001 {
		t.Errorf("%+v", s)
	}
	if got := b.steps[4].Args; !slices.Equal(got, []string{"/bin/bash", "-c", "shell"}) {
		t.Errorf("SHELL: %q", got)
	}
	if got := b.steps[5].Args; !slices.Equal(got, []string{"exec", "form"}) {
		t.Errorf("exec form: %q", got)
	}
	if !slices.Equal(img.Env, []string{"NAME=world", "LANG=fr"}) || img.User != "app" || img.WorkingDir != "/work/sub" {
		t.Errorf("%+v", img)
	}
	for _, want := range []string{"build test\n", "[tools] RUN tools\n", "[2] CMD (ignored", "warning: no ARG TYPO"} {
		if !strings.Contains(b.out.String(), want) {
			t.Errorf("no %q in\n%s", want, b.out.String())
		}
	}
	if kept, err := b.store.Built("test"); err != nil || kept.Digest != img.Digest {
		t.Errorf("kept: %+v, %v", kept, err)
	}
	if err := b.store.Remove("test"); err != nil {
		t.Error(err)
	}
	if kept, err := b.store.Built("test"); err != nil || kept != nil {
		t.Errorf("removed: %+v, %v", kept, err)
	}
}

func TestBuildCache(t *testing.T) {
	wantRoot(t)
	b := newBuild(t, map[string]string{"a": "1", "other": "1"})
	const dockerfile = "FROM scratch\nARG V\nCOPY a /\nRUN one\n"
	first := b.mustBuild(t, dockerfile)
	steps := func(want int, why string) *Image {
		t.Helper()
		img := b.mustBuild(t, dockerfile)
		if len(b.steps) != want {
			t.Errorf("%s: %d steps, want %d", why, len(b.steps), want)
		}
		return img
	}
	if img := steps(0, "the same"); img.Digest != first.Digest {
		t.Error("the same build has another digest")
	}
	if !strings.Contains(b.out.String(), "RUN one (cached)") {
		t.Errorf("%s", b.out.String())
	}
	b.Quiet = true
	if steps(0, "quiet"); b.out.Len() > 0 {
		t.Errorf("quiet: %s", b.out.String())
	}
	if err := os.WriteFile(filepath.Join(b.Context, "other"), []byte("2"), 0o644); err != nil {
		t.Fatal(err)
	}
	steps(0, "a file it doesn't copy")
	if err := os.WriteFile(filepath.Join(b.Context, "a"), []byte("2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if img := steps(1, "a file it copies"); img.Digest == first.Digest || b.read(t, img, "a") != "2" {
		t.Error("another file, and the same image")
	}
	b.Args = map[string]string{"V": "2"}
	steps(1, "an argument")
	b.NoCache = true
	steps(1, "no cache")
	b.NoCache = false

	// The heredoc's lines aren't in the instruction's.
	b.mustBuild(t, "FROM scratch\nRUN <<E\n1\nE\n")
	if b.mustBuild(t, "FROM scratch\nRUN <<E\n2\nE\n"); len(b.steps) != 1 {
		t.Error("another heredoc: cached")
	}
}

// TestBuildChanged checks that a file that changes once it is hashed doesn't make the layer of the one that was.
func TestBuildChanged(t *testing.T) {
	wantRoot(t)
	b := newBuild(t, map[string]string{"a": "1"})
	b.Progress = writerFunc(func(p []byte) (int, error) {
		if strings.Contains(string(p), "COPY") {
			return len(p), os.WriteFile(filepath.Join(b.Context, "a"), []byte("2"), 0o644)
		}
		return len(p), nil
	})
	if _, err := b.build(t, "FROM scratch\nCOPY a /\n"); !errors.Is(err, errChanged) {
		t.Errorf("%v", err)
	}
	if layers, _ := os.ReadDir(b.store.path("layers")); len(layers) > 0 {
		t.Errorf("kept %v", layers)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestBuildRefuses(t *testing.T) {
	b := newBuild(t, map[string]string{"a": "", "b": ""})
	for dockerfile, want := range map[string]string{
		"":                                    "no build stage|empty|no FROM|file with no instructions",
		"RUN x":                               "no build stage in current context",
		"# syntax=evil/x\nFROM scratch":       "doesn't support # syntax=evil/x",
		"FROM --platform=linux/s390x scratch": "doesn't support another platform",
		"FROM scratch\nRUN --mount=type=cache,target=/x y": "doesn't support --mount",
		"FROM scratch\nRUN --network=host y":               "doesn't support --network",
		"FROM scratch\nRUN <<E\n#!/bin/x\nE\n":             "interpreter of its own",
		"FROM scratch\nADD https://a.test/x /":             "doesn't support a URL",
		"FROM scratch\nADD git@a.test:x /":                 "doesn't support a URL",
		"FROM scratch\nONBUILD RUN x":                      "line 2: ONBUILD: brig doesn't support",
		"FROM scratch\nCOPY --exclude=a . /":               "doesn't support --parents and --exclude",
		"FROM scratch\nCOPY --chmod=u+x a /":               "octal",
		"FROM scratch\nCOPY --chmod=10000 a /":             "octal",
		"FROM scratch\nCOPY none /":                        "no such file",
		// Neither a stage after, nor itself: an image's name, then.
		"FROM scratch AS a\nCOPY --from=Not/an/image x /": "could not parse",
	} {
		_, err := b.build(t, dockerfile)
		if err == nil || !slices.ContainsFunc(strings.Split(want, "|"), func(w string) bool { return strings.Contains(err.Error(), w) }) {
			t.Errorf("%q: %v, want %s", dockerfile, err, want)
		}
	}
	b.Target = "none"
	if _, err := b.build(t, "FROM scratch"); err == nil || !strings.Contains(err.Error(), "no stage none") {
		t.Errorf("--target: %v", err)
	}
	b.Name = "../x"
	if _, err := b.build(t, "FROM scratch"); err == nil || !strings.Contains(err.Error(), "image name") {
		t.Errorf("a bad name: %v", err)
	}
	if img, err := b.store.Built("../x"); img != nil || err != nil {
		t.Errorf("a bad name: %v, %v", img, err)
	}
}

func TestBuildFails(t *testing.T) {
	wantRoot(t)
	b := newBuild(t, nil)
	if _, err := b.build(t, "FROM scratch\nRUN fail\n"); err == nil || !strings.Contains(err.Error(), "line 2: RUN: it failed") {
		t.Errorf("%v", err)
	}
	if layers, _ := os.ReadDir(b.store.path("layers")); len(layers) > 0 {
		t.Errorf("kept %v", layers)
	}
	if left, _ := os.ReadDir(b.store.path("tmp")); len(left) > 0 {
		t.Errorf("left %v", left)
	}
	if _, err := b.build(t, "FROM scratch\nUSER nobody\nRUN x\n"); err == nil || !strings.Contains(err.Error(), "nobody") {
		t.Errorf("no such user: %v", err)
	}
}
