package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/profiles"
	"github.com/lachaloupe/cli"
)

const appYAML = "command: [app]\nimage: app\n"

func TestInstall(t *testing.T) {
	dir := inHome(t, map[string]string{
		"src/profiles/app.yaml":        appYAML,
		"src/profiles/other.yaml":      "command: [x]\nimage: alpine\n",
		"src/profiles/bad.yaml":        "command: []\n",
		"src/images/app/Dockerfile":    "FROM alpine\nCOPY bin/run /\n",
		"src/images/app/bin/run":       "#!/bin/sh\n",
		"src/images/app/.dockerignore": "x\n",
	})
	src := filepath.Join(dir, "src")
	if err := os.Chmod(filepath.Join(src, "images/app/bin/run"), 0o755); err != nil {
		t.Fatal(err)
	}
	recipe := filepath.Join(dir, "config/brig/images/app")
	try := func(name string, force bool, want string) {
		t.Helper()
		var out strings.Builder
		err := install(t.Context(), InstallArgs{Name: name, Source: src, Force: force}, &out)
		got := out.String()
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, want) {
			t.Errorf("%s: %s; want %s", name, got, want)
		}
	}
	try("app", false, recipe+": installed")
	try("app", false, recipe+": unchanged")
	try("other", false, "other.yaml: installed")
	try("none", false, "no profile none")
	try("../app", false, "isn't a profile's name")
	try("bad", false, "no command")
	if fi, err := os.Stat(filepath.Join(recipe, "bin/run")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("run: %v, %v", fi, err)
	}

	// A new version replaces what brig installed.
	if err := os.WriteFile(filepath.Join(src, "images/app/Dockerfile"), []byte("FROM alpine:3\nCOPY bin/run /\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	try("app", false, recipe+": installed")

	// A change of the user's is kept, and then nothing else is written.
	if err := os.WriteFile(filepath.Join(recipe, "mine"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "profiles/app.yaml"), []byte(appYAML+"net: none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	try("app", false, "images/app isn't as brig installed it")
	if b, err := os.ReadFile(filepath.Join(dir, "config/brig/profiles/app.yaml")); err != nil || string(b) != appYAML {
		t.Errorf("the profile: %s, %v", b, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config/brig/profiles/app.yaml"), []byte(appYAML+"net: none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	try("app", false, "images/app isn't as")
	try("app", true, recipe+": installed")
	if _, err := os.Stat(filepath.Join(recipe, "mine")); err == nil {
		t.Error("the recipe still has what the source hasn't")
	}
	for _, d := range []string{"profiles", "images"} {
		if left, _ := filepath.Glob(filepath.Join(dir, "config/brig", d, ".install-*")); left != nil {
			t.Errorf("left %q", left)
		}
	}

	// A link would have it read elsewhere.
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "images/app/link")); err != nil {
		t.Fatal(err)
	}
	try("app", true, "isn't a regular file")
}

func TestDefaultSource(t *testing.T) {
	defer func(v string) { cli.Version = v }(cli.Version)
	t.Setenv("BRIG_SOURCE", "")
	for version, want := range map[string]string{"": "/brig/main", "v1.2.3": "/brig/v1.2.3"} {
		cli.Version = version
		if got := source("").String(); !strings.HasSuffix(got, want) {
			t.Errorf("of %q: %s", version, got)
		}
	}
}

func TestInstallFromURL(t *testing.T) {
	files := map[string]string{
		"/profiles/app.yaml":       appYAML,
		"/images/app/Dockerfile":   "FROM alpine AS a\nCOPY run /\nADD ../conf/x /\nCOPY --from=a /etc/none /\nCOPY <<E /y\nE\n",
		"/images/app/run":          "run",
		"/images/app/conf/x":       "x",
		"/profiles/all.yaml":       "command: x\nimage: all",
		"/images/all/Dockerfile":   "FROM alpine\nCOPY . /\n",
		"/profiles/lost.yaml":      "command: x\nimage: lost",
		"/images/lost/Dockerfile":  "FROM alpine\nCOPY gone /\n",
		"/profiles/wrong.yaml":     "command: x\nimage: wrong",
		"/images/wrong/Dockerfile": "FROM\n",
		"/profiles/many.yaml":      "command: x\nimage: many",
		"/images/many/Dockerfile":  "FROM alpine\n" + strings.Repeat("COPY x /\n", maxCopied+1),
		"/profiles/big.yaml":       strings.Repeat("#", maxSource+1),
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, appYAML) }))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch f, ok := files[r.URL.Path]; {
		case ok:
			io.WriteString(w, f)
		case r.URL.Path == "/profiles/plain.yaml":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case r.URL.Path == "/profiles/down.yaml":
			w.WriteHeader(http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer func(rt http.RoundTripper) { http.DefaultTransport = rt }(http.DefaultTransport)
	http.DefaultTransport = srv.Client().Transport
	dir := inHome(t, nil)

	t.Setenv("BRIG_SOURCE", srv.URL+"/")
	if err := install(t.Context(), InstallArgs{Name: "app"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"run": "run", "conf/x": "x"} {
		if b, err := os.ReadFile(filepath.Join(dir, "config/brig/images/app", name)); err != nil || string(b) != want {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
	for name, want := range map[string]string{
		"none": "no profile", "plain": "refused a redirect", "down": "502", "big": "more than", "many": "copies 65 files", "all": "install from a directory", "lost": "gone: file does not exist", "wrong": "Dockerfile: ",
	} {
		if err := install(t.Context(), InstallArgs{Name: name}, io.Discard); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %s", name, err, want)
		}
	}
	if err := install(t.Context(), InstallArgs{Name: "app", Source: plain.URL}, io.Discard); err == nil || !strings.Contains(err.Error(), "https URL") {
		t.Errorf("over HTTP: %v", err)
	}
}

// TestCatalog checks that brig's own profiles install, with their recipes.
func TestCatalog(t *testing.T) {
	src, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	inHome(t, nil)
	files, err := filepath.Glob(filepath.Join(src, "profiles/*.yaml"))
	if err != nil || files == nil {
		t.Fatalf("%q, %v", files, err)
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".yaml")
		if !profiles.Has(name) {
			t.Errorf("%s isn't in the catalog", name)
		}
		var out strings.Builder
		if err := install(t.Context(), InstallArgs{Name: name, Source: src}, &out); err != nil || !strings.Contains(out.String(), "images/claude: ") {
			t.Errorf("%s: %v, %s", name, err, out.String())
		}
		if p, err := findProfile(name); err != nil || p == nil || p.Description == "" {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
}
