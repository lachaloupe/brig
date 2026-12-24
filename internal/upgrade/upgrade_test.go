package upgrade

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/internal/release"
)

func TestOpen(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"/latest/download/VERSION": "v1.2.3\n"}
	// publish has files, and their signed digests, at tag.
	publish := func(tag string, all map[string]string) {
		var sums strings.Builder
		for name, content := range all {
			files["/download/"+tag+"/"+name] = content
			fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(content)), name)
		}
		sig, err := release.Sign(base64.StdEncoding.EncodeToString(priv.Seed()), []byte(sums.String()))
		if err != nil {
			t.Fatal(err)
		}
		files["/download/"+tag+"/SHA256SUMS"], files["/download/"+tag+"/SHA256SUMS.sig"] = sums.String(), string(sig)
	}
	publish("v1.2.3", map[string]string{"VERSION": "v1.2.3\n", "brig": "brig", "changed": "as it was", "gvisor_20261214.0_aarch64.tar.bz2": "gvisor"})
	files["/download/v1.2.3/changed"] = "as it is"
	files["/download/v1.2.3/more"] = "unsigned"
	publish("v2.0.0", map[string]string{"VERSION": "v1.2.3\n"})
	publish("v3.0.0", map[string]string{"brig": "brig"})
	publish("v4.0.0", map[string]string{"VERSION": "v4.0.0\n"})
	files["/download/v4.0.0/SHA256SUMS"] += "\n"
	publish("v5.0.0", map[string]string{"VERSION": "v5.0.0\n", "a b": ""})
	publish("v6.0.0", map[string]string{"VERSION": strings.Repeat("6", 1<<10)})
	files["/v6/latest/download/VERSION"] = files["/download/v6.0.0/VERSION"]
	files["/odd/latest/download/VERSION"] = "../v1.2.3"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(f))
	}))
	defer srv.Close()

	tag, err := Latest(t.Context(), srv.URL)
	if err != nil || tag != "v1.2.3" {
		t.Fatalf("the latest: %q, %v", tag, err)
	}
	for _, at := range []string{"/v6", "/odd", "/none"} {
		if tag, err := Latest(t.Context(), srv.URL+at); err == nil {
			t.Errorf("%s: the latest: %q", at, tag)
		}
	}
	r, err := Open(t.Context(), srv.URL, tag, pub)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := r.Download(t.Context(), "brig"); err != nil || string(b) != "brig" {
		t.Errorf("%q, %v", b, err)
	}
	for _, name := range []string{"changed", "more", "none", ""} {
		if b, err := r.Download(t.Context(), name); err == nil {
			t.Errorf("%s: %q", name, b)
		}
	}
	if name, version, err := r.GVisor("aarch64"); err != nil || name != "gvisor_20261214.0_aarch64.tar.bz2" || version != "20261214.0" {
		t.Errorf("gVisor: %s, %s, %v", name, version, err)
	}
	if _, _, err := r.GVisor("x86_64"); err == nil {
		t.Error("gVisor for another architecture")
	}

	for tag, want := range map[string]string{
		"v2.0.0": "it has the files of v1.2.3", "v3.0.0": "no VERSION", "v4.0.0": "didn't sign", "v5.0.0": "bad line", "v9.0.0": "404", "1.2.3": "isn't a release's tag", "v1.2.3/..": "isn't a release's tag",
	} {
		if _, err := Open(t.Context(), srv.URL, tag, pub); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %s", tag, err, want)
		}
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), srv.URL, "v1.2.3", other); err == nil || !strings.Contains(err.Error(), "didn't sign") {
		t.Errorf("signed by another key: %v", err)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		tag, current string
		want         bool
	}{
		{"v0.2.0", "v0.1.0", true},
		{"v0.10.0", "v0.9.0", true},
		{"v0.1.0", "v0.1.0", false},
		{"v0.1.0", "v0.2.0", false},
		{"v0.1.0", "v0.1.0-rc.1", true},
		{"v0.1.0", "", true},
		{"v0.1.0", "1a2b3c", true},
	} {
		if got := Newer(c.tag, c.current); got != c.want {
			t.Errorf("%s, newer than %q: %v", c.tag, c.current, got)
		}
	}
	for _, c := range []struct {
		have, want string
		older      bool
	}{
		{"20261214.0", "20261214.0", false},
		{"20261214.0", "20261214.1", true},
		{"20261214.9", "20261214.10", true},
		{"20261215.0", "20261214.1", false},
		{"20251231.5", "20261214.0", true},
		{"", "20261214.0", true},
		{"VERSION_MISSING", "20261214.0", true},
	} {
		if got := OlderGVisor(c.have, c.want); got != c.older {
			t.Errorf("gVisor %s, older than %s: %v", c.have, c.want, got)
		}
	}
}
