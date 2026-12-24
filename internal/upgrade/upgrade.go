// Package upgrade gets the releases that brig upgrades to.
package upgrade

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/lachaloupe/brig/internal/release"
	"golang.org/x/mod/semver"
)

// DefaultURL is where brig's releases are: the latest one's files are in URL/latest/download, and a tag's in URL/download/TAG.
const DefaultURL = "https://github.com/lachaloupe/brig/releases"

var (
	tagRE    = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	gvisorRE = regexp.MustCompile(`^gvisor_([0-9]+\.[0-9]+)_([a-z0-9_]+)\.tar\.bz2$`)
	sumRE    = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9_.-]+)$`)
)

// Newer reports whether the release tag is newer than current, as any is than a build with no version.
func Newer(tag, current string) bool {
	return !semver.IsValid(current) || semver.Compare(tag, current) > 0
}

// Release is a release whose digests the release key signed.
type Release struct {
	Tag  string
	url  string
	sums map[string]string
}

// Latest is the tag of the latest release at url, as it says: it isn't signed.
func Latest(ctx context.Context, url string) (string, error) {
	url += "/latest/download/VERSION"
	b, err := get(ctx, url, 64)
	if err != nil {
		return "", err
	}
	tag := strings.TrimSpace(string(b))
	if !tagRE.MatchString(tag) {
		return "", fmt.Errorf("%s: not a release's tag", url)
	}
	return tag, nil
}

// Open is the release tag at url, if pub's key signed it.
func Open(ctx context.Context, url, tag string, pub ed25519.PublicKey) (*Release, error) {
	if !tagRE.MatchString(tag) {
		return nil, fmt.Errorf("%q isn't a release's tag, such as v1.2.3", tag)
	}
	r := &Release{Tag: tag, url: url + "/download/" + tag, sums: map[string]string{}}
	sums, err := get(ctx, r.url+"/SHA256SUMS", 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := get(ctx, r.url+"/SHA256SUMS.sig", 1<<10)
	if err != nil {
		return nil, err
	}
	if !release.Verify(pub, sums, sig) {
		return nil, fmt.Errorf("%s: the release key didn't sign its SHA256SUMS", r.url)
	}
	for line := range strings.Lines(string(sums)) {
		m := sumRE.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if m == nil {
			return nil, fmt.Errorf("%s/SHA256SUMS: bad line %q", r.url, line)
		}
		r.sums[m[2]] = m[1]
	}
	// Signed files may be another release's, such as an old one with a flaw.
	version, err := r.Download(ctx, "VERSION")
	if err != nil {
		return nil, err
	}
	if v := strings.TrimSpace(string(version)); v != tag {
		return nil, fmt.Errorf("%s: it has the files of %s", r.url, v)
	}
	return r, nil
}

// Download is the release's file name, as its digest says.
func (r *Release) Download(ctx context.Context, name string) ([]byte, error) {
	want := r.sums[name]
	if want == "" {
		return nil, fmt.Errorf("release %s has no %s", r.Tag, name)
	}
	b, err := get(ctx, r.url+"/"+name, 512<<20)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("%s/%s isn't as SHA256SUMS says", r.url, name)
	}
	return b, nil
}

// GVisor is the release's gVisor archive for arch, as uname -m has it, and its version.
func (r *Release) GVisor(arch string) (name, version string, err error) {
	for name := range r.sums {
		if m := gvisorRE.FindStringSubmatch(name); m != nil && m[2] == arch {
			return name, m[1], nil
		}
	}
	return "", "", fmt.Errorf("release %s has no gVisor for %s", r.Tag, arch)
}

// OlderGVisor reports whether gVisor's version have, such as 20261214.0, is older than want, or isn't one.
func OlderGVisor(have, want string) bool {
	hd, hn, ok := strings.Cut(have, ".")
	wd, wn, _ := strings.Cut(want, ".")
	number := func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) }
	return !ok || cmp.Or(number(hd, wd), number(hn, wn)) < 0
}

// client gives up on a download that stalls.
var client = &http.Client{Timeout: 10 * time.Minute}

func get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("it is too large")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	return b, nil
}
