// Package release is how brig's releases are signed.
// It has the standard library only, so that the job with the release key downloads no other code.
//
// A release has VERSION, its tag; brig_linux_ARCH.tar.gz, brig and its plugins; gvisor_VERSION_ARCH.tar.bz2, the gVisor release that brig was tested with; and SHA256SUMS, their digests, with its signature, SHA256SUMS.sig.
package release

import (
	"cmp"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"errors"
	"os"
	"strings"
)

// publicKey is the key that releases are signed with, in base64, which make release-key writes: a build without one checks none.
//
//go:embed release.pub
var publicKey string

// PublicKey is the key that releases are signed with, or $BRIG_RELEASE_PUBLIC_KEY, a mirror's.
func PublicKey() (ed25519.PublicKey, error) {
	return ParseKey(cmp.Or(os.Getenv("BRIG_RELEASE_PUBLIC_KEY"), publicKey))
}

// ParseKey parses a public key in base64.
func ParseKey(s string) (ed25519.PublicKey, error) {
	if s = strings.TrimSpace(s); s == "" {
		return nil, errors.New("this brig has no key to check releases with")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("the release key isn't an ed25519 public key in base64")
	}
	return b, nil
}

// Sign is the signature of data, in base64, by key, a private key's seed in base64.
func Sign(key string, data []byte) ([]byte, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the release key isn't an ed25519 seed in base64")
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), data)
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), nil
}

// Verify reports whether sig is pub's signature of data.
func Verify(pub ed25519.PublicKey, data, sig []byte) bool {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	return err == nil && ed25519.Verify(pub, data, b)
}
