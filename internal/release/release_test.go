package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func TestSign(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("sums")
	sig, err := Sign(base64.StdEncoding.EncodeToString(priv.Seed())+"\n", data)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKey(base64.StdEncoding.EncodeToString(pub) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(parsed, data, sig) {
		t.Error("its own signature")
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, ok := range map[string]bool{
		"other data":          Verify(pub, []byte("sumz"), sig),
		"another key":         Verify(other, data, sig),
		"no signature":        Verify(pub, data, nil),
		"a short signature":   Verify(pub, data, []byte("AAAA")),
		"an encoded key":      Verify(pub, data, []byte(base64.StdEncoding.EncodeToString(pub))),
		"not even base64":     Verify(pub, data, []byte("!")),
		"the raw signature's": Verify(pub, data, sig[:len(sig)/2]),
	} {
		if ok {
			t.Errorf("%s: verified", name)
		}
	}
	for _, key := range []string{"", "!", "AAAA", base64.StdEncoding.EncodeToString(priv)} {
		if _, err := Sign(key, data); err == nil {
			t.Errorf("signed with %q", key)
		}
		if _, err := ParseKey(key); err == nil {
			t.Errorf("parsed %q", key)
		}
	}
}
