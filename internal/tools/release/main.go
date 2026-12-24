// Command release makes brig's release key, and signs releases with it.
//
//	release keygen PUB   writes a new key's public key to PUB, and its private key to stdout
//	release sign FILE    writes FILE.sig, the signature of FILE by the private key in $BRIG_RELEASE_KEY
//
// It signs with no other key than the one whose public key brig has.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/lachaloupe/brig/internal/release"
)

func main() {
	pub, err := release.PublicKey()
	if err == nil || len(os.Args) > 1 && os.Args[1] == "keygen" {
		err = run(os.Args[1:], os.Getenv("BRIG_RELEASE_KEY"), pub, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(args []string, key string, pub ed25519.PublicKey, stdout io.Writer) error {
	if len(args) != 2 {
		return errors.New("want keygen PUB, or sign FILE")
	}
	file := args[1]
	switch args[0] {
	case "keygen":
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(priv.Seed()))
		return err
	case "sign":
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		sig, err := release.Sign(key, b)
		if err != nil {
			return err
		}
		if !release.Verify(pub, b, sig) {
			return errors.New("$BRIG_RELEASE_KEY isn't the private key of internal/release/release.pub")
		}
		return os.WriteFile(file+".sig", sig, 0o644)
	}
	return fmt.Errorf("%s: want keygen PUB, or sign FILE", args[0])
}
