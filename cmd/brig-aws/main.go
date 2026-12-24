// Brig-aws is a plugin for Amazon Web Services: it says what the sandbox's requests are, and signs the allowed ones with the credentials of its environment.
//
//	AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... brig run --plugin /usr/local/bin/brig-aws
//
// The sandbox gets placeholders, which its tools sign with, and the plugin signs again.
package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/lachaloupe/brig/api/plugin"
)

func main() {
	a, err := fromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	plugin.Main(a)
}

func fromEnv() (*aws, error) {
	a := &aws{
		credentials: credentials{id: os.Getenv("AWS_ACCESS_KEY_ID"), secret: os.Getenv("AWS_SECRET_ACCESS_KEY"), token: os.Getenv("AWS_SESSION_TOKEN")},
		region:      cmp.Or(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION")),
		now:         time.Now,
	}
	if a.credentials.id == "" || a.credentials.secret == "" {
		return nil, errors.New("no AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the environment")
	}
	return a, nil
}
