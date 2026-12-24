package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxJSON is the most of a body brig reads for the decider.
const maxJSON = 1 << 20

// readJSON is r's body, whatever its type says, or nil if it has none: r keeps its body.
// It is an error if a server may read the body otherwise than the decider.
func readJSON(r *http.Request) (json.RawMessage, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxJSON+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
	switch {
	case err != nil:
		return nil, err
	case len(b) == 0:
		return nil, nil
	case len(b) > maxJSON:
		return nil, errors.New("the body is over 1 MiB")
	case !utf8.Valid(b):
		return nil, errors.New("the body isn't UTF-8")
	case !json.Valid(b):
		return nil, errors.New("the body isn't JSON")
	}
	if k, ok := sameKeys(json.NewDecoder(bytes.NewReader(b))); ok {
		return nil, fmt.Errorf("the body's JSON has the key %q twice, but for case", k)
	}
	return b, nil
}

// sameKeys finds a key that an object of the valid JSON value dec reads has twice: some servers take the first, and some match keys without case, as Go's do.
func sameKeys(dec *json.Decoder) (string, bool) {
	t, _ := dec.Token()
	object := t == json.Delim('{')
	if !object && t != json.Delim('[') {
		return "", false
	}
	seen := map[string]bool{}
	for dec.More() {
		if object {
			t, _ := dec.Token()
			k := t.(string)
			if seen[fold(k)] {
				return k, true
			}
			seen[fold(k)] = true
		}
		if k, ok := sameKeys(dec); ok {
			return k, true
		}
	}
	dec.Token()
	return "", false
}

// fold is s with each rune as the least of those it folds to, as bytes.EqualFold matches them.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, s)
}
