// Package plugins is brig's side of plugins, which say what the sandbox's requests are and sign them: processes (Start), and its own Headers.
package plugins

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/api/plugin"
)

// Plugin is a plugin, as brig uses it.
type Plugin interface {
	Name() string
	// Matches reports whether the plugin is about host.
	Matches(host string) bool
	// Signs reports whether the plugin signs the requests to the hosts it matches.
	Signs() bool
	// Classify says what c is, or nil for nothing.
	Classify(ctx context.Context, c *plugin.Classify) (*plugin.Classification, error)
	// Sign signs r, as it goes to the server; api is what the decider saw of it.
	Sign(ctx context.Context, r *http.Request, api *decide.APIOp) error
}

// Set is a sandbox's plugins, in the order brig asks them.
type Set []Plugin

// Names are the plugins' names.
func (s Set) Names() []string {
	names := []string{}
	for _, p := range s {
		names = append(names, p.Name())
	}
	return names
}

// maxBody is the most of a body brig reads for the plugins to classify, a chunk at a time.
const (
	maxBody = 1 << 20
	chunk   = 32 << 10
)

// signersFirst are the plugins that sign, then the others: one that signs must see what it is to sign, and may refuse it.
func (s Set) signersFirst() Set {
	first := slices.Clone(s)
	slices.SortStableFunc(first, func(a, b Plugin) int {
		switch {
		case a.Signs() == b.Signs():
			return 0
		case a.Signs():
			return -1
		}
		return 1
	})
	return first
}

// Classify says what r, a request to host on port at url, is, as the first plugin that tells does, those that sign before the others, and who signs it: the first that does for host, and that doesn't say it doesn't sign r.
// r keeps its body.
func (s Set) Classify(r *http.Request, host string, port uint16, url string) (*decide.APIOp, Plugin, error) {
	c := &plugin.Classify{Host: host, Port: port, HTTP: &plugin.Request{Method: r.Method, URL: url, Header: r.Header}, EOF: r.Body == nil || r.Body == http.NoBody}
	defer func() {
		if len(c.Body) > 0 {
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(c.Body), r.Body), r.Body}
		}
	}()
	api := &decide.APIOp{}
	var signer Plugin
	for _, p := range s.signersFirst() {
		if !p.Matches(host) {
			continue
		}
		told, err := p.Classify(r.Context(), c)
		for err == nil && told != nil && told.More {
			if err = more(c, r.Body); err == nil {
				told, err = p.Classify(r.Context(), c)
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p.Name(), err)
		}
		if signer == nil && p.Signs() && (told == nil || !told.NoSign) {
			signer = p
		}
		if api.Plugin == "" && told != nil && !reflect.DeepEqual(told, &plugin.Classification{NoSign: true}) {
			api = &decide.APIOp{Plugin: p.Name(), Service: told.Service, Region: told.Region, Action: told.Action, Resource: told.Resource, Data: told.Data}
		}
		// Each that may sign has its say, and the others until one tells.
		if !p.Signs() && api.Plugin != "" {
			break
		}
	}
	if signer != nil {
		api.Signer = signer.Name()
		return api, signer, nil
	}
	return api, nil, nil
}

// more reads more of body into c.
func more(c *plugin.Classify, body io.Reader) error {
	if c.EOF {
		return errors.New("it wants more of a body than there is")
	}
	buf := make([]byte, min(chunk, maxBody+1-len(c.Body)))
	n, err := io.ReadAtLeast(body, buf, 1)
	c.Body = append(c.Body, buf[:n]...)
	switch {
	case err == io.EOF:
		c.EOF = true
		return nil
	case err == nil && len(c.Body) > maxBody:
		return errors.New("it wants more than 1 MiB of a body")
	}
	return err
}
