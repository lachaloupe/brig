package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxBody is the most of a token request or response.
const maxBody = 1 << 20

const (
	// exchangeTimeout is how long an endpoint may take, which others wait for.
	exchangeTimeout = time.Minute
	// canceledTimeout is how long it may take once the sandbox gave up: it may have replaced the refresh token already.
	canceledTimeout = 10 * time.Second
)

// Transport makes requests with next, with the tokens in for the stand-ins, and gives back the responses with stand-ins in for the tokens.
func (v *Vault) Transport(next http.RoundTripper) http.RoundTripper {
	return transport{v, next}
}

type transport struct {
	*Vault
	next http.RoundTripper
}

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	resp, err := t.roundTrip(r)
	if err != nil && r.Body != nil {
		r.Body.Close()
	}
	return resp, err
}

func (t transport) roundTrip(r *http.Request) (*http.Response, error) {
	if err := t.authorize(r); err != nil {
		return nil, err
	}
	for i, e := range t.endpoints {
		if e.isAt(r.URL) && r.URL.Path == e.URL.Path {
			return t.exchange(&t.endpoints[i], r)
		}
	}
	for _, e := range t.endpoints {
		// The server may take it for the endpoint, and give the sandbox the tokens.
		if r.URL.Hostname() == e.URL.Hostname() && e.isLike(r.URL.Path) {
			return nil, fmt.Errorf("another spelling of the token endpoint %s", e.URL)
		}
	}
	return t.next.RoundTrip(r)
}

// authorize replaces the stand-in in r's Authorization, if it has one, with its token, if that may go there.
func (t transport) authorize(r *http.Request) error {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		return nil
	}
	scheme, s, _ := strings.Cut(auth[0], " ")
	if !strings.Contains(s, mark) {
		return nil
	}
	f, err := t.load()
	if err != nil {
		return err
	}
	g, tok, e := t.find(f, s)
	if g == nil {
		return nil
	}
	if tok.Refresh || !e.isFor(r.URL) {
		t.log.Warn("vault", "endpoint", g.Endpoint, "url", r.URL.Scheme+"://"+r.URL.Host, "error", "a token that isn't for this host: the server gets its stand-in")
		return nil
	}
	r.Header.Set("Authorization", scheme+" "+tok.Value)
	return nil
}

// isFor reports whether e's access tokens may go to u: e's server, or its hosts on HTTPS's port.
func (e Endpoint) isFor(u *url.URL) bool {
	if e.isAt(u) {
		return true
	}
	for _, h := range e.Hosts {
		if u.Scheme == "https" && hostPort(u) == net.JoinHostPort(u.Hostname(), "443") && h.Matches(u.Hostname()) {
			return true
		}
	}
	return false
}

// exchange makes r, a request to e, with the refresh token in for its stand-in, and keeps the tokens of the response.
// It has the vault's lock meanwhile: a refresh token may be good only once.
func (t transport) exchange(e *Endpoint, r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = readAll(r.Body); err != nil {
			return nil, fmt.Errorf("token request: %w", err)
		}
	}
	waiting, stop := context.WithTimeout(r.Context(), exchangeTimeout)
	defer stop()
	unlock, err := t.lock(waiting)
	if err != nil {
		return nil, err
	}
	defer unlock()
	f, err := t.load()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), exchangeTimeout)
	defer cancel()
	defer context.AfterFunc(r.Context(), func() { time.AfterFunc(canceledTimeout, cancel) })()
	r = r.WithContext(ctx)

	var refreshed *grant
	body = replaceRefresh(body, r.Header.Get("Content-Type"), func(s string) string {
		g, tok, of := t.find(f, s)
		if g == nil || !tok.Refresh || of != e {
			return s
		}
		refreshed = g
		return tok.Value
	})
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	r.Header.Del("Content-Length")
	// For brig to read the response.
	r.Header.Del("Accept-Encoding")
	r.Header.Del("Range")

	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	b, err := readAll(resp.Body)
	resp.Body.Close()
	if err == nil && len(resp.Header.Values("Content-Encoding")) > 0 {
		err = errors.New("it is encoded")
	}
	if err == nil {
		b, err = t.take(f, e, refreshed, resp, b)
	}
	if err != nil {
		return nil, fmt.Errorf("token response: %w", err)
	}
	resp.Body, resp.ContentLength, resp.TransferEncoding, resp.Trailer = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil, nil
	if r.Method != http.MethodHead {
		resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	}
	return resp, nil
}

func readAll(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err == nil && len(b) > maxBody {
		err = errors.New("it is over 1 MiB")
	}
	return b, err
}

// replaceRefresh is body with its refresh token replaced, and nothing else, which the server may repeat in an error.
func replaceRefresh(body []byte, contentType string, replace func(string) string) []byte {
	switch kind, _, _ := mime.ParseMediaType(contentType); kind {
	case "application/json":
		var m map[string]any
		if decode(body, &m) != nil {
			return body
		}
		for name, value := range m {
			if s, ok := value.(string); ok && isRefresh(name) {
				m[name] = replace(s)
			}
		}
		if b, err := json.Marshal(m); err == nil {
			return b
		}
	case "application/x-www-form-urlencoded":
		q, err := url.ParseQuery(string(body))
		if err != nil {
			return body
		}
		for name := range q {
			if isRefresh(name) {
				q.Set(name, replace(q.Get(name)))
			}
		}
		return []byte(q.Encode())
	}
	return body
}

func isRefresh(name string) bool {
	refresh, _ := isToken(name)
	return refresh
}

func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("more than one JSON value")
	}
	return nil
}

// take keeps the tokens of b, the body of resp, a response of e's, in refreshed if it isn't nil, and returns b with stand-ins.
func (t transport) take(f *file, e *Endpoint, refreshed *grant, resp *http.Response, b []byte) ([]byte, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return b, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// An error may repeat a token.
		if refreshed != nil {
			for _, tok := range refreshed.Tokens {
				b = bytes.ReplaceAll(b, []byte(tok.Value), []byte(tok.StandIn))
			}
		}
		return b, nil
	}

	values := map[string]token{}
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var body map[string]any
	if decode(b, &body) == nil {
		walk(body, "", func(where, name, value string) string {
			if refresh, ok := isToken(name); ok && value != "" {
				values[where] = token{Value: value, Refresh: refresh}
			}
			return value
		})
		standIns, err := t.keep(f, e, refreshed, values)
		if err != nil {
			return nil, err
		}
		walk(body, "", func(where, _, value string) string {
			if s := standIns[where]; s != "" {
				return s
			}
			return value
		})
		return json.Marshal(body)
	}
	// As GitHub answers, unless it is asked for JSON.
	q, err := url.ParseQuery(string(b))
	if err != nil || kind != "application/x-www-form-urlencoded" && kind != "text/plain" {
		return nil, fmt.Errorf("neither JSON nor a form, but %q", kind)
	}
	for name := range q {
		if refresh, ok := isToken(name); ok && q.Get(name) != "" {
			values["."+name] = token{Value: q.Get(name), Refresh: refresh}
		}
	}
	if len(values) == 0 && !q.Has("error") {
		return nil, errors.New("a form without a token or an error")
	}
	standIns, err := t.keep(f, e, refreshed, values)
	if err != nil {
		return nil, err
	}
	for where, s := range standIns {
		q.Set(where[1:], s)
	}
	return []byte(q.Encode()), nil
}

// keep keeps values, and returns their stand-ins.
func (t transport) keep(f *file, e *Endpoint, refreshed *grant, values map[string]token) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	standIns := f.keep(e, refreshed, values)
	if err := t.save(f); err != nil {
		return nil, err
	}
	t.log.Info("vault", "endpoint", e.URL.String(), "tokens", len(values), "refreshed", refreshed != nil)
	return standIns, nil
}

// isToken reports whether a field named name has a token, in any case or style, other than an ID token, and whether it is a refresh token.
func isToken(name string) (refresh, ok bool) {
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	ok = strings.HasSuffix(name, "token") && name != "idtoken"
	return ok && strings.Contains(name, "refresh"), ok
}

// walk replaces each string field of JSON objects in v with what f says, from where it is, its name, and its value.
func walk(v any, where string, f func(where, name, value string) string) {
	switch v := v.(type) {
	case map[string]any:
		for name, e := range v {
			if s, ok := e.(string); ok {
				v[name] = f(where+"."+name, name, s)
			} else {
				walk(e, where+"."+name, f)
			}
		}
	case []any:
		for i, e := range v {
			walk(e, where+"."+strconv.Itoa(i), f)
		}
	}
}
