package vault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const endpoint = "https://auth.test/oauth/token"

// server answers a request with the content type, the status and the body it returns; a type starting with + is an encoding.
type server func(r *http.Request, body string) (kind string, status int, answer string)

func (f server) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	kind, status, answer := f(r, string(b))
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", kind)
	if encoding, ok := strings.CutPrefix(kind, "+"); ok {
		w.Header().Set("Content-Encoding", encoding)
	}
	w.WriteHeader(status)
	io.WriteString(w, answer)
	return w.Result(), nil
}

func newVault(t *testing.T, path string, log io.Writer, endpoints ...string) *Vault {
	t.Helper()
	var es []Endpoint
	for _, s := range endpoints {
		e, err := ParseEndpoint(s)
		if err != nil {
			t.Fatal(err)
		}
		es = append(es, e)
	}
	v, err := New(path, es, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// post posts body to url, through v, to s.
func post(t *testing.T, v *Vault, s server, url, kind, body string, header ...string) (int, string, error) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), "POST", url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", kind)
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	resp, err := v.Transport(s).RoundTrip(r)
	if err != nil {
		return 0, "", err
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.ContentLength != int64(len(b)) && resp.ContentLength >= 0 {
		t.Errorf("%s: %d bytes, not %d, %v", url, len(b), resp.ContentLength, err)
	}
	return resp.StatusCode, string(b), nil
}

const (
	jsonType = "application/json"
	formType = "application/x-www-form-urlencoded"
)

// login has the sandbox get tokens, access-N and refresh-N, and returns their stand-ins.
func login(t *testing.T, v *Vault, n int) (access, refresh string) {
	t.Helper()
	_, body, err := post(t, v, func(*http.Request, string) (string, int, string) {
		return jsonType, 200, fmt.Sprintf(`{"access_token":"access-%d","refresh_token":"refresh-%d"}`, n, n)
	}, endpoint, formType, "code=1")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := decode([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	return m["access_token"], m["refresh_token"]
}

func TestVault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "vault.json")
	var log strings.Builder
	v := newVault(t, path, &log, endpoint+" api.test *.api.test")
	access, refresh := login(t, v, 1)
	if !strings.HasPrefix(access, "access-brig") || !strings.HasPrefix(refresh, "refresh-brig") {
		t.Fatalf("%s, %s", access, refresh)
	}

	echo := func(r *http.Request, _ string) (string, int, string) {
		return "text/plain", 200, r.Header.Get("Authorization") + "," + r.Header.Get("X-Other")
	}
	for _, c := range []struct{ url, auth, want string }{
		{"https://api.test/x", "Bearer " + access, "Bearer access-1"},
		{"https://a.api.test/x", "token " + access, "token access-1"},
		{"https://auth.test/userinfo", "Bearer " + access, "Bearer access-1"},
		{"http://api.test/x", "Bearer " + access, "Bearer " + access},
		{"http://auth.test/x", "Bearer " + access, "Bearer " + access},
		{"https://auth.test:444/x", "Bearer " + access, "Bearer " + access},
		{"https://api.test:444/x", "Bearer " + access, "Bearer " + access},
		{"https://evil.test/x", "Bearer " + access, "Bearer " + access},
		{"https://api.test/x", "Bearer " + refresh, "Bearer " + refresh},
		{"https://api.test/x", "Bearer x" + access, "Bearer x" + access},
		{"https://api.test/x", "Bearer briguest", "Bearer briguest"},
	} {
		if _, got, err := post(t, v, echo, c.url, jsonType, "", "Authorization", c.auth, "X-Other", access); err != nil || got != c.want+","+access {
			t.Errorf("%s %s: %s, %v", c.url, c.auth, got, err)
		}
	}

	// A refresh, by another vault on the same file, keeps the stand-ins.
	v = newVault(t, path, &log, endpoint+" api.test")
	for i, c := range []struct{ kind, body, sent string }{
		{formType, "grant_type=refresh_token&refresh_token=" + refresh, "grant_type=refresh_token&refresh_token=refresh-1"},
		{jsonType + "; charset=utf-8", `{"refresh_token":"` + refresh + `","n":1.0}`, `{"n":1.0,"refresh_token":"refresh-2"}`},
	} {
		_, got, err := post(t, v, func(r *http.Request, body string) (string, int, string) {
			if body != c.sent || r.Header.Get("Accept-Encoding") != "" || r.ContentLength != int64(len(body)) {
				t.Errorf("the endpoint got %s, %v", body, r.Header)
			}
			return jsonType, 200, fmt.Sprintf(`{"refresh_token":"refresh-%d","access_token":"access-%d","expires_in":3600}`, i+2, i+2)
		}, endpoint, c.kind, c.body, "Accept-Encoding", "gzip")
		if want := fmt.Sprintf(`{"access_token":"%s","expires_in":3600,"refresh_token":"%s"}`, access, refresh); err != nil || got != want {
			t.Errorf("refreshed: %s, %v", got, err)
		}
	}
	if _, got, err := post(t, v, echo, "https://api.test/", jsonType, "", "Authorization", "Bearer "+access); err != nil || got != "Bearer access-3," {
		t.Errorf("after a refresh: %s, %v", got, err)
	}

	// Nor do the tokens of an endpoint go where only another's do, or a vault that doesn't name it.
	other := newVault(t, path, &log, "https://other.test/token api.test")
	if _, got, err := post(t, other, echo, "https://api.test/", jsonType, "", "Authorization", "Bearer "+access); err != nil || got != "Bearer "+access+"," {
		t.Errorf("without its endpoint: %s, %v", got, err)
	}

	if fi, err := os.Stat(path); err != nil || fi.Mode() != 0o600 {
		t.Errorf("%v, %v", fi, err)
	}
	if strings.Contains(log.String(), "access-") || strings.Contains(log.String(), "refresh-") {
		t.Errorf("log: %s", log.String())
	}
}

func TestResponses(t *testing.T) {
	v := newVault(t, filepath.Join(t.TempDir(), "vault.json"), io.Discard, endpoint)
	for _, c := range []struct {
		kind   string
		status int
		answer string
		// err is a part of the error, or empty if the sandbox gets the answer, without the token.
		err string
	}{
		{jsonType, 200, `{"access_token":"s3cret"}`, ""},
		{"text/html", 201, `{"access_token":"s3cret"}`, ""},
		{jsonType, 200, `{"user":{"accessToken":"s3cret"},"list":[{"Refresh-Token":"s3cret"}]}`, ""},
		{jsonType, 200, `{"access_token":"a","access_token":"s3cret"}`, ""},
		{formType, 200, `access_token=s3cret&scope=a`, ""},
		{"text/plain; charset=utf-8", 200, `access_token=s3cret`, ""},
		{jsonType, 200, "", ""},
		{jsonType, 200, `{"token":"s3cret","session_token":"s3cret"}`, ""},
		{"text/html", 200, "s3cret", `neither JSON nor a form, but "text/html"`},
		{jsonType, 200, `{"access_token":"s3cret"} {}`, "neither JSON"},
		{jsonType, 200, `{"access_token":"s3cret`, "neither JSON"},
		{"text/plain", 200, "a=%zs3cret", "neither JSON"},
		{"text/plain", 200, "s3cret", "without a token"},
		{"text/plain", 200, "error=pending", ""},
		{jsonType, 200, `"s3cret"`, "neither JSON"},
		{jsonType, 200, `{"error":"pending"}`, ""},
		{"+gzip", 200, "s3cret", "it is encoded"},
		{jsonType, 200, `{"a":"` + strings.Repeat("x", maxBody) + `"}`, "over 1 MiB"},
	} {
		_, got, err := post(t, v, func(*http.Request, string) (string, int, string) { return c.kind, c.status, c.answer }, endpoint+"?a=b", formType, "code=1")
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%.50s: %v, want %s", c.answer, err, c.err)
			}
		} else if err != nil || strings.Contains(got, "s3cret") || strings.Contains(c.answer, "s3cret") != strings.Contains(got, "brig") {
			t.Errorf("%.50s: %s, %v", c.answer, got, err)
		}
	}

	// An endpoint that repeats what it got doesn't give the token away.
	_, refresh := login(t, v, 1)
	repeat := func(_ *http.Request, body string) (string, int, string) { return "text/plain", 400, "bad " + body }
	for _, body := range []string{"refresh_token=" + refresh, "client_id=" + refresh, "client_id=a&refresh_token=" + refresh} {
		if status, got, err := post(t, v, repeat, endpoint, formType, body); err != nil || status != 400 || got != "bad "+body {
			t.Errorf("%s: %d %s, %v", body, status, got, err)
		}
	}
	if _, _, err := post(t, v, repeat, endpoint, formType, strings.Repeat("x", maxBody+1)); err == nil {
		t.Error("a request over 1 MiB: no error")
	}
}

// TestSpellings checks that the sandbox doesn't get the tokens by asking the endpoint by another name for its path.
func TestSpellings(t *testing.T) {
	v := newVault(t, filepath.Join(t.TempDir(), "vault.json"), io.Discard, endpoint)
	answer := func(*http.Request, string) (string, int, string) { return jsonType, 200, `{"access_token":"s3cret"}` }
	for _, path := range []string{"/oauth/token/", "//oauth//token", "/OAuth/Token", "/oauth/token;a=b", "/oauth;x/token", "/oauth/token%20", "/;/oauth/token",
		"/oauth%5Ctoken", "/oauth/token.", "/oauth/token.json", "/oauth/token/x", "/oauth/token%00"} {
		if _, got, err := post(t, v, answer, "https://auth.test"+path, formType, ""); err == nil {
			t.Errorf("%s: %s", path, got)
		}
	}
	for _, url := range []string{"http://auth.test/oauth/token", "https://auth.test:444/oauth/token"} {
		if _, got, err := post(t, v, answer, url, formType, ""); err == nil {
			t.Errorf("%s: %s", url, got)
		}
	}
	for _, path := range []string{"/oauth", "/oauth/tokeninfo", "/api/oauth/token"} {
		if _, _, err := post(t, v, answer, "https://auth.test"+path, formType, ""); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, url := range []string{endpoint + "?x=1", "https://auth.test:443/oauth/token", "https://auth.test/oauth%2Ftoken"} {
		if _, got, err := post(t, v, answer, url, formType, ""); err != nil || !strings.Contains(got, "brig") {
			t.Errorf("%s: %s, %v", url, got, err)
		}
	}
	if !v.Has("auth.test:443") || v.Has("auth.test:80") || v.Has("api.test:443") {
		t.Error("the endpoint's address")
	}
}

// TestShared checks that vaults on the same file refresh a token one at a time, each with the last one, and lose none.
func TestShared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	_, refresh := login(t, newVault(t, path, io.Discard, endpoint), 0)
	var mu sync.Mutex
	last := 0
	rotate := func(_ *http.Request, body string) (string, int, string) {
		if !mu.TryLock() {
			t.Error("two at once")
			return jsonType, 500, ""
		}
		defer mu.Unlock()
		if body != fmt.Sprintf("refresh_token=refresh-%d", last) {
			t.Errorf("refreshed with %s, not %d", body, last)
		}
		time.Sleep(time.Millisecond)
		last++
		return jsonType, 200, fmt.Sprintf(`{"refresh_token":"refresh-%d"}`, last)
	}
	var refreshing sync.WaitGroup
	for range 4 {
		v := newVault(t, path, io.Discard, endpoint)
		for range 3 {
			refreshing.Go(func() {
				if _, _, err := post(t, v, rotate, endpoint, formType, "refresh_token="+refresh); err != nil {
					t.Error(err)
				}
			})
		}
	}
	refreshing.Wait()
	if last != 12 {
		t.Errorf("%d refreshes", last)
	}

	// Waiting ends with the request.
	v := newVault(t, path, io.Discard, endpoint)
	unlock, err := v.lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := v.lock(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("locked twice: %v", err)
	}
}

// TestCanceled checks that the vault has the new refresh token of a sandbox that gave up waiting for it.
func TestCanceled(t *testing.T) {
	v := newVault(t, filepath.Join(t.TempDir(), "vault.json"), io.Discard, endpoint)
	_, refresh := login(t, v, 1)
	ctx, cancel := context.WithCancel(t.Context())
	r, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader("refresh_token="+refresh))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", formType)
	resp, err := v.Transport(server(func(r *http.Request, _ string) (string, int, string) {
		cancel()
		if r.Context().Err() != nil {
			t.Error("the endpoint's request ended with the sandbox's")
		}
		return jsonType, 200, `{"refresh_token":"refresh-2"}`
	})).RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f, err := v.load()
	if err != nil {
		t.Fatal(err)
	}
	if _, tok, _ := v.find(f, refresh); tok.Value != "refresh-2" {
		t.Errorf("the vault has %s", tok.Value)
	}
}

func TestMaxGrants(t *testing.T) {
	v := newVault(t, filepath.Join(t.TempDir(), "vault.json"), io.Discard, endpoint)
	other := newVault(t, v.path, io.Discard, "https://other.test/token")
	if _, _, err := post(t, other, func(*http.Request, string) (string, int, string) {
		return jsonType, 200, `{"access_token":"a"}`
	}, "https://other.test/token", formType, ""); err != nil {
		t.Fatal(err)
	}
	var first string
	for n := range maxGrants + 1 {
		if access, _ := login(t, v, n); n == 0 {
			first = access
		}
	}
	f, err := v.load()
	if err != nil || len(f.Grants) != maxGrants+1 {
		t.Fatalf("%d grants, %v", len(f.Grants), err)
	}
	if g, _, _ := v.find(f, first); g != nil {
		t.Error("the first one is still there")
	}
}

func TestNewFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := os.WriteFile(path, []byte("no"), 0o600); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(t.TempDir(), "shared.json")
	if err := os.WriteFile(shared, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, shared, filepath.Join(path, "x"), filepath.Dir(path)} {
		if _, err := New(p, nil, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
}

func TestParseEndpoint(t *testing.T) {
	for _, s := range []string{
		"", "a", "auth.test/token", "ftp://a.test/token", "https:///token", "https://a.test", "https://a.test/", "https://A.test/token", "https://a.test/token?x=1", "https://a.test/token#x",
		"https://u@a.test/token", "https://a.test/token *", "https://a.test/token b/c",
	} {
		if e, err := ParseEndpoint(s); err == nil {
			t.Errorf("%q: %+v", s, e)
		}
	}
}

func TestNewStandIn(t *testing.T) {
	for value, prefix := range map[string]string{"sk-ant-oat01-abc": "sk-ant-oat01-", "gho_ABC": "gho_", "eyJhbGci.x": "", "ABC": ""} {
		a, b := newStandIn(value), newStandIn(value)
		if a == b || !strings.HasPrefix(a, prefix+mark) || len(a) < len(prefix)+26 {
			t.Errorf("%s: %s, %s", value, a, b)
		}
	}
}
