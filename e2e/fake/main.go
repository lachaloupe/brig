// Command fake stands in for Anthropic's token endpoint and API, for e2e/claude.sh.
// It issues tokens, which a refresh rotates, and answers the Messages API for its key or the latest access token only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	key          = "sk-ant-api03-s3cret-key"
	firstRefresh = "sk-ant-ort01-initial"
	certFile     = "/tmp/fake.pem"
	logFile      = "/tmp/fake.log"
	account      = "00000000-0000-0000-0000-000000000001"
	organization = "00000000-0000-0000-0000-000000000002"
)

func main() {
	cert, err := selfSigned(certFile, "platform.claude.com", "api.anthropic.com")
	if err != nil {
		log.Fatal(err)
	}
	out, err := os.Create(logFile)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:      ":443",
		Handler:   &fake{refresh: firstRefresh, log: out},
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

type fake struct {
	log io.Writer

	mu      sync.Mutex
	n       int
	access  string
	refresh string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	auth, apiKey := r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")
	fmt.Fprintf(f.log, "%s %s%s auth=%s key=%s", r.Method, r.Host, r.URL.Path, auth, apiKey)
	defer fmt.Fprintln(f.log)
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Host == "platform.claude.com" && r.URL.Path == "/v1/oauth/token":
		f.token(w, body)
	case apiKey != key && (f.access == "" || auth != "Bearer "+f.access):
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"type": "error", "error": {"type": "authentication_error", "message": "invalid credentials"}}`)
	case r.URL.Path == "/v1/messages":
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, message)
	case strings.HasSuffix(r.URL.Path, "/oauth/profile"):
		fmt.Fprintf(w, `{"account": {"uuid": %q, "email": "agent@example.com", "has_claude_max": true}, "organization": {"uuid": %q, "organization_type": "claude_max"}}`, account, organization)
	default:
		io.WriteString(w, `{}`)
	}
}

// token issues the next tokens, for the latest refresh token.
// They expire in a minute, so that Claude Code refreshes them each time it starts.
func (f *fake) token(w http.ResponseWriter, body []byte) {
	var req struct {
		Refresh string `json:"refresh_token"`
	}
	if json.Unmarshal(body, &req) != nil {
		if form, err := url.ParseQuery(string(body)); err == nil {
			req.Refresh = form.Get("refresh_token")
		}
	}
	fmt.Fprintf(f.log, " refresh=%s", req.Refresh)
	if req.Refresh != f.refresh {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error": "invalid_grant"}`)
		return
	}
	f.n++
	pad := strings.Repeat("x", 64)
	f.access = fmt.Sprintf("sk-ant-oat01-s3cret-access-%d-%s", f.n, pad)
	f.refresh = fmt.Sprintf("sk-ant-ort01-s3cret-refresh-%d-%s", f.n, pad)
	json.NewEncoder(w).Encode(map[string]any{
		"access_token": f.access, "refresh_token": f.refresh, "expires_in": 60, "token_type": "Bearer",
		"scope":        "user:inference user:profile",
		"account":      map[string]any{"uuid": account, "email_address": "agent@example.com"},
		"organization": map[string]any{"uuid": organization, "name": "Example"},
	})
}

const message = `event: message_start
data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-fake","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello from the fake API"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":5}}

event: message_stop
data: {"type":"message_stop"}

`

// selfSigned is a certificate for names, its own root, which it writes to file.
func selfSigned(file string, names ...string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              names,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}
