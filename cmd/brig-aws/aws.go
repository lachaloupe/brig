package main

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lachaloupe/brig/api/plugin"
)

// aws is the plugin.
type aws struct {
	credentials credentials
	// region, if set, is the sandbox's by default.
	region string
	now    func() time.Time
}

// placeholder is the credentials the sandbox signs with: no one's.
const placeholder = "BRIGPLACEHOLDER"

func (a *aws) Info() plugin.Info {
	env := []string{
		"AWS_ACCESS_KEY_ID=" + placeholder,
		"AWS_SECRET_ACCESS_KEY=" + placeholder,
		// Nor should its tools look for others.
		"AWS_EC2_METADATA_DISABLED=true",
	}
	if a.region != "" {
		env = append(env, "AWS_REGION="+a.region, "AWS_DEFAULT_REGION="+a.region)
	}
	return plugin.Info{Name: "aws", Hosts: []string{"*.amazonaws.com"}, Sign: true, Env: env}
}

// Classify says what a request is, if it is signed.
// It must not say that a request is another than the service will take it for: it refuses one that says in two ways what it is, and says no action if it doesn't know.
func (a *aws) Classify(_ context.Context, c *plugin.Classify) (*plugin.Classification, error) {
	u, err := url.Parse(c.HTTP.URL)
	if err != nil {
		return nil, err
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, err
	}
	// Credentials in a query are the sandbox's own, and may be someone's.
	for name := range q {
		switch strings.ToLower(name) {
		case "x-amz-credential", "x-amz-signature", "awsaccesskeyid", "signature":
			return nil, errors.New("a request signed in its URL is not allowed")
		}
	}
	s, err := parseScope(c.HTTP.Header)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return &plugin.Classification{NoSign: true}, nil
	}
	// Over HTTP, the signature may be for anyone: some names of amazonaws.com are of customers' machines.
	if u.Scheme != "https" {
		return nil, errors.New("only requests over HTTPS are signed")
	}
	if !isEndpoint(c.Host) {
		return nil, fmt.Errorf("%s isn't a service of AWS's, or may be its customers': its requests aren't signed", c.Host)
	}
	// Services differ on how these are signed, and may answer a bad signature with what was signed, the session token too.
	if s.service == "s3" && strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") || s.service != "s3" && strings.Contains(u.Path, "//") || strings.Contains(u.RawQuery, "+") {
		return nil, errors.New("this URL can't be signed")
	}
	if _, err := payloadHash(c.HTTP.Header); err != nil {
		return nil, err
	}

	told := &plugin.Classification{Service: s.service, Region: s.region}
	switch {
	case s.service == "s3":
		return told, s3(told, c, u, q)
	case strings.HasPrefix(s.service, "s3"):
		return told, nil
	}
	return told, rpc(told, c, u, q)
}

// endpointRE matches the services' endpoints: SERVICE.amazonaws.com, or SERVICE.REGION.amazonaws.com, and the few with a name before, but not the names of what customers run, such as ID.execute-api.REGION.amazonaws.com.
var endpointRE = regexp.MustCompile(`^(?:(?:api|data|runtime|streams)\.)?[a-z0-9-]+(?:\.[a-z]{2}(?:-[a-z]+)+-[0-9]+)?\.amazonaws\.com$|^.+\.s3-(?:accesspoint|control)(?:\.dualstack)?\.[a-z]{2}(?:-[a-z]+)+-[0-9]+\.amazonaws\.com$`)

func isEndpoint(host string) bool {
	for _, customers := range []string{".execute-api.", ".appsync-api.", ".elb.", ".es.", ".aoss."} {
		if strings.Contains(host, customers) && !s3HostRE.MatchString(host) {
			return false
		}
	}
	return endpointRE.MatchString(host) || s3HostRE.MatchString(host)
}

// scope is what a request is signed for.
type scope struct{ service, region string }

var scopeRE = regexp.MustCompile(`^AWS4-HMAC-SHA256 +Credential=[^/, ]+/[0-9]{8}/([a-z0-9-]+)/([a-z0-9-]+)/aws4_request *,`)

// parseScope is what the request with header h is signed for, or nil if it isn't.
func parseScope(h http.Header) (*scope, error) {
	auth := h.Values("Authorization")
	if len(auth) == 0 {
		return nil, nil
	}
	m := scopeRE.FindStringSubmatch(auth[0])
	if len(auth) > 1 || m == nil {
		return nil, errors.New("a request must be signed with AWS4-HMAC-SHA256, or not at all")
	}
	return &scope{service: m[2], region: m[1]}, nil
}

var (
	actionRE = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	targetRE = regexp.MustCompile(`^[A-Za-z0-9_.]+\.([A-Za-z0-9]+)$`)
	cborRE   = regexp.MustCompile(`^/service/[A-Za-z0-9_.]+/operation/([A-Za-z0-9]+)$`)
)

// rpc says the action of a request to a service that has it in X-Amz-Target (such as DynamoDB), in Action, in the query or in a form (such as STS and EC2), or in the path (RPCv2 CBOR).
// Services of other kinds (REST) have none: their method and path say what a request is.
func rpc(told *plugin.Classification, c *plugin.Classify, u *url.URL, q url.Values) error {
	h := c.HTTP.Header
	mixed := errors.New("this request says in more than one way what it is")
	target, inQuery := h.Values("X-Amz-Target"), hasAction(q)
	if protocol := h.Values("Smithy-Protocol"); len(protocol) > 0 {
		m := cborRE.FindStringSubmatch(u.EscapedPath())
		if len(protocol) > 1 || protocol[0] != "rpc-v2-cbor" || m == nil || len(target) > 0 || inQuery {
			return mixed
		}
		told.Action = m[1]
		return nil
	}
	kind, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	form := kind == "application/x-www-form-urlencoded"
	if len(h.Values("Content-Type")) > 1 || err != nil && h.Get("Content-Type") != "" {
		return errors.New("bad Content-Type")
	}

	if len(target) > 0 {
		m := targetRE.FindStringSubmatch(target[0])
		if len(target) > 1 || m == nil || c.HTTP.Method != http.MethodPost || u.Path != "/" || u.RawQuery != "" || !strings.HasPrefix(kind, "application/x-amz-json-1.") {
			return mixed
		}
		told.Action = m[1]
		return nil
	}
	if u.Path != "/" {
		if inQuery || form {
			return errors.New("an action must be at the path /")
		}
		return nil
	}
	if inQuery {
		// The body may have another.
		if !c.EOF && len(c.Body) == 0 {
			told.More = true
			return nil
		}
		if len(c.Body) > 0 {
			return mixed
		}
		return setAction(told, q)
	}
	if !form {
		return nil
	}
	if charset := params["charset"]; charset != "" && !strings.EqualFold(charset, "utf-8") || h.Get("Content-Encoding") != "" {
		return errors.New("a form must be plain, in UTF-8")
	}
	if !c.EOF {
		told.More = true
		return nil
	}
	body, err := url.ParseQuery(string(c.Body))
	if err != nil {
		return err
	}
	return setAction(told, body)
}

func hasAction(v url.Values) bool {
	for name := range v {
		if strings.EqualFold(name, "Action") {
			return true
		}
	}
	return false
}

func setAction(told *plugin.Classification, v url.Values) error {
	n := 0
	for name, values := range v {
		if strings.EqualFold(name, "Action") {
			n += len(values)
		}
	}
	if n != 1 || !actionRE.MatchString(v.Get("Action")) {
		return errors.New("a request must have one Action")
	}
	told.Action = v.Get("Action")
	return nil
}

// Sign signs a request again, for the service and region the sandbox signed it for.
func (a *aws) Sign(_ context.Context, s *plugin.Sign) (*plugin.Signature, error) {
	u, err := url.Parse(s.Request.URL)
	if err != nil {
		return nil, err
	}
	scope, err := parseScope(s.Request.Header)
	if err != nil {
		return nil, err
	}
	if scope == nil || u.Scheme != "https" {
		return nil, errors.New("only signed requests over HTTPS are signed again")
	}
	hash, err := payloadHash(s.Request.Header)
	if err != nil {
		return nil, err
	}
	h := s.Request.Header.Clone()
	if hash == "" {
		if hash = s.BodySHA256; hash == "" {
			return &plugin.Signature{NeedBodySHA256: true}, nil
		}
	}
	sig := &plugin.Signature{Header: http.Header{}}
	h.Del("X-Amz-Security-Token")
	if a.credentials.token != "" {
		sig.Header.Set("X-Amz-Security-Token", a.credentials.token)
	} else {
		sig.Del = []string{"X-Amz-Security-Token"}
	}
	now := a.now().UTC()
	sig.Header.Set("X-Amz-Date", now.Format(timeFormat))
	if scope.service == "s3" {
		sig.Header.Set(payloadHeader, hash)
	}
	for name, values := range sig.Header {
		h[name] = values
	}
	sig.Header.Set("Authorization", authorization(s.Request.Method, u, h, a.credentials, *scope, now, hash))
	return sig, nil
}

const payloadHeader = "X-Amz-Content-Sha256"

var hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// payloadHash is what h says of the body's SHA-256: in hex, or that it isn't signed; or empty if h says nothing.
func payloadHash(h http.Header) (string, error) {
	hash := h.Get(payloadHeader)
	switch {
	case len(h.Values(payloadHeader)) > 1:
		return "", fmt.Errorf("more than one %s", payloadHeader)
	case hash == "", hash == "UNSIGNED-PAYLOAD", hash == "STREAMING-UNSIGNED-PAYLOAD-TRAILER", hashRE.MatchString(hash):
		return hash, nil
	case strings.HasPrefix(hash, "STREAMING-"):
		return "", errors.New("a body signed in chunks can't be signed again: have the SDK send unsigned ones (STREAMING-UNSIGNED-PAYLOAD-TRAILER)")
	}
	return "", fmt.Errorf("bad %s", payloadHeader)
}
