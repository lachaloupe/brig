package action

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/lachaloupe/brig/internal/plugins"
	"golang.org/x/crypto/ssh"
)

// Runner does what actions say.
type Runner struct {
	// SSH logs in to a server, with brig's credentials, until ctx ends.
	SSH func(ctx context.Context, user, host string, port uint16) (*ssh.Client, error)
	// HTTP makes requests.
	HTTP http.RoundTripper
	// Plugins sign them.
	Plugins plugins.Set
	// Sandbox runs a sandbox of a profile's until it ends, or starts it in the background.
	Sandbox func(ctx context.Context, profile string, args []string, background bool) (*Result, error)
}

// Result is what came of an action.
type Result struct {
	// OK says that the command exited with 0, or that the response's status is 2xx.
	OK bool `json:"ok"`
	// ExitStatus, Stdout and Stderr are a command's.
	ExitStatus *int   `json:"exit_status,omitempty"`
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	// Status, ContentType and Body are an HTTP response's: Body is a value for JSON, or else text, or base64 if BodyBase64.
	Status      int    `json:"status,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Body        any    `json:"body,omitempty"`
	BodyBase64  bool   `json:"body_base64,omitempty"`
	// Sandbox is the ID of one in the background.
	Sandbox string `json:"sandbox,omitempty"`
	// Truncated says that brig kept only the first MiB of an output or a body.
	Truncated bool `json:"truncated,omitempty"`

	sent, received int64
}

// maxOutput is the most of an output or a body that brig keeps.
const maxOutput = 1 << 20

func (r *Runner) run(ctx context.Context, c *call) (*Result, error) {
	if c.ssh != nil {
		return r.runSSH(ctx, c.ssh)
	}
	if sb := c.sandbox; sb != nil {
		return r.Sandbox(ctx, sb.Profile, sb.Args, sb.Background)
	}
	return r.runHTTP(ctx, c.http)
}

// output keeps the first maxOutput bytes written to it, and counts them all.
type output struct {
	bytes.Buffer
	n int64
}

func (o *output) Write(p []byte) (int, error) {
	o.n += int64(len(p))
	o.Buffer.Write(p[:min(len(p), maxOutput-o.Len())])
	return len(p), nil
}

func (o *output) truncated() bool { return o.n > int64(o.Len()) }

func (r *Runner) runSSH(ctx context.Context, c *sshCall) (*Result, error) {
	client, err := r.SSH(ctx, c.user, c.host, c.port)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	var stdout, stderr output
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader(c.stdin), &stdout, &stderr
	status := 0
	if err := session.Run(c.command); err != nil {
		exit, ok := errors.AsType[*ssh.ExitError](err)
		if !ok {
			return nil, errors.Join(err, ctx.Err())
		}
		// A signal ends it without a status.
		if status = exit.ExitStatus(); exit.Signal() != "" {
			status = -1
		}
	}
	return &Result{
		OK:         status == 0,
		ExitStatus: &status,
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		Truncated:  stdout.truncated() || stderr.truncated(),
		sent:       int64(len(c.stdin)),
		received:   stdout.n + stderr.n,
	}, nil
}

func (r *Runner) runHTTP(ctx context.Context, c *httpCall) (*Result, error) {
	req, err := http.NewRequestWithContext(ctx, c.method, c.url.String(), bytes.NewReader(c.body))
	if err != nil {
		return nil, err
	}
	req.Header = c.header
	port, err := portOf(c.url)
	if err != nil {
		return nil, err
	}
	api, signer, err := r.Plugins.Classify(req, c.url.Hostname(), port, c.url.String())
	if err != nil {
		return nil, err
	}
	if signer != nil {
		if err := signer.Sign(ctx, req, api); err != nil {
			return nil, fmt.Errorf("%s: %w", signer.Name(), err)
		}
	}

	resp, err := r.HTTP.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxOutput+1))
	if err != nil {
		return nil, err
	}
	res := &Result{
		OK:          resp.StatusCode/100 == 2,
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		sent:        int64(len(c.body)),
		received:    int64(len(b)),
	}
	if len(b) > maxOutput {
		b, res.Truncated = b[:maxOutput], true
	}
	kind, _, _ := mime.ParseMediaType(res.ContentType)
	switch {
	case len(b) == 0:
	case (kind == "application/json" || strings.HasSuffix(kind, "+json")) && json.Valid(b):
		res.Body = json.RawMessage(b)
	case utf8.Valid(b):
		res.Body = string(b)
	default:
		res.Body, res.BodyBase64 = base64.StdEncoding.EncodeToString(b), true
	}
	return res, nil
}

func portOf(u *url.URL) (uint16, error) {
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		return uint16(n), err
	}
	if u.Scheme == "https" {
		return 443, nil
	}
	return 80, nil
}
