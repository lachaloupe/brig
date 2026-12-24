package plugins

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/api/plugin"
	"github.com/lachaloupe/brig/internal/policy"
	"golang.org/x/sys/unix"
)

// callTimeout is how long brig waits for a plugin's answer.
const callTimeout = time.Minute

// Process is a plugin in a process of its own.
type Process struct {
	name  string
	hosts []policy.Host
	signs bool
	ssh   bool
	env   []string

	cmd *exec.Cmd
	// calls go to the process one at a time.
	calls chan plugin.Call
	// ended is closed once the process has, for err.
	ended chan struct{}
	err   error

	mu      sync.Mutex
	next    uint64
	pending map[uint64]chan plugin.Reply
}

// SplitSpec splits a plugin's spec, PATH[@sha256:HEX], into its path and its digest, if it has one.
func SplitSpec(spec string) (path, digest string, pinned bool) {
	return strings.Cut(spec, "@sha256:")
}

// Start runs the plugin at PATH, or PATH@sha256:HEX for an executable of that digest only.
// It runs what it read, from memory, so that a change of the file doesn't matter.
// Close ends it.
func Start(ctx context.Context, spec string, log *slog.Logger) (*Process, error) {
	path, want, pinned := SplitSpec(spec)
	p, err := start(ctx, path, want, pinned, log)
	if err != nil {
		return nil, fmt.Errorf("plugin %s: %w", path, err)
	}
	return p, nil
}

func start(ctx context.Context, path, want string, pinned bool, log *slog.Logger) (*Process, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	if pinned && want != digest {
		return nil, fmt.Errorf("its SHA-256 is %s", digest)
	}
	name := filepath.Base(path)
	exe, err := sealed(name, b)
	if err != nil {
		return nil, err
	}
	defer exe.Close()

	cmd := exec.Command(fmt.Sprintf("/proc/self/fd/%d", exe.Fd()))
	cmd.Args[0] = name
	cmd.Stderr = &lineLogger{log: log.With("plugin", name)}
	// brig ends it, once it is done with the sandbox, not the terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &Process{cmd: cmd, calls: make(chan plugin.Call), ended: make(chan struct{}), pending: map[uint64]chan plugin.Reply{}}
	go p.write(in)
	go func() {
		err := p.read(out)
		cmd.Process.Kill()
		p.err = fmt.Errorf("the plugin ended: %w", errors.Join(err, cmd.Wait()))
		close(p.ended)
	}()

	if err := p.hello(ctx); err != nil {
		p.Close()
		return nil, err
	}
	log.Info("plugin", "plugin", p.name, "path", path, "sha256", digest, "hosts", p.hosts, "sign", p.signs)
	return p, nil
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

func (p *Process) hello(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var info plugin.Info
	if err := p.call(ctx, plugin.MethodHello, plugin.Hello{Version: plugin.Version}, &info); err != nil {
		return err
	}
	if info.Version != plugin.Version {
		return fmt.Errorf("it speaks version %d of the protocol, not %d", info.Version, plugin.Version)
	}
	if !nameRE.MatchString(info.Name) {
		return fmt.Errorf("bad name %q", info.Name)
	}
	p.name, p.signs, p.ssh, p.env = info.Name, info.Sign, info.SSH, info.Env
	for _, s := range info.Hosts {
		h, err := policy.ParseHost(s)
		if err != nil {
			return err
		}
		p.hosts = append(p.hosts, h)
	}
	return nil
}

// sealed is a file in memory with b, that nothing can change.
func sealed(name string, b []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	_, err = f.Write(b)
	if err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// lineLogger logs what a plugin writes to its stderr, by lines.
type lineLogger struct {
	log  *slog.Logger
	line []byte
}

// maxLine is where brig cuts a line.
const maxLine = 8 << 10

func (l *lineLogger) Write(b []byte) (int, error) {
	l.line = append(l.line, b...)
	for {
		line, rest, ok := bytes.Cut(l.line, []byte("\n"))
		if !ok && len(line) < maxLine {
			return len(b), nil
		}
		l.log.Info("plugin", "stderr", string(line))
		l.line = rest
	}
}

func (p *Process) write(w io.WriteCloser) {
	defer w.Close()
	out := json.NewEncoder(w)
	for {
		select {
		case c := <-p.calls:
			// Its end says of an error.
			out.Encode(c)
		case <-p.ended:
			return
		}
	}
}

// read delivers the plugin's answers, until it ends, or says something else.
func (p *Process) read(r io.Reader) error {
	in := json.NewDecoder(r)
	for {
		var m plugin.Reply
		if err := in.Decode(&m); err != nil {
			return err
		}
		p.mu.Lock()
		if ch := p.pending[m.ID]; ch != nil {
			ch <- m
			delete(p.pending, m.ID)
		}
		p.mu.Unlock()
	}
}

// call calls method with params, and decodes the answer into result.
func (p *Process) call(ctx context.Context, method string, params, result any) error {
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	reply := make(chan plugin.Reply, 1)
	p.mu.Lock()
	p.next++
	c := plugin.Call{ID: p.next, Method: method, Params: b}
	p.pending[c.ID] = reply
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, c.ID)
		p.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	select {
	case p.calls <- c:
	case <-p.ended:
		return p.err
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case m := <-reply:
		if m.Error != "" {
			return errors.New(m.Error)
		}
		return json.Unmarshal(m.Result, result)
	case <-p.ended:
		return p.err
	case <-ctx.Done():
	}
	go func() {
		select {
		case p.calls <- plugin.Call{ID: c.ID, Method: plugin.MethodCancel}:
		case <-p.ended:
		}
	}()
	return ctx.Err()
}

// Close ends the process.
func (p *Process) Close() {
	p.cmd.Process.Kill()
	<-p.ended
}

func (p *Process) Name() string { return p.name }
func (p *Process) Signs() bool  { return p.signs }
func (p *Process) SSH() bool    { return p.ssh }

// Env are the variables it has for the sandbox.
func (p *Process) Env() []string { return p.env }

func (p *Process) Matches(host string) bool {
	for _, h := range p.hosts {
		if h.Matches(host) {
			return true
		}
	}
	return false
}

func (p *Process) Classify(ctx context.Context, c *plugin.Classify) (*plugin.Classification, error) {
	var told *plugin.Classification
	err := p.call(ctx, plugin.MethodClassify, c, &told)
	return told, err
}

func (p *Process) Sign(ctx context.Context, r *http.Request, api *decide.APIOp) error {
	s := &plugin.Sign{Request: plugin.Request{Method: r.Method, URL: r.URL.String(), Header: r.Header}, API: api}
	var sig plugin.Signature
	if err := p.call(ctx, plugin.MethodSign, s, &sig); err != nil {
		return err
	}
	if sig.NeedBodySHA256 {
		var err error
		if s.BodySHA256, err = hashBody(r); err != nil {
			return err
		}
		sig = plugin.Signature{}
		if err := p.call(ctx, plugin.MethodSign, s, &sig); err != nil {
			return err
		}
		if sig.NeedBodySHA256 {
			return errors.New("it wants the body's SHA-256 again")
		}
	}
	if len(sig.Header) == 0 {
		return errors.New("it signed nothing")
	}
	for _, name := range sig.Del {
		r.Header.Del(name)
	}
	for name, values := range sig.Header {
		r.Header[http.CanonicalHeaderKey(name)] = values
	}
	return nil
}

// maxHashed is the most of a body brig keeps in memory to hash it for a plugin.
const maxHashed = 64 << 20

// hashing bounds the bodies it keeps at once.
var hashing = make(chan struct{}, 8)

// hashBody is the SHA-256 of r's body, in hex: r keeps its body, in memory until it is closed.
func hashBody(r *http.Request) (string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:]), nil
	}
	select {
	case hashing <- struct{}{}:
	case <-r.Context().Done():
		return "", r.Context().Err()
	}
	body := &hashedBody{close: sync.OnceFunc(func() { <-hashing })}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxHashed+1))
	r.Body.Close()
	r.Body = body
	if err != nil {
		return "", err
	}
	if len(b) > maxHashed {
		return "", errors.New("its body is over 64 MiB, too much to sign")
	}
	body.Reader = bytes.NewReader(b)
	r.ContentLength = int64(len(b))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

type hashedBody struct {
	io.Reader
	close func()
}

func (b *hashedBody) Close() error {
	b.close()
	return nil
}
