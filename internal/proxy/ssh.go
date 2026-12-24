package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/gateway"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// maxChannels is how many commands and forwards a sandbox may have at once: brig refuses more.
const maxChannels = 256

// denied is the exit status of a command brig refuses, as of one that can't run.
const denied = 126

// SSH serves a sandbox's connections as SSH: it lets the sandbox log in without credentials, as any user, and does what its decider allows on the real server, as that user, with brig's own.
//
// A command of plain words goes to the server as those words, quoted: its shell runs what the decider saw.
// The sandbox can't forward an agent, X11 or ports from the server, nor set environment variables.
type SSH struct {
	CA      *SSHCA
	Decider *policy.Session
	Log     *slog.Logger
	// Dial connects to the servers, with a context that says whether it may be at a local address: gateway.Dial.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Auth are brig's credentials on the servers.
	Auth []ssh.AuthMethod
	// HostKeys checks the servers' host keys: without it, brig logs in to none.
	HostKeys ssh.HostKeyCallback
	// Plugins tell the decider what the commands are.
	Plugins plugins.Set

	channels atomic.Int64
}

// Serve serves conn, a connection from the sandbox to host on port, until it ends or ctx does.
func (p *SSH) Serve(ctx context.Context, conn net.Conn, host string, port uint16) {
	log := p.Log.With("host", host, "port", port)
	signer, err := p.CA.signer(host)
	if err != nil {
		log.Info("ssh", "error", err)
		return
	}
	config := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-brig"}
	config.AddHostKey(signer)
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	client, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		log.Info("ssh", "error", err)
		return
	}
	defer client.Close()
	conn.SetDeadline(time.Time{})

	s := &session{SSH: p, ctx: ctx, host: host, port: port, user: client.User(), log: log.With("user", client.User())}
	defer s.public.close()
	defer s.local.close()
	var serving sync.WaitGroup
	defer serving.Wait()
	// Forwards from the server (ssh -R), among others.
	serving.Go(func() {
		for r := range reqs {
			s.refuse(r)
		}
	})
	for nc := range chans {
		serve := map[string]func(ssh.NewChannel){"session": s.command, "direct-tcpip": s.forward}[nc.ChannelType()]
		if serve == nil {
			s.log.Info("ssh", "request", nc.ChannelType(), "decision", "deny")
			nc.Reject(ssh.UnknownChannelType, "brig: not allowed")
			continue
		}
		if p.channels.Add(1) > maxChannels {
			p.channels.Add(-1)
			s.log.Info("ssh", "request", nc.ChannelType(), "decision", "deny", "reason", "too many at once")
			nc.Reject(ssh.ResourceShortage, "brig: too many at once")
			continue
		}
		serving.Go(func() {
			defer p.channels.Add(-1)
			serve(nc)
		})
	}
}

// session is an SSH connection of the sandbox's.
type session struct {
	*SSH
	ctx  context.Context
	host string
	port uint16
	user string
	log  *slog.Logger
	// public and local are brig's connections to the server: a request that may not go to a local address must not use the connection of one that may.
	public, local upstream
}

// upstream is a connection to the server, made when first needed.
type upstream struct {
	once   sync.Once
	client *ssh.Client
	err    error
}

func (u *upstream) close() {
	if u.client != nil {
		u.client.Close()
	}
}

// open opens a channel on brig's connection to the server.
func (s *session) open(local bool, channel string, data []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	u, ctx := &s.public, s.ctx
	if local {
		u, ctx = &s.local, gateway.WithLocal(ctx)
	}
	u.once.Do(func() { u.client, u.err = s.Connect(ctx, s.user, s.host, s.port) })
	if u.err != nil {
		return nil, nil, u.err
	}
	return u.client.OpenChannel(channel, data)
}

// Connect logs in to host on port as user, with brig's credentials, until ctx ends.
func (p *SSH) Connect(ctx context.Context, user, host string, port uint16) (*ssh.Client, error) {
	if p.HostKeys == nil {
		return nil, errors.New("no SSH credentials")
	}
	connected := ctx
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	conn, err := p.Dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	context.AfterFunc(connected, func() { conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User:              user,
		Auth:              p.Auth,
		HostKeyCallback:   p.HostKeys,
		HostKeyAlgorithms: hostKeyAlgorithms(p.HostKeys, addr, conn.RemoteAddr()),
	})
	if !stop() {
		err = errors.Join(err, ctx.Err())
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// hostKeyAlgorithms are the algorithms of the keys check knows for addr, for the server to show one of those rather than one check doesn't know.
// They are none, which lets the server pick, if it knows no key, as with a certificate authority.
func hostKeyAlgorithms(check ssh.HostKeyCallback, addr string, remote net.Addr) []string {
	// A key no server has.
	probe, err := newSigner()
	if err != nil {
		return nil
	}
	unknown, ok := errors.AsType[*knownhosts.KeyError](check(addr, remote, probe.PublicKey()))
	if !ok {
		return nil
	}
	var algos []string
	for _, k := range unknown.Want {
		if t := k.Key.Type(); t == ssh.KeyAlgoRSA {
			algos = append(algos, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			algos = append(algos, t)
		}
	}
	return algos
}

// refuse refuses a request brig doesn't serve.
func (s *session) refuse(r *ssh.Request) {
	if r.Type != "keepalive@openssh.com" {
		s.log.Info("ssh", "request", r.Type, "decision", "deny")
	}
	r.Reply(false, nil)
}

// decide asks the decider about q, which is api.
// It returns the operation, the decision, and the log about it.
func (s *session) decide(q *decide.SSHOp, api *decide.APIOp) (decide.Op, decide.Decision, *slog.Logger) {
	op, d := s.Decider.Decide(s.ctx, decide.Op{Kind: decide.KindSSH, Host: s.host, Port: s.port, SSH: q, API: api})
	log := withAPI(s.log, api).With("op", op.ID, "request", q.Request)
	switch q.Request {
	case decide.SSHExec:
		log = log.With("command", q.Command)
	case decide.SSHSubsystem:
		log = log.With("name", q.Name)
	case decide.SSHForward:
		log = log.With("to", net.JoinHostPort(q.ToHost, strconv.Itoa(int(q.ToPort))))
	}
	return op, d, log.With("reason", d.Reason)
}

// why is what the sandbox gets of a refusal.
func why(q *decide.SSHOp, reason string) string {
	return fmt.Sprintf("brig: this %s is not allowed: %s", q.Request, reason)
}

// noServer is what the sandbox gets when brig fails to reach or log in to the server: not the error, which may have its address.
func (s *session) noServer() string {
	return "brig: no SSH session on " + s.host
}

// command serves a session channel: one command, shell or subsystem.
func (s *session) command(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	// Requests that no one takes would hold up the whole connection.
	defer func() { go ssh.DiscardRequests(reqs) }()
	var pty []byte
	for r := range reqs {
		switch r.Type {
		case "pty-req":
			pty = r.Payload
			r.Reply(true, nil)
		case "window-change":
			// Before the command starts, pty-req has the size.
			r.Reply(false, nil)
		case decide.SSHExec, decide.SSHShell, decide.SSHSubsystem:
			s.start(ch, reqs, r, pty)
			return
		default:
			// env, auth-agent-req@openssh.com and x11-req, among others.
			s.refuse(r)
		}
	}
}

// parse is what r, a request that starts a session's command, asks for, and its payload for the server.
func (s *session) parse(r *ssh.Request, tty bool) (*decide.SSHOp, []byte, error) {
	q := &decide.SSHOp{User: s.user, Request: r.Type, TTY: tty}
	if r.Type == decide.SSHShell {
		return q, nil, nil
	}
	var arg struct{ Value string }
	if err := ssh.Unmarshal(r.Payload, &arg); err != nil {
		return nil, nil, err
	}
	if r.Type == decide.SSHSubsystem {
		q.Name = arg.Value
		return q, r.Payload, nil
	}
	q.Command = arg.Value
	words, err := policy.SplitCommand(q.Command)
	if err != nil {
		q.ArgvError = err.Error()
		return q, r.Payload, nil
	}
	q.Argv, q.Command = words, policy.QuoteCommand(words)
	return q, ssh.Marshal(struct{ Value string }{q.Command}), nil
}

// start serves r, the request that starts the session's command, until the command ends.
func (s *session) start(ch ssh.Channel, reqs <-chan *ssh.Request, r *ssh.Request, pty []byte) {
	q, payload, err := s.parse(r, pty != nil)
	if err != nil {
		s.refuse(r)
		return
	}
	// fail has the sandbox's client show why, as a command's stderr, and end does instead of running the command.
	fail := func(why string) {
		io.WriteString(ch.Stderr(), why+"\r\n")
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{denied}))
	}
	end := func(why string) {
		r.Reply(true, nil)
		fail(why)
	}
	api, input, err := s.Plugins.ClassifySSH(s.ctx, s.host, s.port, q)
	if err != nil {
		s.log.Info("ssh", "request", q.Request, "command", q.Command, "decision", "deny", "reason", err.Error())
		end("brig: " + err.Error())
		return
	}
	op, d, log := s.decide(q, api)
	if !d.Allow {
		log.Info("ssh", "decision", "deny")
		end(why(q, d.Reason))
		return
	}

	start := time.Now()
	res := decide.Result{Status: -1}
	defer func() {
		res.Duration = decide.Since(start)
		log.Info("ssh", "decision", "allow", "status", res.Status, "sent", res.Sent, "received", res.Received,
			"duration", time.Since(start).Round(time.Millisecond), "error", res.Error)
		s.Decider.Done(op, res)
	}()
	up, upReqs, err := s.open(d.Local, "session", nil)
	if err != nil {
		res.Error = err.Error()
		end(s.noServer())
		return
	}
	defer up.Close()
	// What the server says of how the command ended, once upReqs ends.
	var exit *ssh.Request
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		for ur := range upReqs {
			if ur.Type == "exit-status" || ur.Type == "exit-signal" {
				exit = ur
			}
			ur.Reply(false, nil)
		}
	}()
	ask := func(name string, payload []byte) bool {
		ok, err := up.SendRequest(name, true, payload)
		if err == nil && !ok {
			err = errors.New("the server refused " + name)
		}
		if err != nil {
			res.Error = err.Error()
			end(s.noServer())
		}
		return err == nil
	}
	if pty != nil && !ask("pty-req", pty) || !ask(r.Type, payload) {
		return
	}
	r.Reply(true, nil)

	var running, output sync.WaitGroup
	// refused says why the server doesn't get the input, once it is refused.
	var refused atomic.Pointer[string]
	running.Go(func() {
		in := io.Reader(ch)
		if input != nil {
			var why string
			if in, why = s.input(q, input, ch); why != "" {
				refused.Store(&why)
				up.Close()
				return
			}
		}
		res.Sent, _ = io.Copy(up, in)
		up.CloseWrite()
	})
	var stdout, stderr int64
	output.Go(func() { stdout, _ = io.Copy(ch, up) })
	output.Go(func() { stderr, _ = io.Copy(ch.Stderr(), up.Stderr()) })
	running.Go(func() {
		output.Wait()
		<-exited
		if why := refused.Load(); why != nil {
			res.Error = *why
			fail(*why)
		} else if exit != nil {
			if exit.Type == "exit-status" && len(exit.Payload) == 4 {
				res.Status = int(binary.BigEndian.Uint32(exit.Payload))
			}
			ch.SendRequest(exit.Type, false, exit.Payload)
		}
		ch.CloseWrite()
		ch.Close()
	})
	// The terminal's size and signals go to the server; nothing else starts.
	for r := range reqs {
		switch r.Type {
		case "window-change", "signal", "break":
			up.SendRequest(r.Type, false, r.Payload)
			r.Reply(false, nil)
		default:
			s.refuse(r)
		}
	}
	up.Close()
	running.Wait()
	res.Received = stdout + stderr
}

// input asks the decider about q again, once its plugin has read enough of its input, r, to say what it is.
// It returns the input, or why the server doesn't get it.
func (s *session) input(q *decide.SSHOp, read func(io.Reader) (*decide.APIOp, io.Reader, error), r io.Reader) (io.Reader, string) {
	api, in, err := read(r)
	if err != nil {
		s.log.Info("ssh", "request", q.Request, "command", q.Command, "decision", "deny", "reason", err.Error())
		return nil, "brig: " + err.Error()
	}
	start := time.Now()
	op, d, log := s.decide(q, api)
	if !d.Allow {
		log.Info("ssh input", "decision", "deny")
		return nil, why(q, d.Reason)
	}
	log.Info("ssh input", "decision", "allow")
	// What comes of it is the command's own result.
	s.Decider.Done(op, decide.Result{Duration: decide.Since(start)})
	return in, ""
}

// forward serves a direct-tcpip channel: a TCP connection from the server, as ssh -L and -W ask.
func (s *session) forward(nc ssh.NewChannel) {
	var to struct {
		Host     string
		Port     uint32
		FromHost string
		FromPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &to); err != nil || to.Port > math.MaxUint16 {
		nc.Reject(ssh.ConnectionFailed, "brig: bad request")
		return
	}
	// A name as the server resolves it, and as the rules have it.
	host, err := policy.ParseHost(to.Host)
	if err != nil || strings.HasPrefix(string(host), "*") {
		s.log.Info("ssh", "request", decide.SSHForward, "decision", "deny", "reason", "bad host")
		nc.Reject(ssh.ConnectionFailed, "brig: bad host")
		return
	}
	to.Host, to.FromHost, to.FromPort = string(host), "127.0.0.1", 0
	q := &decide.SSHOp{User: s.user, Request: decide.SSHForward, ToHost: to.Host, ToPort: uint16(to.Port)}
	op, d, log := s.decide(q, &decide.APIOp{})
	if !d.Allow {
		log.Info("ssh", "decision", "deny")
		nc.Reject(ssh.Prohibited, why(q, d.Reason))
		return
	}

	start := time.Now()
	var res decide.Result
	defer func() {
		res.Duration = decide.Since(start)
		log.Info("ssh", "decision", "allow", "sent", res.Sent, "received", res.Received,
			"duration", time.Since(start).Round(time.Millisecond), "error", res.Error)
		s.Decider.Done(op, res)
	}()
	up, upReqs, err := s.open(d.Local, "direct-tcpip", ssh.Marshal(to))
	if err != nil {
		res.Error = err.Error()
		nc.Reject(ssh.ConnectionFailed, s.noServer())
		return
	}
	defer up.Close()
	upClosed := make(chan struct{})
	go func() {
		defer close(upClosed)
		ssh.DiscardRequests(upReqs)
	}()
	ch, reqs, err := nc.Accept()
	if err != nil {
		res.Error = err.Error()
		return
	}
	defer ch.Close()

	var copying sync.WaitGroup
	copying.Go(func() {
		res.Sent, _ = io.Copy(up, ch)
		up.CloseWrite()
	})
	copying.Go(func() {
		res.Received, _ = io.Copy(ch, up)
		ch.CloseWrite()
		// Once the server closes its end, the sandbox has nothing to say to it.
		<-upClosed
		ch.Close()
	})
	ssh.DiscardRequests(reqs)
	up.Close()
	copying.Wait()
}
