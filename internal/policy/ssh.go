package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/lachaloupe/brig/api/decide"
)

// SSHRule allows an SSH user on a host one kind of request.
type SSHRule struct {
	// User is the user the sandbox logs in as, and brig with it, or "*" for any.
	User string
	Host Host
	Port uint16
	// Request is exec, shell, subsystem or forward.
	Request string
	// Command matches an exec's words.
	Command []word
	// Name is a subsystem's name.
	Name string
	// To is where a forward may connect, from the server.
	To TCPRule
}

var userRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// ParseSSHRule parses "USER@HOST[:PORT] REQUEST", where REQUEST is one of:
//
//   - exec WORDS: a command whose words match WORDS, where the word "**" matches any number of words, and in a word, "*" matches any characters but /, and "**" any at all;
//   - shell: the user's login shell;
//   - subsystem NAME: a subsystem, such as sftp;
//   - forward HOST:PORT: a TCP connection from the server, as with ssh -L or -W.
//
// USER is "*" for any, and PORT 22 by default.
func ParseSSHRule(s string) (SSHRule, error) {
	r, err := parseSSHRule(s)
	if err != nil {
		return SSHRule{}, fmt.Errorf("rule %q: %w", s, err)
	}
	return r, nil
}

func parseSSHRule(s string) (r SSHRule, err error) {
	target, rest, _ := strings.Cut(s, " ")
	request, args, hasArgs := strings.Cut(rest, " ")
	user, authority, ok := strings.Cut(target, "@")
	if !ok || user != "*" && !userRE.MatchString(user) {
		return r, errors.New("want USER@HOST")
	}
	r.User, r.Request = user, request
	if r.Host, r.Port, err = parseAuthority(authority, 22); err != nil {
		return r, err
	}

	switch request {
	case decide.SSHExec:
		r.Command, err = parseWords(args)
	case decide.SSHShell:
		if hasArgs {
			err = errors.New("shell takes nothing after it")
		}
	case decide.SSHSubsystem:
		if r.Name = args; !userRE.MatchString(args) {
			err = fmt.Errorf("bad subsystem %q", args)
		}
	case decide.SSHForward:
		r.To, err = ParseTCPRule(args)
	default:
		err = errors.New("want exec, shell, subsystem or forward")
	}
	return r, err
}

// names reports whether r is about the requests to host on port.
func (r SSHRule) names(host string, port uint16) bool {
	return r.Host.Matches(host) && r.Port == port
}

// matches reports whether r allows op, an SSH request.
func (r SSHRule) matches(op decide.Op) bool {
	q := op.SSH
	if !r.names(op.Host, op.Port) || r.User != "*" && r.User != q.User || r.Request != q.Request {
		return false
	}
	switch r.Request {
	case decide.SSHExec:
		return matchWords(r.Command, q.Argv)
	case decide.SSHSubsystem:
		return r.Name == q.Name
	case decide.SSHForward:
		return r.To.matches(strings.ToLower(strings.TrimSuffix(q.ToHost, ".")), q.ToPort)
	}
	return true
}
