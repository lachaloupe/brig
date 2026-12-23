// Package policy decides what a sandbox may do outside it, with rules.
//
// A TCP rule lets connections to a host and port through as they are.
// What no rule names is the policy's default: refused, or allowed and audited.
package policy

import (
	"context"
	"strings"

	"github.com/lachaloupe/brig/api/decide"
)

// Policy is a sandbox's rules, as a Decider.
// Its reasons say whether a rule decided, or the default.
type Policy struct {
	TCP []TCPRule
	// AllowByDefault allows what no rule names, and otherwise refuses it.
	AllowByDefault bool
}

// Decide decides on op by the rules.
func (p *Policy) Decide(_ context.Context, op decide.Op) (decide.Decision, error) {
	op.Host = strings.ToLower(op.Host)
	switch op.Kind {
	case decide.KindDNS:
		return p.lookup(op.Host), nil
	case decide.KindTCP:
		return p.connect(op.Host, op.Port), nil
	}
	return decide.Decision{Reason: "unknown kind " + op.Kind}, nil
}

// Done does nothing: rules have no state.
func (*Policy) Done(decide.Op, decide.Result) {}

func (p *Policy) byDefault() decide.Decision {
	return decide.Decision{Allow: p.AllowByDefault, Reason: "default"}
}

// lookup allows a name that the sandbox may connect to on some port, which makes it worth resolving.
func (p *Policy) lookup(name string) decide.Decision {
	for _, r := range p.TCP {
		if r.Host.matches(name) {
			return decide.Decision{Allow: true, Reason: "rule"}
		}
	}
	return p.byDefault()
}

// connect decides on a connection to name, a name or an IP address, on port.
// Every rule that matches allows it, and one that names the host itself lets brig connect to it at a local address.
func (p *Policy) connect(name string, port uint16) decide.Decision {
	d := p.byDefault()
	for _, r := range p.TCP {
		if r.matches(name, port) {
			d.Allow, d.Reason = true, "rule"
			d.Local = d.Local || r.Host.exact()
		}
	}
	return d
}
