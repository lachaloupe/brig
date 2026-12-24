// Package policy decides what a sandbox may do outside it, with rules.
//
// A TCP rule lets connections to a host and port through as they are.
// An HTTP rule has brig inspect the connections to its host and port, and allows requests on them by method and URL.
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
	TCP  []TCPRule
	HTTP []HTTPRule
	// AllowByDefault allows what no rule names, and otherwise refuses it.
	// brig inspects the connections it allows by default to ports 443 and 80, as HTTPS and HTTP.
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
	case decide.KindHTTP:
		return p.request(op), nil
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
	for _, r := range p.HTTP {
		if r.Host.matches(name) {
			return decide.Decision{Allow: true, Reason: "rule"}
		}
	}
	return p.byDefault()
}

// connect decides on a connection to name, a name or an IP address, on port.
// An HTTP rule for them wins over a TCP rule.
// Otherwise, every TCP rule that matches allows it, and one that names the host itself lets brig connect to it at a local address.
func (p *Policy) connect(name string, port uint16) decide.Decision {
	for _, r := range p.HTTP {
		if r.names(name, port) {
			return decide.Decision{Allow: true, Reason: "rule", Inspect: r.Scheme}
		}
	}
	d := p.byDefault()
	named := false
	for _, r := range p.TCP {
		if r.matches(name, port) {
			named, d.Allow, d.Reason = true, true, "rule"
			d.Local = d.Local || r.Host.exact()
		}
	}
	if d.Allow && !named {
		d.Inspect = map[uint16]string{443: decide.InspectHTTPS, 80: decide.InspectHTTP}[port]
	}
	return d
}

// request decides on op, an HTTP request: the HTTP rules that name its host and port, if any, decide, whatever the default.
// Of those that allow it, one that names the host itself lets brig connect to it at a local address.
func (p *Policy) request(op decide.Op) decide.Decision {
	if op.HTTP == nil {
		return decide.Decision{Reason: "no request"}
	}
	d := p.byDefault()
	for _, r := range p.HTTP {
		if r.names(op.Host, op.Port) && d.Reason == "default" {
			d = decide.Decision{Reason: "no rule allows it"}
		}
		if r.matches(op) {
			d = decide.Decision{Allow: true, Reason: "rule", Local: d.Local || r.Host.exact()}
		}
	}
	return d
}
