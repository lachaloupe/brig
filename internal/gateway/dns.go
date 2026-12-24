package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
)

// names gives each name a synthetic address, the same for as long as the gateway runs.
type names struct {
	mu     sync.Mutex
	byName map[string]netip.Addr
	byAddr map[netip.Addr]string
	last   netip.Addr
}

func newNames() *names {
	return &names{byName: map[string]netip.Addr{}, byAddr: map[netip.Addr]string{}, last: Synthetic.Addr()}
}

// addr is name's address, if it has one.
func (n *names) addr(name string) (netip.Addr, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	a, ok := n.byName[name]
	return a, ok
}

// give is name's address, a new one if it has none.
// It reports false once Synthetic is used up.
func (n *names) give(name string) (netip.Addr, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if a, ok := n.byName[name]; ok {
		return a, true
	}
	next := n.last.Next()
	if !Synthetic.Contains(next) {
		return netip.Addr{}, false
	}
	n.last = next
	n.byName[name] = next
	n.byAddr[next] = name
	return next, true
}

// name is the name addr was given to.
func (n *names) name(addr netip.Addr) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	name, ok := n.byAddr[addr]
	return name, ok
}

// Resolve looks name up with the host's DNS, for whether it exists.
func Resolve(ctx context.Context, name string) error {
	_, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	return err
}

// lookup is name's address, if the decider allows it and it exists, and otherwise the code that says why not.
// What isn't a host's name goes neither to the decider nor to the host's DNS.
func (g *Gateway) lookup(name string) (netip.Addr, dnsmessage.RCode) {
	if !policy.IsName(name) {
		g.log.Info("dns", "name", name, "decision", "deny", "reason", "not a host's name")
		return netip.Addr{}, dnsmessage.RCodeNameError
	}
	if g.brig != nil && name == BrigName {
		if addr, ok := g.names.give(name); ok {
			return addr, dnsmessage.RCodeSuccess
		}
		return netip.Addr{}, dnsmessage.RCodeServerFailure
	}
	op, d := g.decider.Decide(g.ctx, decide.Op{Kind: decide.KindDNS, Host: name})
	log := g.log.With("op", op.ID, "name", name, "reason", d.Reason)
	if !d.Allow {
		log.Info("dns", "decision", "deny")
		return netip.Addr{}, dnsmessage.RCodeNameError
	}
	start := time.Now()
	var res decide.Result
	defer func() {
		res.Duration = decide.Since(start)
		g.decider.Done(op, res)
	}()
	if addr, ok := g.names.addr(name); ok {
		return addr, dnsmessage.RCodeSuccess
	}

	ctx, cancel := context.WithTimeout(g.ctx, 5*time.Second)
	defer cancel()
	if err := g.resolve(ctx, name); err != nil {
		res.Error = err.Error()
		log.Info("dns", "decision", "allow", "error", err)
		if e, ok := errors.AsType[*net.DNSError](err); ok && e.IsNotFound {
			return netip.Addr{}, dnsmessage.RCodeNameError
		}
		return netip.Addr{}, dnsmessage.RCodeServerFailure
	}
	addr, ok := g.names.give(name)
	if !ok {
		res.Error = "no address left"
		log.Info("dns", "decision", "allow", "error", res.Error)
		return netip.Addr{}, dnsmessage.RCodeServerFailure
	}
	log.Info("dns", "decision", "allow", "addr", addr)
	return addr, dnsmessage.RCodeSuccess
}

// answer is the reply to query.
// A name gets a synthetic IPv4 address if the decider allows it, and otherwise doesn't exist; it has no IPv6 address, nor any other record.
func (g *Gateway) answer(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	if h.Response {
		return nil, errors.New("a response, not a query")
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}

	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true},
		Questions: []dnsmessage.Question{q},
	}
	if h.OpCode != 0 || q.Class != dnsmessage.ClassINET {
		reply.RCode = dnsmessage.RCodeNotImplemented
		return reply.Pack()
	}
	addr, code := g.lookup(strings.ToLower(strings.TrimSuffix(q.Name.String(), ".")))
	reply.RCode = code
	if code == dnsmessage.RCodeSuccess && q.Type == dnsmessage.TypeA {
		reply.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: addr.As4()},
		}}
	}
	return reply.Pack()
}
