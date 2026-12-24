// Package gateway is the other end of a sandbox's network: a TCP/IP stack in brig's process, which sees every connection the sandbox opens and decides what becomes of it.
//
// The sandbox's address is GuestAddr, and its default route and DNS server are GatewayAddr.
// The gateway answers each name with a synthetic address of its own, from Synthetic, so that a connection to that address says which name it is for, whatever its protocol.
// For each name and TCP connection, by name (or by address, if the sandbox dialed one it didn't get from DNS) and port, the gateway asks its decider: a connection is then refused with a reset, passed on as a plain TCP connection that brig dials, or inspected: served by brig itself.
// Other UDP than DNS, and anything else, goes nowhere.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/policy"
	gvlog "gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	// Network is the sandbox's network, between it and the gateway.
	Network = netip.MustParsePrefix("10.10.0.0/24")
	// GatewayAddr is the gateway's address: the sandbox's default route and DNS server.
	GatewayAddr = netip.MustParseAddr("10.10.0.1")
	// GuestAddr is the sandbox's address.
	GuestAddr = netip.MustParseAddr("10.10.0.2")
	// Synthetic is where the names' addresses come from: a range reserved for benchmarks, which no real host has.
	Synthetic = netip.MustParsePrefix("198.18.0.0/15")
)

// MTU is the sandbox's link MTU: large, since each packet costs a system call or two on its way to the gateway, and nothing on the link has to fragment.
const MTU = 65000

// What the sandbox may have of brig at once: the gateway resets more connections, and drops more DNS queries and clients, which ask again.
const (
	maxConns   = 4096
	maxQueries = 256
	maxClients = 4096
)

// dnsIdle is how long the gateway waits for a DNS client's next query.
const dnsIdle = 2 * time.Second

// Config says what the gateway lets through.
type Config struct {
	// Decider decides on the sandbox's names and connections.
	Decider *policy.Session
	Log     *slog.Logger
	// Dial opens the connections the decider allows, with a context that says whether it may connect to a local address: Dial.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Resolve looks a name up before the gateway gives it an address: Resolve.
	// A name it doesn't find doesn't exist for the sandbox either.
	Resolve func(ctx context.Context, name string) error
	// Inspect serves the connections the decider has brig inspect, each until it ends or ctx does, by decide.Decision.Inspect.
	Inspect map[string]Inspector
	// Brig, if there is one, serves the connections to brig itself: BrigName, on port 80.
	// The decider isn't asked about them.
	Brig Inspector
}

// BrigName is brig's own name, for the sandbox.
const BrigName = "brig.internal"

// Inspector serves conn, a connection from the sandbox to host on port.
type Inspector func(ctx context.Context, conn net.Conn, host string, port uint16)

// Gateway is a running gateway.
type Gateway struct {
	stack   *stack.Stack
	decider *policy.Session
	log     *slog.Logger
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	resolve func(ctx context.Context, name string) error
	inspect map[string]Inspector
	brig    Inspector
	names   *names
	conns   limit
	queries limit
	clients limit
	ctx     context.Context
	cancel  context.CancelFunc

	mu      sync.Mutex
	closed  bool
	running sync.WaitGroup
}

// limit is how many of something there may be at once.
type limit chan struct{}

func (l limit) take() bool {
	select {
	case l <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l limit) free() { <-l }

// run runs f, which Close waits for, unless the gateway is closed.
func (g *Gateway) run(f func()) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.running.Go(f)
	}
	return !g.closed
}

// The stack's own log, of packets the sandbox makes up, isn't brig's.
func init() {
	gvlog.SetTarget(gvlog.GoogleEmitter{Writer: &gvlog.Writer{Next: io.Discard}})
}

// New starts a gateway on ep, the gateway's end of the sandbox's link.
func New(ep stack.LinkEndpoint, c Config) (*Gateway, error) {
	s, err := newStack(ep, GatewayAddr)
	if err != nil {
		return nil, fmt.Errorf("gateway: %w", err)
	}
	// Every address is the gateway's: the names' synthetic ones, and any other the sandbox dials.
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		return nil, fmt.Errorf("gateway: promiscuous: %s", err)
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		return nil, fmt.Errorf("gateway: spoofing: %s", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	g := &Gateway{
		stack:   s,
		decider: c.Decider,
		log:     c.Log,
		dial:    c.Dial,
		resolve: c.Resolve,
		inspect: c.Inspect,
		brig:    c.Brig,
		names:   newNames(),
		conns:   make(limit, maxConns),
		queries: make(limit, maxQueries),
		clients: make(limit, maxClients),
		ctx:     ctx,
		cancel:  cancel,
	}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 1024, g.forwardTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, g.forwardUDP).HandlePacket)
	return g, nil
}

const nic = 1

// newStack is a TCP/IP stack on ep, at addr.
func newStack(ep stack.LinkEndpoint, addr netip.Addr) (*stack.Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	// Buffers that grow with the connection, as Linux's do, and selective acknowledgements.
	sack := tcpip.TCPSACKEnabled(true)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 256 << 10, Max: 1 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 256 << 10, Max: 1 << 20}
	// The gateway closes first when the far end does, which leaves its end in TIME_WAIT.
	// netstack gives a new SYN on a connection in TIME_WAIT only to a listener, never to a forwarder: the sandbox's next connection from the same port would go unanswered until TIME_WAIT ends.
	// On this link, local and in order, TIME_WAIT guards against nothing, so it ends at once.
	timeWait := tcpip.TCPTimeWaitTimeoutOption(0)
	for _, opt := range []tcpip.SettableTransportProtocolOption{&sack, &moderate, &rcv, &snd, &timeWait} {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, opt); err != nil {
			return nil, fmt.Errorf("TCP option %T: %s", opt, err)
		}
	}

	if err := s.CreateNIC(nic, ep); err != nil {
		return nil, fmt.Errorf("NIC: %s", err)
	}
	protocolAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(addr, Network.Bits()),
	}
	if err := s.AddProtocolAddress(nic, protocolAddr, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("address: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	return s, nil
}

// Close ends the gateway's connections and its stack.
func (g *Gateway) Close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.cancel()
	g.stack.Close()
	g.running.Wait()
	g.stack.Wait()
}

// target is what the sandbox reached for at addr: the name it resolved to it, or else addr itself.
func (g *Gateway) target(addr netip.Addr) string {
	if name, ok := g.names.name(addr); ok {
		return name
	}
	return addr.String()
}

// forwardTCP doesn't have the stack wait for the decider, which may take its time: the connection waits, as its SYN does.
func (g *Gateway) forwardTCP(r *tcp.ForwarderRequest) {
	if !g.run(func() { g.connect(r) }) {
		r.Complete(true)
	}
}

func (g *Gateway) connect(r *tcp.ForwarderRequest) {
	if !g.conns.take() {
		g.log.Info("tcp", "decision", "deny", "reason", "too many connections")
		r.Complete(true)
		return
	}
	defer g.conns.free()
	host, port := g.target(r.ID().Local.Addr()), r.ID().Local.Port()
	if g.brig != nil && host == BrigName {
		g.connectBrig(r, port)
		return
	}
	op, d := g.decider.Decide(g.ctx, decide.Op{Kind: decide.KindTCP, Host: host, Port: port})
	log := g.log.With("op", op.ID, "host", host, "port", port, "reason", d.Reason)
	inspect := g.inspect[d.Inspect]
	if !d.Allow {
		log.Info("tcp", "decision", "deny")
		r.Complete(true)
		return
	}
	start := time.Now()
	fail := func(err error) {
		log.Info("tcp", "error", err)
		g.decider.Done(op, decide.Result{Duration: decide.Since(start), Error: err.Error()})
		r.Complete(true)
	}
	if d.Inspect != "" && inspect == nil {
		log = log.With("decision", "deny")
		fail(errors.New("can't inspect " + d.Inspect))
		return
	}
	if inspect != nil {
		log = log.With("decision", d.Inspect)
		conn, err := accept(r)
		if err != nil {
			fail(err)
			return
		}
		defer conn.Close()
		log.Info("tcp")
		inspect(g.ctx, conn, host, port)
		g.decider.Done(op, decide.Result{Duration: decide.Since(start)})
		return
	}
	log = log.With("decision", "pass")

	ctx := g.ctx
	if d.Local {
		ctx = WithLocal(ctx)
	}
	up, err := g.dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		fail(err)
		return
	}
	defer up.Close()

	down, err := accept(r)
	if err != nil {
		fail(err)
		return
	}
	defer down.Close()

	log.Info("tcp")
	sent, received := splice(g.ctx, down, up)
	log.Info("tcp closed", "sent", sent, "received", received, "duration", time.Since(start).Round(time.Millisecond))
	g.decider.Done(op, decide.Result{Sent: sent, Received: received, Duration: decide.Since(start)})
}

func (g *Gateway) connectBrig(r *tcp.ForwarderRequest, port uint16) {
	if port != 80 {
		r.Complete(true)
		return
	}
	conn, err := accept(r)
	if err != nil {
		g.log.Info("tcp", "host", BrigName, "port", port, "error", err)
		return
	}
	defer conn.Close()
	g.brig(g.ctx, conn, BrigName, port)
}

// accept answers the sandbox's SYN.
func accept(r *tcp.ForwarderRequest) (net.Conn, error) {
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return nil, errors.New(err.String())
	}
	r.Complete(false)
	return gonet.NewTCPConn(&wq, ep), nil
}

// splice copies between a and b until both directions end, one fails, or ctx ends.
// It returns the bytes copied from a to b and from b to a.
func splice(ctx context.Context, a, b net.Conn) (ab, ba int64) {
	stop := context.AfterFunc(ctx, func() {
		a.Close()
		b.Close()
	})
	defer stop()

	cp := func(n *int64, dst, src net.Conn) {
		var err error
		*n, err = io.Copy(dst, src)
		if h, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			h.CloseWrite()
			return
		}
		a.Close()
		b.Close()
	}
	var wg sync.WaitGroup
	wg.Go(func() { cp(&ab, b, a) })
	wg.Go(func() { cp(&ba, a, b) })
	wg.Wait()
	return ab, ba
}

func (g *Gateway) forwardUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	if id.Local != netip.AddrPortFrom(GatewayAddr, 53) {
		g.log.Info("udp", "host", g.target(id.Local.Addr()), "port", id.Local.Port(), "decision", "deny")
		return false
	}
	if !g.clients.take() {
		return true
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		g.clients.free()
		g.log.Info("dns", "error", err.String())
		return true
	}
	conn := gonet.NewUDPConn(&wq, ep)
	started := g.run(func() {
		defer g.clients.free()
		g.serveDNS(conn)
	})
	if !started {
		conn.Close()
		g.clients.free()
	}
	return true
}

// serveDNS answers the queries on conn, a client's, until it is idle a while.
// Queries are answered as they come, each as soon as the decider decides on it.
func (g *Gateway) serveDNS(conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(g.ctx, func() { conn.Close() })
	defer stop()
	var answering sync.WaitGroup
	defer answering.Wait()
	for {
		buf := make([]byte, 1500)
		conn.SetReadDeadline(time.Now().Add(dnsIdle))
		n, err := conn.Read(buf)
		if err != nil {
			// Idle, or the gateway is closing.
			return
		}
		if !g.queries.take() {
			continue
		}
		answering.Go(func() {
			defer g.queries.free()
			reply, err := g.answer(buf[:n])
			if err != nil {
				g.log.Info("dns", "error", err)
				return
			}
			if _, err := conn.Write(reply); err != nil && !errors.Is(err, net.ErrClosed) {
				g.log.Info("dns", "error", err)
			}
		})
	}
}
