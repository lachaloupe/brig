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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/policy"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// recorder is a Decider that keeps what it is told.
type recorder struct {
	decide.Decider
	mu   sync.Mutex
	done []decide.Result
}

func (r *recorder) Done(_ decide.Op, res decide.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done = append(r.done, res)
}

func (r *recorder) results() []decide.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.done
}

// wait is the results, once there are n.
func (r *recorder) wait(t *testing.T, n int) []decide.Result {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(r.results()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d operations done, want %d", len(r.results()), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return r.results()
}

type buffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// sandbox is a gateway, and the stack of a sandbox on its link.
type sandbox struct {
	*Gateway
	guest    *stack.Stack
	recorder *recorder
	log      *buffer
}

func newSandbox(t *testing.T, allowByDefault bool, tcp ...string) *sandbox {
	t.Helper()
	p := &policy.Policy{AllowByDefault: allowByDefault}
	for _, s := range tcp {
		r, err := policy.ParseTCPRule(s)
		if err != nil {
			t.Fatal(err)
		}
		p.TCP = append(p.TCP, r)
	}
	s := &sandbox{recorder: &recorder{Decider: p}, log: &buffer{}}
	a, b := pipe.New(gatewayMAC, "\x02\xb4\x19\x00\x00\x02", 1500)
	var err error
	s.Gateway, err = New(ethernet.New(a), Config{
		Decider: policy.NewSession(s.recorder, "test"),
		Log:     slog.New(slog.NewTextHandler(s.log, nil)),
		Dial:    Dial,
		Inspect: map[string]Inspector{decide.InspectHTTP: func(_ context.Context, conn net.Conn, host string, port uint16) {
			fmt.Fprintf(conn, "inspected %s:%d", host, port)
		}},
		Brig: func(_ context.Context, conn net.Conn, host string, port uint16) {
			fmt.Fprintf(conn, "brig %s:%d", host, port)
		},
		Resolve: func(_ context.Context, name string) error {
			switch name {
			case "nowhere.test":
				return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			case "flaky.test":
				return errors.New("timeout")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.guest, err = newStack(ethernet.New(b), GuestAddr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		s.guest.Destroy()
	})
	return s
}

func (s *sandbox) dial(t *testing.T, addr netip.Addr, port uint16) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, s.guest, tcpip.FullAddress{Addr: addr, Port: port}, ipv4.ProtocolNumber)
}

// lookup asks the gateway about name, over the sandbox's network.
func (s *sandbox) lookup(t *testing.T, name string, typ dnsmessage.Type) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	conn, err := gonet.DialUDP(s.guest, nil, &tcpip.FullAddress{Addr: GatewayAddr, Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}
	q, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// The first query, before the sandbox knows the gateway's MAC address, may be lost.
	buf := make([]byte, 1500)
	n := 0
	for range 10 {
		conn.Write(q)
		conn.SetReadDeadline(time.Now().Add(time.Second))
		if n, err = conn.Read(buf); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if m.ID != 7 || !m.Response {
		t.Fatalf("reply %+v", m.Header)
	}
	var addrs []netip.Addr
	for _, a := range m.Answers {
		addrs = append(addrs, netip.AddrFrom4(a.Body.(*dnsmessage.AResource).A))
	}
	return m.RCode, addrs
}

func TestDNS(t *testing.T) {
	s := newSandbox(t, false, "example.com:443", "*.example.org:*", "nowhere.test:1", "flaky.test:1")
	code, a := s.lookup(t, "example.com.", dnsmessage.TypeA)
	if code != dnsmessage.RCodeSuccess || len(a) != 1 || !Synthetic.Contains(a[0]) || s.target(a[0]) != "example.com" {
		t.Fatalf("example.com: %v %v", code, a)
	}
	if _, again := s.lookup(t, "EXAMPLE.com.", dnsmessage.TypeA); len(again) != 1 || again[0] != a[0] {
		t.Errorf("example.com again: %v, was %v", again, a)
	}
	if _, b := s.lookup(t, "a.example.org.", dnsmessage.TypeA); len(b) != 1 || b[0] == a[0] {
		t.Errorf("a.example.org: %v", b)
	}
	for _, c := range []struct {
		name string
		typ  dnsmessage.Type
		want dnsmessage.RCode
	}{
		{"example.com.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess},
		{"example.com.", dnsmessage.TypeHTTPS, dnsmessage.RCodeSuccess},
		{"other.com.", dnsmessage.TypeA, dnsmessage.RCodeNameError},
		{"nowhere.test.", dnsmessage.TypeA, dnsmessage.RCodeNameError},
		{"flaky.test.", dnsmessage.TypeA, dnsmessage.RCodeServerFailure},
		{"a b.example.org.", dnsmessage.TypeA, dnsmessage.RCodeNameError},
		{"10.0.0.1.", dnsmessage.TypeA, dnsmessage.RCodeNameError},
		{".", dnsmessage.TypeA, dnsmessage.RCodeNameError},
	} {
		if code, a := s.lookup(t, c.name, c.typ); code != c.want || len(a) != 0 {
			t.Errorf("%s %v: %v %v, want %v", c.name, c.typ, code, a, c.want)
		}
	}
}

func TestAnswerRefuses(t *testing.T) {
	s := newSandbox(t, true)
	name := dnsmessage.MustNewName("example.com.")
	question := []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	chaos := []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassCHAOS}}
	for what, m := range map[string]dnsmessage.Message{
		"a response":  {Header: dnsmessage.Header{Response: true}, Questions: question},
		"no question": {},
	} {
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.answer(b); err == nil {
			t.Errorf("%s: answered", what)
		}
	}
	for what, m := range map[string]dnsmessage.Message{
		"another opcode": {Header: dnsmessage.Header{OpCode: 5}, Questions: question},
		"another class":  {Questions: chaos},
	} {
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		reply, err := s.answer(b)
		var r dnsmessage.Message
		if err := errors.Join(err, r.Unpack(reply)); err != nil || r.RCode != dnsmessage.RCodeNotImplemented {
			t.Errorf("%s: %v, %v", what, r.RCode, err)
		}
	}
}

func FuzzAnswer(f *testing.F) {
	g := &Gateway{
		decider: policy.NewSession(&policy.Policy{AllowByDefault: true}, "test"),
		log:     slog.New(slog.DiscardHandler),
		names:   newNames(),
		ctx:     context.Background(),
		resolve: func(context.Context, string) error { return nil },
	}
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("a.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := m.Pack()
	f.Add(b)
	f.Fuzz(func(t *testing.T, query []byte) { g.answer(query) })
}

func TestNamesUsedUp(t *testing.T) {
	n := newNames()
	n.last = netip.MustParseAddr("198.19.255.254")
	if a, ok := n.give("a"); !ok || a.String() != "198.19.255.255" {
		t.Errorf("the last: %v, %v", a, ok)
	}
	if a, ok := n.give("b"); ok {
		t.Errorf("one more: %v", a)
	}
	if _, ok := n.give("a"); !ok {
		t.Error("a name that has one: none")
	}
}

// server answers each connection with what it reads, in upper case, once it has read it all.
func server(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				b, _ := io.ReadAll(conn)
				io.WriteString(conn, strings.ToUpper(string(b)))
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()).Port()
}

func TestTCP(t *testing.T) {
	port := server(t)
	s := newSandbox(t, false, "localhost:*", "*:"+strconv.Itoa(int(port)))
	_, a := s.lookup(t, "localhost.", dnsmessage.TypeA)
	if len(a) != 1 {
		t.Fatalf("localhost: %v", a)
	}

	conn, err := s.dial(t, a[0], port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "hello")
	conn.(*gonet.TCPConn).CloseWrite()
	if b, err := io.ReadAll(conn); err != nil || string(b) != "HELLO" {
		t.Errorf("got %q, %v", b, err)
	}
	s.recorder.wait(t, 2)

	// The local address itself, which only the rule for any host allows; another port of it, which none does.
	for _, p := range []uint16{port, 1} {
		if conn, err := s.dial(t, netip.MustParseAddr("10.9.9.9"), p); err == nil {
			conn.Close()
			t.Errorf("10.9.9.9:%d: connected", p)
		}
	}

	// The name's, first.
	done := s.recorder.wait(t, 3)
	if len(done) != 3 || done[0].Error != "" || done[1].Sent != 5 || done[1].Received != 5 || done[1].Error != "" || !strings.Contains(done[2].Error, "local address") {
		t.Errorf("done: %+v", done)
	}
	if log := s.log.String(); !strings.Contains(log, "host=10.9.9.9 port=1 reason=default decision=deny") {
		t.Errorf("log: %s", log)
	}
}

// Close ends the connections that are open.
func TestClose(t *testing.T) {
	port := server(t)
	s := newSandbox(t, false, "localhost:*")
	_, a := s.lookup(t, "localhost.", dnsmessage.TypeA)
	conn, err := s.dial(t, a[0], port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	closed := make(chan struct{})
	go func() {
		s.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Error("it waits for the connection")
	}
}

// A connection the sandbox resets ends at the far end too, even if that one says nothing.
func TestReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := newSandbox(t, false, "localhost:*")
	_, a := s.lookup(t, "localhost.", dnsmessage.TypeA)
	conn, err := s.dial(t, a[0], netip.MustParseAddrPort(ln.Addr().String()).Port())
	if err != nil {
		t.Fatal(err)
	}
	far, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	s.guest.Close()
	defer conn.Close()
	far.SetReadDeadline(time.Now().Add(10 * time.Second))
	io.Copy(io.Discard, far)
	s.recorder.wait(t, 1)
}

func TestLimits(t *testing.T) {
	s := newSandbox(t, true)
	s.lookup(t, "example.com.", dnsmessage.TypeA)
	for s.conns.take() {
	}
	if conn, err := s.dial(t, netip.MustParseAddr("10.9.9.9"), 1); err == nil {
		conn.Close()
		t.Error("one connection more: connected")
	}
	if log := s.log.String(); !strings.Contains(log, "too many connections") {
		t.Errorf("log: %s", log)
	}

	for s.clients.take() {
	}
	conn, err := gonet.DialUDP(s.guest, nil, &tcpip.FullAddress{Addr: GatewayAddr, Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("query"))
	conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 1500)); err == nil {
		t.Error("one DNS client more: answered")
	}
	if n := len(s.clients); n != maxClients {
		t.Errorf("%d DNS clients, want %d", n, maxClients)
	}
}

// Connections and queries that come as the gateway closes are refused, not waited for.
func TestCloseBusy(t *testing.T) {
	s := newSandbox(t, true)
	var clients sync.WaitGroup
	for range 20 {
		clients.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			for ctx.Err() == nil {
				if conn, err := gonet.DialContextTCP(ctx, s.guest, tcpip.FullAddress{Addr: netip.MustParseAddr("10.9.9.9"), Port: 1}, ipv4.ProtocolNumber); err == nil {
					conn.Close()
				}
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	s.Close()
	clients.Wait()
	if s.run(func() {}) {
		t.Error("it runs more once closed")
	}
}

func TestDialLocal(t *testing.T) {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(server(t))))
	if conn, err := Dial(t.Context(), "tcp", address); err == nil || !strings.Contains(err.Error(), "local address") {
		t.Errorf("dial %s: %v, %v", address, conn, err)
	}
	conn, err := Dial(WithLocal(t.Context()), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestIsPublic(t *testing.T) {
	for addr, public := range map[string]bool{
		"1.1.1.1": true, "93.184.215.14": true, "2606:4700::1111": true, "::ffff:1.1.1.1": true, "64:ff9b::1.1.1.1": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "168.63.129.16": false, "168.63.129.17": true, "100.100.100.100": false, "0.0.0.0": false, "255.255.255.255": false,
		"224.0.0.1": false, "198.18.0.1": false, "::1": false, "fe80::1": false, "fe80::1%eth0": false, "fd00::1": false, "::": false,
		"::ffff:127.0.0.1": false, "::127.0.0.1": false, "64:ff9b::169.254.169.254": false, "64:ff9b:1::1": false,
		"2002:7f00:1::": false, "2001::1": false, "2001:db8::1": false, "fec0::1": false,
	} {
		if got := IsPublic(netip.MustParseAddr(addr)); got != public {
			t.Errorf("IsPublic(%s) = %v", addr, got)
		}
	}
}

func TestIsNear(t *testing.T) {
	_, v4, _ := net.ParseCIDR("93.184.215.14/24")
	_, v6, _ := net.ParseCIDR("2606:4700::1/64")
	interfaces := []net.Addr{v4, v6}
	for addr, near := range map[string]bool{
		"93.184.215.200": true, "::ffff:93.184.215.14": true, "93.184.216.1": false, "2606:4700::2": true, "2606:4701::1": false,
	} {
		if got := isNear(netip.MustParseAddr(addr), interfaces); got != near {
			t.Errorf("isNear(%s) = %v", addr, got)
		}
	}
}

func TestInspect(t *testing.T) {
	s := newSandbox(t, true)
	_, a := s.lookup(t, "example.com.", dnsmessage.TypeA)
	conn, err := s.dial(t, a[0], 80)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got, err := io.ReadAll(conn); err != nil || string(got) != "inspected example.com:80" {
		t.Errorf("%q, %v", got, err)
	}
	// What brig can't inspect doesn't pass.
	if conn, err := s.dial(t, a[0], 443); err == nil {
		conn.Close()
		t.Error("connected without an inspector")
	}
	if log := s.log.String(); !strings.Contains(log, "can't inspect https") {
		t.Errorf("log: %s", log)
	}
}

// TestBrig checks that the sandbox reaches brig itself, whatever the decider says, on its port only.
func TestBrig(t *testing.T) {
	s := newSandbox(t, false)
	code, addrs := s.lookup(t, "Brig.internal.", dnsmessage.TypeA)
	if code != dnsmessage.RCodeSuccess || len(addrs) != 1 {
		t.Fatalf("%v, %v", code, addrs)
	}
	conn, err := s.dial(t, addrs[0], 80)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if b, err := io.ReadAll(conn); err != nil || string(b) != "brig brig.internal:80" {
		t.Errorf("%q, %v", b, err)
	}
	if conn, err := s.dial(t, addrs[0], 443); err == nil {
		conn.Close()
		t.Error("another port: no error")
	}
	if done := s.recorder.results(); len(done) != 0 {
		t.Errorf("the decider was told %+v", done)
	}
}
