package gateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// reserved are the global unicast addresses that aren't the internet's, but for private ones: other networks', and those no host has.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),    // carrier-grade NAT, and tailnets
	netip.MustParsePrefix("168.63.129.16/32"), // Azure's services for its machines
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), // Teredo, among others, whose addresses have an IPv4 address in them
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4, the same
	netip.MustParsePrefix("3fff::/20"),
}

var (
	// internet6 are the IPv6 addresses given to the internet.
	internet6 = netip.MustParsePrefix("2000::/3")
	// nat64 are the IPv4 addresses, in their last 4 bytes, as a network with IPv6 only reaches them.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
)

// IsPublic reports whether addr is on the internet: not a loopback, private, link-local (such as a cloud's metadata service), multicast or reserved address.
func IsPublic(addr netip.Addr) bool {
	addr = addr.Unmap()
	if nat64.Contains(addr.WithZone("")) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Is6() && !internet6.Contains(addr) {
		return false
	}
	for _, p := range reserved {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// isNear reports whether addr is this machine's, or on a network it is on, as interfaces says, whose addresses may be public ones.
func isNear(addr netip.Addr, interfaces []net.Addr) bool {
	addr = addr.Unmap()
	for _, a := range interfaces {
		if n, ok := a.(*net.IPNet); ok && n.Contains(addr.AsSlice()) {
			return true
		}
	}
	return false
}

type localKey struct{}

// WithLocal is ctx, letting Dial connect to a local address: only for a host the decider lets it.
func WithLocal(ctx context.Context) context.Context {
	return context.WithValue(ctx, localKey{}, true)
}

// Dial connects to address, at a local address only if ctx lets it (WithLocal): it checks the address it connects to, after DNS.
func Dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	if local, _ := ctx.Value(localKey{}).(bool); !local {
		d.Control = refuseLocal
	}
	return d.DialContext(ctx, network, address)
}

func refuseLocal(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	if !IsPublic(ap.Addr()) || isNear(ap.Addr(), interfaces) {
		return fmt.Errorf("%s is a local address: brig connects to one only for a host its decider allows there", ap.Addr())
	}
	return nil
}
