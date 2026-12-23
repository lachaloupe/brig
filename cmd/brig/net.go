package main

import (
	"log/slog"
	"os"
	"path/filepath"

	"github.com/lachaloupe/brig/internal/gateway"
	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/internal/sandbox"
)

// Net is what the sandbox's network leads to.
type Net string

const (
	// NetNone gives the sandbox loopback only.
	NetNone Net = "none"
	// NetTAP gives the sandbox a TAP device, whose other end is brig's gateway.
	NetTAP Net = "tap"
)

func (Net) Strings() []string { return []string{string(NetNone), string(NetTAP)} }

// network gives c's sandbox a network, whose gateway lets through what d allows.
// Close ends it, once the sandbox ended.
func network(c *sandbox.Config, d *policy.Session, log *slog.Logger) (close func(), err error) {
	resolv := filepath.Join(c.Work, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver "+gateway.GatewayAddr.String()+"\n"), 0o644); err != nil {
		return nil, err
	}
	netns := filepath.Join(c.Work, "netns")
	link, closeTAP, err := gateway.NewLink(netns)
	if err != nil {
		return nil, err
	}
	g, err := gateway.New(link, gateway.Config{Decider: d, Log: log, Dial: gateway.Dial, Resolve: gateway.Resolve})
	if err != nil {
		closeTAP()
		return nil, err
	}
	c.NetNS = netns
	c.Mounts = append(c.Mounts, sandbox.Mount{Source: resolv, Target: "/etc/resolv.conf", ReadOnly: true})
	return func() { g.Close(); closeTAP() }, nil
}
