package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/action"
	"github.com/lachaloupe/brig/internal/gateway"
	"github.com/lachaloupe/brig/internal/image"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/internal/proxy"
	"github.com/lachaloupe/brig/internal/sandbox"
	"github.com/lachaloupe/brig/internal/vault"
	"golang.org/x/crypto/ssh"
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

// trustPath is where the sandbox finds the certificates it trusts: its own CA's, then the host's.
const trustPath = "/etc/ssl/certs/ca-certificates.crt"

// trustEnv points the tools that keep certificates of their own at path.
func trustEnv(path string) []string {
	var env []string
	for _, name := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT"} {
		env = append(env, name+"="+path)
	}
	return env
}

// hostRoots are where the host may keep the certificates it trusts.
var hostRoots = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/cert.pem",
}

// trust is the certificates the sandbox trusts: ca's, and the host's, for the connections that pass as they are.
func trust(ca *proxy.CA) []byte {
	for _, p := range hostRoots {
		if roots, err := os.ReadFile(p); err == nil {
			return bytes.Join([][]byte{ca.PEM(), roots}, []byte("\n"))
		}
	}
	return ca.PEM()
}

// knownHostsPath is where the sandbox's SSH clients find the hosts they trust: any that its SSH CA has signed.
const knownHostsPath = "/etc/ssh/ssh_known_hosts"

// netConfig is what a sandbox's network needs.
type netConfig struct {
	Decider *policy.Session
	Log     *slog.Logger
	SSH     sshCredentials
	Plugins plugins.Set
	Sockets gateway.Sockets
	Vault   *vault.Vault
	Actions action.Set
	// Tools are brig's own actions.
	Tools []action.Tool
	// Sandbox starts the sandboxes of actions.
	Sandbox func(ctx context.Context, profile string, args []string, background bool) (*action.Result, error)
	// Granted says whether the sandbox sees an action, if not all.
	Granted func(name string) bool
	// Build is for a build's step, whose root filesystem keeps what is made in it to mount files on: it has the mounts that image.Build has a place for.
	Build bool
	// ReadJSON has brig read the HTTP requests' bodies for the decider.
	ReadJSON bool
}

// pass connects to address, for a connection that passes uninspected.
func (n netConfig) pass(ctx context.Context, network, address string) (net.Conn, error) {
	if n.Vault != nil && n.Vault.Has(address) {
		return nil, errors.New("the sandbox would get the tokens of --oauth: have brig inspect this connection")
	}
	return n.Sockets.Dial(ctx, network, address)
}

// actions serves the actions, on servers of the operator's choice, which may be at local addresses.
func (n netConfig) actions(proxied *proxy.SSH) gateway.Inspector {
	server := &action.Server{
		Actions: n.Actions,
		Decider: n.Decider,
		Log:     n.Log,
		Granted: n.Granted,
		Tools:   n.Tools,
		Runner: &action.Runner{
			SSH: func(ctx context.Context, user, host string, port uint16) (*ssh.Client, error) {
				return proxied.Connect(gateway.WithLocal(ctx), user, host, port)
			},
			HTTP: &http.Transport{
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					return n.Sockets.Dial(gateway.WithLocal(ctx), network, address)
				},
				ForceAttemptHTTP2:   true,
				TLSHandshakeTimeout: 10 * time.Second,
				DisableKeepAlives:   true,
			},
			Plugins: n.Plugins,
			Sandbox: n.Sandbox,
		},
	}
	return func(ctx context.Context, conn net.Conn, _ string, _ uint16) { proxy.ServeHandler(ctx, conn, server) }
}

// network gives c's sandbox a network, whose gateway lets through what n's decider allows.
// Close ends it, once the sandbox ended.
func network(c *sandbox.Config, n netConfig) (close func(), err error) {
	resolv := filepath.Join(c.Work, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver "+gateway.GatewayAddr.String()+"\n"), 0o644); err != nil {
		return nil, err
	}
	ca, err := proxy.NewCA()
	if err != nil {
		return nil, err
	}
	certs := filepath.Join(c.Work, "ca-certificates.crt")
	if err := os.WriteFile(certs, trust(ca), 0o644); err != nil {
		return nil, err
	}
	web := &proxy.HTTP{CA: ca, Decider: n.Decider, Log: n.Log, Dial: n.Sockets.Dial, Sockets: n.Sockets, Plugins: n.Plugins, Vault: n.Vault, ReadJSON: n.ReadJSON}

	sshCA, err := proxy.NewSSHCA()
	if err != nil {
		return nil, err
	}
	proxied := &proxy.SSH{CA: sshCA, Decider: n.Decider, Log: n.Log, Dial: n.Sockets.Dial, Auth: n.SSH.auth, HostKeys: n.SSH.hostKeys, Plugins: n.Plugins}

	trustAt := trustPath
	mounts := []sandbox.Mount{{Source: resolv, Target: "/etc/resolv.conf", ReadOnly: true}}
	if n.Build {
		trustAt = image.BuildTrustPath
	} else {
		knownHosts := filepath.Join(c.Work, "ssh_known_hosts")
		if err := os.WriteFile(knownHosts, sshCA.KnownHosts(), 0o644); err != nil {
			return nil, err
		}
		mounts = append(mounts, sandbox.Mount{Source: knownHosts, Target: knownHostsPath, ReadOnly: true})
	}
	mounts = append(mounts, sandbox.Mount{Source: certs, Target: trustAt, ReadOnly: true})

	netns := filepath.Join(c.Work, "netns")
	link, closeTAP, err := gateway.NewLink(netns)
	if err != nil {
		return nil, err
	}
	config := gateway.Config{
		Decider: n.Decider,
		Log:     n.Log,
		Dial:    n.pass,
		Resolve: n.Sockets.Resolve,
		Inspect: map[string]gateway.Inspector{
			decide.InspectHTTP: func(ctx context.Context, conn net.Conn, host string, port uint16) {
				web.Serve(ctx, conn, host, port, false)
			},
			decide.InspectHTTPS: func(ctx context.Context, conn net.Conn, host string, port uint16) {
				web.Serve(ctx, conn, host, port, true)
			},
			decide.InspectSSH: proxied.Serve,
		},
	}
	if len(n.Actions)+len(n.Tools) > 0 {
		config.Brig = n.actions(proxied)
	}
	g, err := gateway.New(link, config)
	if err != nil {
		closeTAP()
		return nil, err
	}
	c.NetNS = netns
	c.Mounts = append(c.Mounts, mounts...)
	return func() { g.Close(); closeTAP() }, nil
}
