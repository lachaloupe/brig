package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"time"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/internal/action"
	"github.com/lachaloupe/brig/internal/child"
	"github.com/lachaloupe/brig/internal/gateway"
	"github.com/lachaloupe/brig/internal/image"
	"github.com/lachaloupe/brig/internal/mount"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/internal/sandbox"
	"github.com/lachaloupe/brig/internal/userns"
	"github.com/lachaloupe/brig/internal/vault"
	"github.com/lachaloupe/brig/internal/workdir"
	"github.com/lachaloupe/cli"
	"golang.org/x/term"
)

type RunArgs struct {
	// Command to run in the sandbox, and its arguments, or the name of a profile, whose flags and command it stands for, and more arguments: the flags after it are its own.
	//cli:rest
	//cli:default=/bin/sh
	Command []string

	// Directories or files of the host mounted in the sandbox: HOST_PATH[:SANDBOX_PATH][:ro|:rw], at the same path and read-write by default.
	// What the sandbox writes there is on the host, not in the in-memory layer: mount nothing that holds credentials.
	Mount []string

	// Variables set in the sandbox's environment: NAME=VALUE.
	Env []string

	// Image the sandbox runs on, with its environment: a recipe's (a Dockerfile in ~/.config/brig/images/NAME or /etc/brig/images/NAME), built again as far as it changed; or one that brig build made; or a registry's, such as alpine:3, pulled if brig doesn't have it.
	Image string

	// Directory mounted as the sandbox's root filesystem, read-only under an in-memory layer, instead of --image: /var/lib/brig/rootfs by default.
	//cli:path=dir
	Rootfs string

	// gVisor's runsc.
	//cli:path=exec
	//cli:default=/usr/local/bin/runsc
	Runsc string

	// Working directory of the command in the sandbox.
	//cli:alias=w
	//cli:default=/root
	Dir string

	// The sandbox's network: none (loopback only), or tap (a network that leads only to brig, which decides what becomes of each connection).
	//cli:enum
	//cli:default=tap
	Net Net

	// What becomes of what no rule names: allow it, but never to a local address, or deny it.
	//cli:enum
	//cli:default=allow
	Default Default

	// Connections the sandbox may open: host:port, where host is a name, *.name for the names under it, an IP address or *, and port a port or *.
	// Only a rule that names a single host lets brig connect to it at a local address.
	AllowTCP []string

	// HTTP requests the sandbox may make: 'METHODS URL', where METHODS is a method, several separated by commas, or *, and URL scheme://host[:port][/path], with host as in --allow-tcp.
	// In the path, * matches within a segment and ** across them; without one, any path matches.
	// brig then checks each request to that host and port, and refuses the others.
	AllowHTTP []string

	// What the sandbox may do over SSH: 'USER@HOST[:PORT] REQUEST', where USER may be * for any, and REQUEST is 'exec WORDS' (a command: in a word, * matches any characters but /, and ** any; the word ** matches any number of words), shell, 'subsystem NAME' or 'forward HOST:PORT'.
	// brig then is the SSH server for that host and port, and does what is allowed on the real one as USER, with its own credentials.
	AllowSSH []string

	// Unix socket of a process that decides on each operation, instead of the --allow-* rules and --default.
	Decider string

	// File of rules as expressions, in CEL, on each operation: the first rule about it decides, before --decider or the --allow-* rules.
	//cli:path=file
	Rules string

	// Unix sockets of the host's, as hosts of the sandbox's network: NAME[:PORT]=PATH, with port 80 by default, such as docker.internal=/var/run/docker.sock.
	// The sandbox reaches one only as rules that name it allow.
	Socket []string

	// Headers brig sets on the requests to a host, instead of the sandbox's, which never sees them: 'HOST NAME: VALUE', where HOST is a name or *.name, for HTTPS only, or http://HOST for plain HTTP too, and VALUE may have variables of brig's environment, such as 'api.github.com Authorization: Bearer $GITHUB_TOKEN'.
	Header []string

	// OAuth token endpoints whose tokens brig keeps from the sandbox, which gets stand-ins: 'URL HOST...', where URL is the endpoint's, and HOST a name or *.name that the access tokens go to over HTTPS, besides the endpoint's own.
	Oauth []string

	// File that keeps the tokens of --oauth for the next sandboxes, by default only as long as this one.
	Vault string

	// Files of actions: what the sandbox may ask brig to do by name, with arguments, at http://brig.internal/ (and as MCP tools, at /mcp), which brig does with its own credentials.
	//cli:path=file
	Actions []string

	// File of grants: which actions the sandbox may call, with what arguments, for how long, how many times; without it, every one.
	// brig reads it again when it changes.
	//cli:path=file
	Grants string

	// Sandboxes that the sandbox may run beside it at once, and they beside them, 3 levels deep at most, each with no more than its rights: it starts them as actions, sandbox-start, sandbox-status and sandbox-stop, at http://brig.internal/.
	//cli:default=0
	Children int

	// Sandboxes that the sandbox actions of --actions may run at once in all, with those of the sandboxes they start.
	//cli:default=8
	ActionSandboxes int

	// Plugins, that say what the requests are, for the decider, and sign the allowed ones with credentials of their own: PATH, or PATH@sha256:HEX for an executable of that digest only.
	Plugin []string

	// Private keys brig logs in to SSH servers with.
	//cli:path=file
	SSHKey []string

	// Socket of the SSH agent brig logs in to SSH servers with.
	//cli:default?=$SSH_AUTH_SOCK
	SSHAgent string

	// known_hosts files brig checks SSH servers' host keys against.
	//cli:default=$HOME/.ssh/known_hosts
	SSHKnownHosts []string

	// File brig logs the sandbox's activity to, for audits, instead of stderr: its start and end, and every name it looks up connection it opens, and HTTP or SSH request it makes, with brig's decision.
	Log string

	// Format of the log: text or json (one object per line).
	//cli:enum
	//cli:default=text
	LogFormat LogFormat

	// Directory for runsc's debug logs.
	//cli:path=dir
	Debug string
}

// RunRun runs a command in a new sandbox and exits with its exit status.
func RunRun(ctx context.Context, args RunArgs) error {
	if err := userns.Enter(); err != nil {
		return err
	}
	if ran, err := runProfile(ctx, args.Command); ran || err != nil {
		return err
	}
	if callerOf(ctx) != nil {
		return run(ctx, args)
	}
	say := newerRelease(ctx, cli.Stderr(ctx))
	err := run(ctx, args)
	say()
	if exit, ok := errors.AsType[*sandbox.ExitError](err); ok {
		// The command's own failure, which it reported itself.
		os.Exit(exit.Code)
	}
	return err
}

func run(ctx context.Context, args RunArgs) (err error) {
	by := callerOf(ctx)
	rules, err := parseRules(args.Default, args.AllowTCP, args.AllowHTTP, args.AllowSSH)
	if err != nil {
		return err
	}
	n := netConfig{}
	var decider decide.Decider = rules
	usesSSH := len(rules.SSH) > 0 || len(args.SSHKey) > 0
	if args.Decider != "" {
		if len(rules.TCP)+len(rules.HTTP)+len(rules.SSH) > 0 {
			return errors.New("--decider decides instead of the --allow-* rules")
		}
		s := policy.NewSocket(args.Decider, deciderTimeout)
		defer s.Close()
		decider = s
	}
	if args.Rules != "" {
		e, err := policy.LoadExpr(args.Rules, decider)
		if err != nil {
			return err
		}
		decider, n.ReadJSON = e, e.UsesJSON()
		usesSSH = usesSSH || e.UsesSSH()
	}
	n.Sockets = gateway.Sockets{}
	for _, a := range args.Socket {
		if err := n.Sockets.Add(a); err != nil {
			return err
		}
	}
	if n.Plugins, err = parseHeaders(args.Header); err != nil {
		return err
	}
	var endpoints []vault.Endpoint
	for _, a := range args.Oauth {
		e, err := vault.ParseEndpoint(a)
		if err != nil {
			return err
		}
		endpoints = append(endpoints, e)
	}
	if args.Vault != "" && len(endpoints) == 0 {
		return errors.New("--vault is for the tokens of --oauth")
	}
	if n.Actions, err = action.Load(args.Actions...); err != nil {
		return err
	}
	if len(n.Actions) > 0 && args.Net != NetTAP {
		return errors.New("--actions wants --net tap")
	}
	if args.Children < 0 {
		return errors.New("--children can't be negative")
	}
	if args.ActionSandboxes < 0 {
		return errors.New("--action-sandboxes can't be negative")
	}
	if args.Children > 0 && args.Net != NetTAP {
		return errors.New("--children wants --net tap")
	}
	if args.Grants != "" {
		if len(n.Actions) == 0 {
			return errors.New("--grants is for --actions")
		}
		g, err := policy.LoadGrants(args.Grants, decider)
		if err != nil {
			return err
		}
		decider, n.Granted = g, g.Granted
	}
	startsProfiles := false
	for name, a := range n.Actions {
		usesSSH = usesSSH || a.SSH != nil
		if a.Sandbox == nil {
			continue
		}
		startsProfiles = true
		if p, err := findProfile(a.Sandbox.Profile); err != nil {
			return fmt.Errorf("action %s: %w", name, err)
		} else if p == nil {
			return fmt.Errorf("action %s: no profile %q", name, a.Sandbox.Profile)
		}
	}
	// A decider may have brig inspect SSH, or not.
	var noSSH error
	if args.Net == NetTAP && (usesSSH || args.Decider != "") {
		var err error
		if n.SSH, err = loadSSH(args); err != nil && usesSSH {
			return err
		}
		defer n.SSH.close()
		usesSSH, noSSH = err == nil, err
	}
	mounts, err := mount.ParseAll(args.Mount)
	if err != nil {
		return err
	}
	var tty *os.File
	if by == nil && term.IsTerminal(int(os.Stdin.Fd())) {
		tty = os.Stdin
	}
	protected, err := protectedPaths(args, usesSSH, n.Sockets)
	if err != nil {
		return err
	}
	rootfs := args.Rootfs
	if args.Image == "" {
		if rootfs == "" {
			rootfs = defaultRootfs
			if _, err := os.Stat(rootfs); errors.Is(err, fs.ErrNotExist) {
				return errors.New("no root filesystem for the sandbox: give --image, --rootfs or a profile, such as claude")
			}
		}
		if err := mount.Check(rootfs, protected); err != nil {
			return fmt.Errorf("root filesystem: %w", err)
		}
		// Nor may the sandbox write its root filesystem, which is the next one's too.
		protected = append(protected, rootfs)
	} else if rootfs != "" {
		return errors.New("--image and --rootfs are both the sandbox's root filesystem")
	}

	id := sandbox.NewID()
	out := cli.Stderr(ctx)
	var untrusted []string
	depth, slots := 0, &child.Slots{Max: args.ActionSandboxes}
	if by != nil {
		// Its stderr is the sandbox's that called it.
		id, depth, slots, untrusted, out = by.id, by.depth, by.slots, slices.Clone(by.untrusted), io.Discard
		if err := mount.CheckOwn(protected, untrusted); err != nil {
			return err
		}
	}
	var log *slog.Logger
	if by != nil && args.Log == "" {
		log = by.log
	} else {
		l, closeLog, err := openLog(ctx, args.Log, args.LogFormat)
		if err != nil {
			return err
		}
		defer closeLog()
		log = l
	}
	called := caller{slots: slots, log: log}
	if noSSH != nil {
		log.Warn("no SSH credentials", "error", noSSH)
	}

	// Before the working files: brig unmounts the image's layers before it lets another remove them.
	var images *image.Store
	if args.Image != "" {
		if images, err = openImages(false); err != nil {
			return err
		}
		defer images.Close()
	}
	work, err := workdir.New()
	if err != nil {
		return err
	}
	defer func() {
		if cerr := work.Close(); err == nil {
			err = cerr
		}
	}()

	if len(endpoints) > 0 {
		if n.Vault, err = vault.New(cmp.Or(args.Vault, filepath.Join(work.Path, "vault.json")), endpoints, log); err != nil {
			return err
		}
	}
	states, err := otherStates(profileName(ctx))
	if err != nil {
		return err
	}
	if mounts, err = mount.Pin(filepath.Join(work.Path, "mounts"), mounts, append(protected, states...), untrusted); err != nil {
		return err
	}
	env := environ(tty != nil)
	if args.Image == "" {
		if rootfs, err = image.MountDir(filepath.Join(work.Path, "image"), rootfs); err != nil {
			return err
		}
	} else {
		b := stepRunner{Rules: &policy.Policy{AllowByDefault: true}, Runsc: args.Runsc, Debug: args.Debug, Work: work.Path, Log: log, Out: out}
		img, err := resolveImage(ctx, images, args.Image, b)
		if err != nil {
			return err
		}
		if rootfs, err = images.Mount(filepath.Join(work.Path, "image"), img); err != nil {
			return err
		}
		if env, err = sandbox.SetEnv(env, img.Env); err != nil {
			return fmt.Errorf("image %s: %w", args.Image, err)
		}
		log = log.With("image", img.Name, "digest", img.Digest)
	}
	if args.Net == NetTAP {
		if env, err = sandbox.SetEnv(env, trustEnv(trustPath)); err != nil {
			return err
		}
	}
	for _, spec := range args.Plugin {
		p, err := plugins.Start(ctx, spec, log)
		if err != nil {
			return err
		}
		defer p.Close()
		n.Plugins = append(n.Plugins, p)
		if env, err = sandbox.SetEnv(env, p.Env()); err != nil {
			return fmt.Errorf("plugin %s: %w", p.Name(), err)
		}
	}
	if env, err = sandbox.SetEnv(env, args.Env); err != nil {
		return err
	}
	h := &host{net: n, tap: args.Net == NetTAP, work: work.Path}
	if args.Children > 0 || startsProfiles {
		for _, m := range mounts {
			if !m.ReadOnly {
				untrusted = append(untrusted, m.Source)
			}
		}
		called.untrusted = untrusted
		h.children = &child.Group{
			Children: &child.Slots{Max: args.Children},
			Profiles: slots,
			Run:      h.run,
			Rules:    childRules,
			Log:      log,
			RunProfile: func(ctx context.Context, p child.Profile) error {
				return runCalled(ctx, p, called)
			},
		}
	}
	s := child.Sandbox{
		Config: sandbox.Config{
			Runsc:    args.Runsc,
			Rootfs:   rootfs,
			Args:     args.Command,
			Env:      env,
			Dir:      args.Dir,
			Hostname: "brig",
			ID:       id,
			TTY:      tty,
			Mounts:   mounts,
			Debug:    args.Debug,
			Stdin:    cli.Stdin(ctx),
			Stdout:   cli.Stdout(ctx),
			Stderr:   cli.Stderr(ctx),
		},
		Session: policy.NewSession(decider, id),
		Log:     log.With("sandbox", id),
		Depth:   depth,
	}
	s.Log.Info("sandbox start", "profile", profileName(ctx), "command", args.Command, "net", args.Net, "default", args.Default, "tcp", args.AllowTCP, "http", args.AllowHTTP, "ssh", args.AllowSSH, "rules", args.Rules, "decider", args.Decider, "plugins", n.Plugins.Names(), "actions", n.Actions.Names(), "grants", args.Grants, "sockets", args.Socket, "oauth", args.Oauth, "mounts", args.Mount, "children", args.Children)
	start := time.Now()
	err = h.run(ctx, s)
	s.Log.Info("sandbox end", "status", sandbox.Status(err), "duration", time.Since(start).Round(time.Millisecond), "error", err)
	return err
}

// host is what the sandboxes of a brig run share.
type host struct {
	// net is their network's, but for its decider and its log.
	net  netConfig
	tap  bool
	work string
	// children are those that sandboxes may start, if they may.
	children *child.Group
}

// run runs s, with a network of its own, until it ends, and those it started, which end with it.
func (h *host) run(ctx context.Context, s child.Sandbox) (err error) {
	s.Work = filepath.Join(h.work, s.ID)
	if err := os.Mkdir(s.Work, 0o700); err != nil {
		return err
	}
	defer func() {
		// Not over the command's own status.
		if rerr := workdir.Remove(s.Work); err == nil && rerr != nil {
			err = rerr
		}
	}()
	if h.tap {
		n := h.net
		n.Decider, n.Log = s.Session, s.Log
		closeChildren := func() {}
		if h.children != nil {
			children := h.children.Serve(ctx, s)
			n.Tools, n.Sandbox, closeChildren = children.Tools(), children.StartProfile, children.Close
		}
		closeNetwork, err := network(&s.Config, n)
		if err != nil {
			closeChildren()
			return err
		}
		defer closeNetwork()
		defer closeChildren()
	}
	return sandbox.Run(ctx, s.Config)
}

// childRules are the rules of a child's own, or nil if it has none.
func childRules(op *decide.ChildOp) (*policy.Policy, error) {
	var d Default
	if op.Default == "" {
		op.Default = string(DefaultAllow)
	}
	if err := d.UnmarshalText([]byte(op.Default)); err != nil {
		return nil, fmt.Errorf("default: %w", err)
	}
	if d == DefaultAllow && len(op.AllowTCP)+len(op.AllowHTTP)+len(op.AllowSSH) == 0 {
		return nil, nil
	}
	return parseRules(d, op.AllowTCP, op.AllowHTTP, op.AllowSSH)
}

// defaultRootfs is the root filesystem of a sandbox without an image.
const defaultRootfs = "/var/lib/brig/rootfs"

// deciderTimeout is how long brig waits for a decision: long enough for a decider that asks someone.
const deciderTimeout = 5 * time.Minute

func parseRules(byDefault Default, tcp, http, ssh []string) (*policy.Policy, error) {
	p := &policy.Policy{AllowByDefault: byDefault == DefaultAllow}
	for _, a := range tcp {
		r, err := policy.ParseTCPRule(a)
		if err != nil {
			return nil, err
		}
		p.TCP = append(p.TCP, r)
	}
	for _, a := range http {
		r, err := policy.ParseHTTPRule(a)
		if err != nil {
			return nil, err
		}
		p.HTTP = append(p.HTTP, r)
	}
	for _, a := range ssh {
		r, err := policy.ParseSSHRule(a)
		if err != nil {
			return nil, err
		}
		p.SSH = append(p.SSH, r)
	}
	return p, nil
}

func parseHeaders(args []string) (plugins.Set, error) {
	var hs plugins.Headers
	for _, a := range args {
		h, err := plugins.ParseHeader(a)
		if err != nil {
			return nil, err
		}
		hs = append(hs, h)
	}
	if hs == nil {
		return nil, nil
	}
	return plugins.Set{hs}, nil
}

// environ is the sandbox's environment: nothing of brig's own but the terminal's type.
func environ(tty bool) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
	}
	if t := os.Getenv("TERM"); tty && t != "" {
		env = append(env, "TERM="+t)
	}
	return env
}

// protectedPaths are the host's files that brig reads, runs or writes, and the processes' own, with their environment: a mount must give the sandbox none.
// Its credentials on SSH servers are among them if it uses any.
func protectedPaths(args RunArgs, usesSSH bool, sockets gateway.Sockets) ([]string, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	images, err := image.DefaultDir()
	if err != nil {
		return nil, err
	}
	configs, err := configDirs()
	if err != nil {
		return nil, err
	}
	// brig runs the credential helpers it names.
	docker := os.Getenv("DOCKER_CONFIG")
	if docker == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		docker = filepath.Join(home, ".docker")
	}
	// Podman's, which it uses without Docker's.
	config, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	podman := []string{filepath.Join(config, "containers"), os.Getenv("REGISTRY_AUTH_FILE")}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		podman = append(podman, filepath.Join(dir, "containers"))
	}
	base, err := workdir.Base()
	if err != nil {
		return nil, err
	}
	paths := append(configs, base, images, docker, "/proc", "/sys", exe, args.Runsc, args.Debug, args.Log, args.Rules, args.Decider, args.Vault, args.Grants)
	paths = append(paths, podman...)
	paths = append(paths, sudoerPaths(os.Getenv("SUDO_UID"))...)
	for _, spec := range args.Plugin {
		path, _, _ := plugins.SplitSpec(spec)
		paths = append(paths, path)
	}
	for _, path := range sockets {
		paths = append(paths, path)
	}
	paths = append(paths, args.Actions...)
	if usesSSH {
		paths = append(paths, args.SSHAgent)
		paths = append(paths, args.SSHKey...)
		paths = append(paths, args.SSHKnownHosts...)
	}
	return paths, nil
}

// sudoerPaths are brig's directories in the home of the user uid, who runs brig with sudo, but also without, even if they aren't there yet: a sandbox could make them.
// sudo doesn't say where the user's XDG variables have them.
func sudoerPaths(uid string) []string {
	u, err := user.LookupId(uid)
	if err != nil || os.Geteuid() != 0 || userns.Rootless() {
		return nil
	}
	var paths []string
	for _, dir := range []string{".config", ".local/share", ".local/state"} {
		paths = append(paths, filepath.Join(u.HomeDir, dir, "brig"))
	}
	return paths
}

// Default is what becomes of what no rule names.
type Default string

const (
	DefaultAllow Default = "allow"
	DefaultDeny  Default = "deny"
)

func (Default) Strings() []string { return []string{string(DefaultAllow), string(DefaultDeny)} }
