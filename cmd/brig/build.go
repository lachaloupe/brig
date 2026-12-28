package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lachaloupe/brig/internal/image"
	"github.com/lachaloupe/brig/internal/plugins"
	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/internal/sandbox"
	"github.com/lachaloupe/brig/internal/userns"
	"github.com/lachaloupe/brig/internal/workdir"
	"github.com/lachaloupe/cli"
)

type BuildArgs struct {
	// Name of the image, for brig run --image NAME.
	//cli:arg
	//cli:required
	Name string

	// Directory that COPY and ADD take files from, with the Dockerfile: by default the recipe of NAME, ~/.config/brig/images/NAME or /etc/brig/images/NAME.
	//cli:arg
	Context string

	// The Dockerfile, by default CONTEXT/Dockerfile.
	//cli:alias=f
	File string

	// Build arguments: NAME=VALUE, or NAME for the value of brig's variable.
	BuildArg []string

	// Stage to build, by default the last one.
	Target string

	// Pull the base images again.
	Pull bool

	// Do every step again, whatever layers brig has.
	NoCache bool

	// What becomes of what the RUN steps do on the network that no rule names, as brig run's --default.
	//cli:enum
	//cli:default=allow
	Default Default

	// Connections the RUN steps may open, as brig run's --allow-tcp.
	AllowTCP []string

	// HTTP requests the RUN steps may make, as brig run's --allow-http.
	AllowHTTP []string

	// Headers brig sets on the RUN steps' requests to a host, as brig run's --header, such as a private registry's credential, which no layer gets.
	Header []string

	// gVisor's runsc.
	//cli:path=exec
	//cli:default=/usr/local/bin/runsc
	Runsc string

	// File brig logs the RUN steps' activity to, instead of stderr, as brig run's --log.
	Log string

	// Format of the log: text or json (one object per line).
	//cli:enum
	//cli:default=text
	LogFormat LogFormat

	// Directory for runsc's debug logs.
	//cli:path=dir
	Debug string
}

// RunBuild builds an image from a Dockerfile, whose RUN steps run in sandboxes, on a network that leads only to brig.
func RunBuild(ctx context.Context, args BuildArgs) (err error) {
	if err := userns.Enter(); err != nil {
		return err
	}
	rules, err := parseRules(args.Default, args.AllowTCP, args.AllowHTTP, nil)
	if err != nil {
		return err
	}
	headers, err := parseHeaders(args.Header)
	if err != nil {
		return err
	}
	dir := args.Context
	if dir == "" {
		if dir, err = findRecipe(args.Name); err != nil {
			return err
		}
		if dir == "" {
			return fmt.Errorf("no recipe for %s: want a directory with a Dockerfile", args.Name)
		}
	}
	buildArgs := map[string]string{}
	for _, a := range args.BuildArg {
		name, value, ok := strings.Cut(a, "=")
		if !ok {
			if value, ok = os.LookupEnv(name); !ok {
				return fmt.Errorf("build argument %s: no such variable", name)
			}
		}
		buildArgs[name] = value
	}

	log, closeLog, err := openLog(ctx, args.Log, args.LogFormat)
	if err != nil {
		return err
	}
	defer closeLog()
	images, err := openImages(false)
	if err != nil {
		return err
	}
	defer images.Close()
	work, err := workdir.New()
	if err != nil {
		return err
	}
	defer func() {
		if cerr := work.Close(); err == nil {
			err = cerr
		}
	}()
	r := stepRunner{Rules: rules, Plugins: headers, Runsc: args.Runsc, Debug: args.Debug, Work: work.Path, Log: log, Out: cli.Stderr(ctx)}
	img, err := images.Build(ctx, image.Build{
		Name:       args.Name,
		Context:    dir,
		Dockerfile: args.File,
		Args:       buildArgs,
		Target:     args.Target,
		Pull:       args.Pull,
		NoCache:    args.NoCache,
		Run:        r.run,
		Work:       work.Path,
		Progress:   r.Out,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cli.Stdout(ctx), "%s %s\n", img.Name, img.Digest)
	return err
}

// stepRunner runs the RUN steps of builds.
type stepRunner struct {
	Rules   *policy.Policy
	Plugins plugins.Set
	Runsc   string
	Debug   string
	Work    string
	Log     *slog.Logger
	Out     io.Writer
}

func (r stepRunner) run(ctx context.Context, step image.Step) error {
	env, err := sandbox.SetEnv(step.Env, trustEnv(image.BuildTrustPath))
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(r.Work, "step-")
	if err != nil {
		return err
	}
	defer workdir.Remove(work)
	c := sandbox.Config{
		Runsc:    r.Runsc,
		Work:     work,
		Rootfs:   step.Rootfs,
		Writable: true,
		UID:      step.UID,
		GID:      step.GID,
		Args:     step.Args,
		Env:      env,
		Dir:      step.Dir,
		Hostname: "brig",
		ID:       sandbox.NewID(),
		Debug:    r.Debug,
		Stdin:    strings.NewReader(""),
		Stdout:   r.Out,
		Stderr:   r.Out,
	}
	log := r.Log.With("sandbox", c.ID)
	closeNetwork, err := network(&c, netConfig{Decider: policy.NewSession(r.Rules, c.ID), Log: log, Plugins: r.Plugins, Build: true})
	if err != nil {
		return err
	}
	defer closeNetwork()

	log.Info("build step", "step", step.Text, "uid", step.UID, "gid", step.GID)
	start := time.Now()
	err = sandbox.Run(ctx, c)
	log.Info("build step end", "status", sandbox.Status(err), "duration", time.Since(start).Round(time.Millisecond), "error", err)
	return err
}

// hostConfig is the host's directory of configDirs.
const hostConfig = "/etc/brig"

// configDirs are where the operator's files for brig are: the user's, then the host's.
func configDirs() ([]string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	return []string{filepath.Join(dir, "brig"), hostConfig}, nil
}

// notHere says that err, of the profile at path in one of configDirs, is that brig has none there.
// Without root, brig may not be let in the host's directory: it says so on w, once, and goes on.
// A profile that is there, but that it can't read, is an error: what it names must not run without its rules.
func notHere(err error, path string, w io.Writer) bool {
	if _, lerr := os.Lstat(path); errors.Is(lerr, fs.ErrPermission) && strings.HasPrefix(path, hostConfig+"/") {
		sayUnreadable.Do(func() { fmt.Fprintf(w, "brig: it goes on without the host's configuration: %v\n", err) })
		return true
	}
	return errors.Is(err, fs.ErrNotExist)
}

var sayUnreadable sync.Once

// findRecipe is the directory of name's recipe, in images/ in the first of configDirs that has it, or empty if none does.
func findRecipe(name string) (string, error) {
	if !image.IsName(name) {
		return "", nil
	}
	dirs, err := configDirs()
	if err != nil {
		return "", err
	}
	for _, dir := range dirs {
		dir = filepath.Join(dir, "images", name)
		if _, err := os.Stat(filepath.Join(dir, "Dockerfile")); err == nil {
			return dir, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	return "", nil
}

// resolveImage is the image name, for brig run: its recipe's, built again as far as it changed, with r; or one brig built; or a registry's.
func resolveImage(ctx context.Context, images *image.Store, name string, r stepRunner) (*image.Image, error) {
	dir, err := findRecipe(name)
	if pe, ok := errors.AsType[*fs.PathError](err); ok && errors.Is(err, fs.ErrPermission) && strings.HasPrefix(pe.Path, hostConfig+"/") {
		if img, berr := images.Built(name); berr != nil || img != nil {
			fmt.Fprintf(r.Out, "brig: image %s: the one you built, as the host's recipe, if any, can't be read: %v\n", name, err)
			return img, berr
		}
		// Not a registry's instead, which anyone may have made.
		return nil, fmt.Errorf("image %s: the host may have a recipe for it: %w: name a registry's in full, such as docker.io/library/%s", name, err, name)
	}
	if err != nil {
		return nil, err
	}
	if dir != "" {
		return images.Build(ctx, image.Build{Name: name, Context: dir, Run: r.run, Work: r.Work, Progress: r.Out, Quiet: true})
	}
	if img, err := images.Built(name); err != nil || img != nil {
		return img, err
	}
	return images.Get(ctx, name, r.Out)
}
