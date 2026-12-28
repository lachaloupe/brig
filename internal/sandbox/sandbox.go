// Package sandbox runs a command in a gVisor sandbox: it writes an OCI bundle and runs runsc on it.
//
// The sandbox's network is loopback only, unless it is given a network namespace.
// Its root filesystem is a directory on the host, mounted read-only under an in-memory layer: the sandbox can change any file, and its changes are gone when it ends.
// The command runs as the sandbox's root, which is root only in gVisor's kernel, not the host's.
package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/lachaloupe/brig/internal/workdir"
)

// Config says what a sandbox runs, and with what.
type Config struct {
	// Runsc is the path of gVisor's runsc.
	Runsc string
	// Work is the directory, which no sandbox reaches, where Run keeps the sandbox's bundle while it runs.
	Work string
	// Rootfs is the directory mounted as the sandbox's /.
	Rootfs string
	// Writable has the sandbox's changes go to Rootfs, for a build's step, and not to memory.
	Writable bool
	// UID and GID are who runs the command.
	UID, GID int
	// Args is the command and its arguments.
	Args []string
	// Env is the command's environment, as KEY=value.
	Env []string
	// Dir is the command's working directory in the sandbox.
	Dir string
	// Hostname is the sandbox's host name.
	Hostname string
	// ID is the sandbox's ID, a NewID.
	ID string
	// TTY, if set, is the caller's terminal: the command runs on a terminal of the sandbox's, connected to it, and Stdin and Stdout are copied to and from it.
	// Stderr then only has runsc's own errors.
	TTY *os.File
	// NetNS, if set, is the path of a network namespace whose interfaces become the sandbox's, in gVisor's own network stack.
	NetNS string
	// Mounts are mounted in the sandbox, after its own.
	Mounts []Mount
	// Debug, if set, is a directory for runsc's debug logs.
	Debug string

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Mount is a file or a directory of the host's in the sandbox.
type Mount struct {
	// Source is its path on the host, and Target in the sandbox.
	Source, Target string
	ReadOnly       bool
}

// ExitError is the command's exit status, when it isn't 0.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

var envRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// SetEnv is env with vars, NAME=VALUE, set: each replaces the variable of its name.
func SetEnv(env, vars []string) ([]string, error) {
	env = slices.Clone(env)
	for _, v := range vars {
		name := envRE.FindString(v)
		if name == "" {
			return nil, fmt.Errorf("env %q: want NAME=VALUE", v)
		}
		env = append(slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, name) }), v)
	}
	return env, nil
}

// Status is the exit status of a command whose Run returned err, or -1 if it didn't run, or was killed.
func Status(err error) int {
	if err == nil {
		return 0
	}
	if exit, ok := errors.AsType[*ExitError](err); ok {
		return exit.Code
	}
	return -1
}

// NewID is a new sandbox ID.
func NewID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return "brig-" + hex.EncodeToString(b)
}

// killDelay is how long runsc has to end the sandbox once Run's context ends, before it is killed.
const killDelay = 10 * time.Second

// Run runs c.Args in a new sandbox and waits for it to end.
// It returns an *ExitError if the command fails.
func Run(ctx context.Context, c Config) (err error) {
	if len(c.Args) == 0 {
		return errors.New("no command")
	}
	rootfs, err := filepath.Abs(c.Rootfs)
	if err != nil {
		return err
	}

	if c.Writable {
		// runsc mounts it from the host, where a link would lead out of rootfs.
		if fi, err := os.Lstat(filepath.Join(rootfs, "tmp")); err != nil {
			return err
		} else if !fi.IsDir() {
			return errors.New("the image's /tmp isn't a directory")
		}
	}

	bundle, err := os.MkdirTemp(c.Work, "bundle-")
	if err != nil {
		return err
	}
	defer func() {
		// Not over the command's own status.
		if rerr := workdir.Remove(bundle); err == nil && rerr != nil {
			err = rerr
		}
	}()
	config, err := json.Marshal(spec(c, rootfs))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), config, 0o600); err != nil {
		return err
	}
	// runsc keeps its state about the sandbox here; nothing else uses it.
	state := filepath.Join(bundle, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		return err
	}

	network := "none"
	if c.NetNS != "" {
		network = "sandbox"
	}
	overlay := "root:memory"
	if c.Writable {
		overlay = "none"
	}
	args := []string{
		"--root", state,
		"--network", network,
		"--overlay2", overlay,
		// The sandbox gets no cgroup of its own.
		"--ignore-cgroups",
	}
	if c.Debug != "" {
		args = append(args, "--debug", "--debug-log", filepath.Join(c.Debug, "%COMMAND%.log"))
	}
	args = append(args, "run", "--bundle", bundle)

	var cons *console
	if c.TTY != nil {
		// runsc crashes at the sandbox's start when it uses the caller's terminal: brig takes the terminal's master from it, and copies it.
		if cons, err = listenConsole(filepath.Join(bundle, "console.sock")); err != nil {
			return err
		}
		defer cons.Close()
		args = append(args, "--console-socket", cons.path)
	}

	cmd := exec.CommandContext(ctx, c.Runsc, append(args, c.ID)...)
	var relays []*relay
	viaPipe := func(w io.Writer) (io.Writer, error) {
		if !copied(w) {
			return w, nil
		}
		r, err := newRelay(w, killDelay)
		if err != nil {
			return nil, err
		}
		relays = append(relays, r)
		return r.in, nil
	}
	defer func() {
		for _, r := range relays {
			r.in.Close()
		}
	}()
	if cmd.Stderr, err = viaPipe(c.Stderr); err != nil {
		return err
	}
	if cons == nil {
		cmd.Stdin = readerViaPipe(c.Stdin)
		if cmd.Stdout, err = viaPipe(c.Stdout); err != nil {
			return err
		}
		if sameFile(c.Stdout, c.Stderr) {
			// One pipe, as with 2>&1, so that what the command writes stays in order.
			cmd.Stderr = cmd.Stdout
		}
	}
	// runsc ends the sandbox, its child, when it is interrupted, and dies with brig: with the thread that starts it, which is thus brig's as long as it runs.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = killDelay
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("runsc: %w", err)
	}
	if cons != nil {
		err = waitConsole(cmd, cons, c)
	} else {
		err = cmd.Wait()
	}
	for _, r := range relays {
		if rerr := r.finish(ctx); err == nil {
			err = rerr
		}
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() > 0 && ctx.Err() == nil {
		return &ExitError{Code: exit.ExitCode()}
	}
	if err != nil {
		return fmt.Errorf("runsc: %w", err)
	}
	return nil
}

// waitConsole connects c.TTY to the terminal runsc sends on cons, and waits for cmd to end.
func waitConsole(cmd *exec.Cmd, cons *console, c Config) error {
	// runsc sends the terminal before it starts the command, or fails without sending it: closing cons then ends receive.
	received := make(chan *os.File, 1)
	go func() {
		master, _ := cons.receive()
		received <- master
	}()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	select {
	case master := <-received:
		if master == nil {
			cmd.Cancel()
			return errors.Join(errors.New("no terminal from it"), <-exited)
		}
		defer master.Close()
		detach, err := attach(c.TTY, c.Stdin, c.Stdout, master)
		if err != nil {
			cmd.Cancel()
			return errors.Join(err, <-exited)
		}
		err = <-exited
		detach()
		return err
	case err := <-exited:
		cons.Close()
		if master := <-received; master != nil {
			master.Close()
		}
		return err
	}
}
