// Package userns lets brig run as an ordinary user: in a user namespace where it is root, with the user's own rights outside.
package userns

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// stageEnv says how far brig is in its namespace.
const stageEnv = "_BRIG_USERNS"

const (
	// stageMap waits for its parent to map the namespace's users.
	stageMap = "map"
	// stageIn is root in the namespace.
	stageIn = "in"
)

// Rootless says that brig isn't the host's root, but that of a user namespace, its own or a container's: the kernel lets it do less.
var Rootless = sync.OnceValue(func() bool {
	b, err := os.ReadFile("/proc/self/uid_map")
	return err == nil && partial(string(b))
})

// partial says uidMap isn't the host's, which has every user.
func partial(uidMap string) bool {
	return !slices.Equal(strings.Fields(uidMap), []string{"0", "0", "4294967295"})
}

var entered bool

// The main thread, which never ends, has the main goroutine: its parent's death signal, which enter asks for, is the thread's.
func init() { runtime.LockOSThread() }

// Entered says that brig is in a namespace of its own, which Enter made: so are its mounts, which nothing else sees.
func Entered() bool { return entered }

// Enter returns at once if brig is root.
// Otherwise it runs brig again, with the same arguments, in a user namespace where it is root, and exits as that one does.
func Enter() error {
	stage, arg, _ := strings.Cut(os.Getenv(stageEnv), ":")
	switch stage {
	case stageIn:
		return enter(arg)
	case stageMap:
		return waitMap(arg)
	}
	if os.Geteuid() == 0 {
		return nil
	}
	code, err := run()
	if err != nil {
		return fmt.Errorf("run without root: %w", err)
	}
	os.Exit(code)
	return nil
}

// Stage goes on with a namespace that Enter started: main calls it first.
func Stage() error {
	if os.Getenv(stageEnv) == "" {
		return nil
	}
	return Enter()
}

// enter goes on as root in the namespace, whose parent is the process that started it.
func enter(parent string) error {
	os.Unsetenv(stageEnv)
	if os.Geteuid() != 0 {
		return errors.New("not root in the user namespace")
	}
	// The exec that made brig root dropped it.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGTERM), 0, 0, 0); err != nil {
		return os.NewSyscallError("prctl", err)
	}
	if strconv.Itoa(os.Getppid()) != parent {
		return errors.New("the brig that started it died")
	}
	label, _ := os.ReadFile("/proc/self/attr/current")
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := restricted(string(label), exe); err != nil {
		return err
	}
	entered = true
	return nil
}

// restricted is an error if label, brig's in AppArmor, is that of the programs that Ubuntu lets make a user namespace, but do nothing in it.
func restricted(label, exe string) error {
	if !strings.HasPrefix(label, "unprivileged_userns") {
		return nil
	}
	return fmt.Errorf("AppArmor keeps %s from using a user namespace: it needs a profile, as install.sh makes for the brig it installs (see docs/sandboxes.md)", exe)
}

// waitMap waits until the namespace has its users, which the descriptor ready says, then runs brig again, which the kernel then gives root's capabilities.
func waitMap(ready string) error {
	fd, err := strconv.Atoi(ready)
	if err != nil {
		return fmt.Errorf("%s: %w", stageEnv, err)
	}
	f := os.NewFile(uintptr(fd), "ready")
	if _, err := io.ReadFull(f, make([]byte, 1)); err != nil {
		return errors.New("the user namespace has no users")
	}
	f.Close()
	os.Setenv(stageEnv, stageIn+":"+strconv.Itoa(os.Getppid()))
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return os.NewSyscallError("exec", syscall.Exec(exe, os.Args, os.Environ()))
}

func run() (int, error) {
	u, err := user.Current()
	if err != nil {
		return 0, err
	}
	// newuidmap and newgidmap refuse another group than the user's own.
	if strconv.Itoa(os.Getgid()) != u.Gid {
		return 0, fmt.Errorf("its group is %d, and not %s's own, %s: run it out of newgrp or sg", os.Getgid(), u.Username, u.Gid)
	}
	uidMap, err := mapping("/etc/subuid", u, u.Uid)
	if err != nil {
		return 0, err
	}
	gidMap, err := mapping("/etc/subgid", u, u.Gid)
	if err != nil {
		return 0, err
	}

	newuidmap, err := systemTool("newuidmap")
	if err != nil {
		return 0, err
	}
	newgidmap, err := systemTool("newgidmap")
	if err != nil {
		return 0, err
	}

	r, w, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer w.Close()
	// Not /proc/self/exe, which AppArmor may refuse from another mount namespace.
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe)
	cmd.Args = os.Args
	cmd.Env = append(os.Environ(), stageEnv+"="+stageMap+":"+strconv.Itoa(int(r.Fd())))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// It keeps its number, which is none of the caller's descriptors: brig's arguments may name those, as /dev/fd/3.
	if _, err := unix.FcntlInt(r.Fd(), unix.F_SETFD, 0); err != nil {
		return 0, os.NewSyscallError("fcntl", err)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS, Pdeathsig: syscall.SIGKILL}

	// The one inside decides what becomes of the signals: it may get the terminal's twice, which it takes as once.
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	if !signal.Ignored(syscall.SIGHUP) {
		signal.Notify(signals, syscall.SIGHUP)
	}
	err = cmd.Start()
	r.Close()
	if err != nil {
		return 0, fmt.Errorf("user namespace: %w", err)
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	if err := errors.Join(setMap(newuidmap, pid, uidMap), setMap(newgidmap, pid, gidMap)); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return 0, err
	}
	if _, err := w.Write([]byte{0}); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return 0, err
	}
	go func() {
		for s := range signals {
			cmd.Process.Signal(s)
		}
	}()

	err = cmd.Wait()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	if _, ok := errors.AsType[*exec.ExitError](err); err != nil && !ok {
		return 0, err
	}
	return cmd.ProcessState.ExitCode(), nil
}

// systemTool is the path of the system's name, not of one that a sandbox may have left in a directory of $PATH.
func systemTool(name string) (string, error) {
	// NixOS has its setuid programs in the first.
	for _, dir := range []string{"/run/wrappers/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s isn't installed: it is in the package uidmap, or shadow-utils", name)
}

func setMap(tool, pid string, args []string) error {
	if out, err := exec.Command(tool, append([]string{pid}, args...)...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Chowned is err, of a change of owner to uid and gid, with what to do if the namespace doesn't have them.
func Chowned(err error, uid, gid int) error {
	if !Rootless() || !errors.Is(err, unix.EINVAL) {
		return err
	}
	return fmt.Errorf("owner %d:%d: more than the IDs that /etc/subuid and /etc/subgid give you: %w", uid, gid, err)
}

// mapping is newuidmap's or newgidmap's arguments: id is root in the namespace, and its other users are those that path gives u.
func mapping(path string, u *user.User, id string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	own, err := strconv.Atoi(id)
	if err != nil {
		return nil, err
	}
	ranges, err := subIDs(f, u, own)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	args, next := []string{"0", id, "1"}, 1
	for _, r := range ranges {
		args = append(args, strconv.Itoa(next), strconv.Itoa(r.start), strconv.Itoa(r.count))
		next += r.count
	}
	return args, nil
}

// idRange is count IDs of the host's from start.
type idRange struct{ start, count int }

// subIDs are the ranges that r, as /etc/subuid is, gives u, but for own, the user's own ID, and for a range that overlaps another: the kernel takes each ID once.
func subIDs(r io.Reader, u *user.User, own int) ([]idRange, error) {
	var ranges []idRange
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Split(strings.TrimSpace(s.Text()), ":")
		if len(f) != 3 || f[0] != u.Username && f[0] != u.Uid {
			continue
		}
		start, err1 := strconv.Atoi(f[1])
		count, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil || count <= 0 {
			continue
		}
		if !slices.ContainsFunc(ranges, func(o idRange) bool { return start < o.start+o.count && o.start < start+count }) {
			ranges = append(ranges, idRange{start, count})
		}
	}
	for i, r := range ranges {
		if r.start <= own && own < r.start+r.count {
			parts := []idRange{{r.start, own - r.start}, {own + 1, r.start + r.count - own - 1}}
			ranges = slices.Replace(ranges, i, i+1, slices.DeleteFunc(parts, func(p idRange) bool { return p.count == 0 })...)
			break
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("no IDs for %s: root gives some, 65536 that no other user has there, with usermod --add-subuids FIRST-LAST --add-subgids FIRST-LAST %s", u.Username, u.Username)
	}
	return ranges, nil
}
