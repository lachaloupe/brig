package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// fakeEnv has the test's executable stand in for runsc, and says what it does.
const fakeEnv = "BRIG_TEST_RUNSC"

func TestMain(m *testing.M) {
	if do := os.Getenv(fakeEnv); do != "" {
		os.Exit(fakeRunsc(do, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func flagValue(args []string, name string) string {
	if i := slices.Index(args, name); i >= 0 {
		return args[i+1]
	}
	return ""
}

func fakeRunsc(do string, args []string) int {
	switch do {
	case "args":
		b, err := os.ReadFile(filepath.Join(flagValue(args, "--bundle"), "config.json"))
		if err != nil {
			fmt.Println(err)
			return 1
		}
		json.NewEncoder(os.Stdout).Encode(args)
		os.Stdout.Write(b)
	case "copy":
		io.Copy(os.Stdout, os.Stdin)
		fmt.Fprintln(os.Stderr, "copied")
	case "nonblock":
		if unix.SetNonblock(1, true) != nil || unix.SetNonblock(2, true) != nil {
			return 1
		}
		fmt.Println("said")
	case "fail":
		return 3
	case "sleep":
		fmt.Println("started")
		time.Sleep(time.Minute)
	case "terminal", "terminals":
		master, slave, err := openPTY()
		if err != nil {
			return 1
		}
		fds := []int{int(master.Fd())}
		if do == "terminals" {
			fds = append(fds, int(slave.Fd()))
		}
		if err := sendFDs(flagValue(args, "--console-socket"), fds...); err != nil {
			return 1
		}
		if do == "terminals" {
			time.Sleep(time.Minute)
		}
		line := make([]byte, 64)
		n, _ := slave.Read(line)
		ws, _ := unix.IoctlGetWinsize(int(slave.Fd()), unix.TIOCGWINSZ)
		fmt.Fprintf(slave, "read %s size %dx%d.", strings.TrimSpace(string(line[:n])), ws.Row, ws.Col)
		return 4
	}
	return 0
}

func sendFDs(socket string, fds ...int) error {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, _, err = conn.WriteMsgUnix([]byte("tty"), unix.UnixRights(fds...), nil)
	return err
}

func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		return nil, nil, err
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	return master, slave, err
}

// config is a sandbox's, whose runsc is a fake that does do.
func config(t *testing.T, do string) Config {
	t.Helper()
	t.Setenv(fakeEnv, do)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return Config{Runsc: exe, Work: t.TempDir(), Rootfs: "/rootfs", Args: []string{"sh"}, Dir: "/", Hostname: "brig", ID: NewID()}
}

func checkRemoved(t *testing.T, c Config) {
	t.Helper()
	if left, err := os.ReadDir(c.Work); err != nil || len(left) > 0 {
		t.Errorf("left: %v, %v", left, err)
	}
}

func TestRun(t *testing.T) {
	c := config(t, "args")
	c.Env = []string{"A=b"}
	c.Mounts = []Mount{{Source: "/a", Target: "/b"}, {Source: "/c", Target: "/d", ReadOnly: true}}
	c.Debug = "/debug"
	var out bytes.Buffer
	c.Stdout = &out
	if err := Run(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	checkRemoved(t, c)

	dec := json.NewDecoder(&out)
	var args []string
	var s specs.Spec
	if err := errors.Join(dec.Decode(&args), dec.Decode(&s)); err != nil {
		t.Fatal(err)
	}
	for flag, want := range map[string]string{"--network": "none", "--overlay2": "root:memory", "--debug-log": "/debug/%COMMAND%.log"} {
		if got := flagValue(args, flag); got != want {
			t.Errorf("%s %q, want %q", flag, got, want)
		}
	}
	if args[len(args)-1] != c.ID {
		t.Errorf("ID %q, want %q", args[len(args)-1], c.ID)
	}
	if s.Root.Path != "/rootfs" || s.Process.Cwd != "/" || s.Process.Terminal || s.Hostname != "brig" || !slices.Equal(s.Process.Env, c.Env) {
		t.Errorf("spec: %+v, %+v", s.Root, s.Process)
	}
	if !slices.Contains(s.Linux.Namespaces, specs.LinuxNamespace{Type: specs.NetworkNamespace}) {
		t.Error("no network namespace of its own")
	}
	var binds []string
	for _, m := range s.Mounts {
		if m.Type == "bind" {
			binds = append(binds, m.Source+":"+m.Destination+":"+strings.Join(m.Options, ","))
		}
	}
	if want := []string{"/a:/b:rbind,rw", "/c:/d:rbind,ro"}; !slices.Equal(binds, want) {
		t.Errorf("bind mounts %q, want %q", binds, want)
	}
}

func TestSpecNetNS(t *testing.T) {
	s := spec(Config{NetNS: "/net"}, "/rootfs")
	if !slices.Contains(s.Linux.Namespaces, specs.LinuxNamespace{Type: specs.NetworkNamespace, Path: "/net"}) {
		t.Errorf("namespaces: %+v", s.Linux.Namespaces)
	}
}

func TestRunFails(t *testing.T) {
	c := config(t, "fail")
	err := Run(t.Context(), c)
	if exit, ok := errors.AsType[*ExitError](err); !ok || exit.Code != 3 || err.Error() != "exit status 3" {
		t.Errorf("got %v, want exit status 3", err)
	}
	checkRemoved(t, c)

	c.Args = nil
	if err := Run(t.Context(), c); err == nil {
		t.Error("no command: it ran")
	}
	c = config(t, "fail")
	c.Runsc = "/no/such/runsc"
	if err := Run(t.Context(), c); err == nil {
		t.Error("no runsc: it ran")
	}
	checkRemoved(t, c)
}

func TestRunCancel(t *testing.T) {
	c := config(t, "sleep")
	ctx, cancel := context.WithCancel(t.Context())
	r, w := io.Pipe()
	c.Stdout = w
	go func() {
		r.Read(make([]byte, 1))
		cancel()
		io.Copy(io.Discard, r)
	}()
	err := Run(ctx, c)
	if _, exited := errors.AsType[*ExitError](err); err == nil || exited {
		t.Errorf("got %v, want an error other than the command's", err)
	}
	checkRemoved(t, c)
}

// Files are read from where they are, and written after what is there, in order.
func TestRunFiles(t *testing.T) {
	c := config(t, "copy")
	dir := t.TempDir()
	in, err := os.Create(filepath.Join(dir, "in"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	in.WriteString("first second")
	in.Seek(6, io.SeekStart)
	out, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	out.WriteString("before ")
	c.Stdin, c.Stdout, c.Stderr = in, out, out
	if err := Run(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out.Name())
	if want := "before secondcopied\n"; err != nil || string(b) != want {
		t.Errorf("got %q, %v, want %q", b, err, want)
	}
}

func TestSameFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	a, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if !sameFile(a, b) || sameFile(a, null) || sameFile(null, null) || sameFile(a, &bytes.Buffer{}) {
		t.Error("sameFile")
	}
}

func TestRunTerminal(t *testing.T) {
	c := config(t, "terminal")
	master, slave, err := openPTY()
	if err != nil {
		t.Skip(err)
	}
	defer master.Close()
	defer slave.Close()
	unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 12, Col: 34})
	before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c.TTY, c.Stdin, c.Stdout = slave, strings.NewReader("hi\n"), &out
	err = Run(t.Context(), c)
	if exit, ok := errors.AsType[*ExitError](err); !ok || exit.Code != 4 {
		t.Errorf("got %v, want exit status 4", err)
	}
	if want := "read hi size 12x34."; !strings.Contains(out.String(), want) {
		t.Errorf("got %q, want %q", out.String(), want)
	}
	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil || *after != *before {
		t.Errorf("the terminal isn't as it was: %v", err)
	}
	checkRemoved(t, c)
}

// What runsc does to its output's file, it doesn't do to the caller's terminal, such as when an image is built before the sandbox runs.
func TestRunOutputTerminal(t *testing.T) {
	c := config(t, "nonblock")
	master, slave, err := openPTY()
	if err != nil {
		t.Skip(err)
	}
	defer master.Close()
	defer slave.Close()
	fd := slave.Fd()
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(""), slave, slave
	if err := Run(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0); err != nil || flags&unix.O_NONBLOCK != 0 {
		t.Errorf("the terminal is non-blocking: %#o, %v", flags, err)
	}
	b := make([]byte, 64)
	if n, err := master.Read(b); err != nil || !strings.Contains(string(b[:n]), "said") {
		t.Errorf("got %q, %v", b[:n], err)
	}
}

// runsc that ends without sending a terminal, or that sends anything else, fails the run, which doesn't wait for it.
func TestRunNoTerminal(t *testing.T) {
	_, slave, err := openPTY()
	if err != nil {
		t.Skip(err)
	}
	defer slave.Close()
	for _, do := range []string{"fail", "terminals"} {
		c := config(t, do)
		c.TTY, c.Stdin, c.Stdout = slave, strings.NewReader(""), io.Discard
		if err := Run(t.Context(), c); err == nil {
			t.Errorf("%s: it ran", do)
		}
		checkRemoved(t, c)
	}
}

func TestSetEnv(t *testing.T) {
	env, err := SetEnv([]string{"PATH=/bin", "HOME=/root", "HOMEDIR=x"}, []string{"HOME=/work", "KEY=a=b", "EMPTY="})
	if want := []string{"PATH=/bin", "HOMEDIR=x", "HOME=/work", "KEY=a=b", "EMPTY="}; err != nil || !slices.Equal(env, want) {
		t.Errorf("got %q, %v, want %q", env, err, want)
	}
	for _, bad := range []string{"KEY", "=x", "1A=x", "A-B=x"} {
		if _, err := SetEnv(nil, []string{bad}); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestStatus(t *testing.T) {
	for want, err := range map[int]error{0: nil, 3: &ExitError{Code: 3}, -1: errors.New("killed")} {
		if got := Status(err); got != want {
			t.Errorf("Status(%v) = %d, want %d", err, got, want)
		}
	}
}

// slowWriter is a terminal that is paused until resume is closed.
type slowWriter struct {
	resume chan struct{}
	bytes.Buffer
}

func (w *slowWriter) Write(b []byte) (int, error) {
	<-w.resume
	return w.Buffer.Write(b)
}

func TestRelay(t *testing.T) {
	const delay = 20 * time.Millisecond
	start := func(w io.Writer) *relay {
		r, err := newRelay(w, delay)
		if err != nil {
			t.Fatal(err)
		}
		r.in.WriteString("said")
		return r
	}

	paused := &slowWriter{resume: make(chan struct{})}
	time.AfterFunc(10*delay, func() { close(paused.resume) })
	if err := start(paused).finish(t.Context()); err != nil || paused.String() != "said" {
		t.Errorf("paused: got %q, %v", paused.String(), err)
	}

	// One that is slow, and between two writes when the delay ends.
	r, err := newRelay(io.Discard, delay)
	if err != nil {
		t.Fatal(err)
	}
	other, err := unix.Dup(int(r.in.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for range 20 {
			unix.Write(other, []byte("x"))
			time.Sleep(delay / 4)
		}
		unix.Close(other)
	}()
	if err := r.finish(t.Context()); err != nil {
		t.Errorf("slow: got %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	stuck := &slowWriter{resume: make(chan struct{})}
	defer close(stuck.resume)
	r = start(stuck)
	time.AfterFunc(2*delay, cancel)
	if err := r.finish(ctx); err != exec.ErrWaitDelay {
		t.Errorf("interrupted: got %v", err)
	}

	// A process that outlives runsc has the pipe.
	r = start(io.Discard)
	fd, err := unix.Dup(int(r.in.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := r.finish(t.Context()); err != exec.ErrWaitDelay {
		t.Errorf("held: got %v", err)
	}

	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	if err := start(full).finish(t.Context()); !errors.Is(err, unix.ENOSPC) {
		t.Errorf("full: got %v", err)
	}
}
