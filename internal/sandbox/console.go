package sandbox

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// console receives the master end of the sandbox's terminal from runsc, on a Unix socket.
type console struct {
	path string
	dir  *os.File
	ln   *net.UnixListener
}

// listenConsole makes the socket in dir, and names it by brig's descriptor of dir: a socket's path can't be long, and dir's may be.
func listenConsole(dir string) (*console, error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/proc/%d/fd/%d/console.sock", os.Getpid(), d.Fd())
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		d.Close()
		return nil, err
	}
	return &console{path: path, dir: d, ln: ln}, nil
}

func (c *console) Close() error {
	return errors.Join(c.ln.Close(), c.dir.Close())
}

// receive waits for runsc to send the terminal's master.
func (c *console) receive() (*os.File, error) {
	conn, err := c.ln.AcceptUnix()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := conn.ReadMsgUnix(make([]byte, 64), oob)
	if err != nil {
		return nil, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	if len(msgs) != 1 {
		return nil, errors.New("console: no terminal received")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil {
		return nil, err
	}
	if len(fds) != 1 {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return nil, fmt.Errorf("console: %d descriptors received", len(fds))
	}
	return os.NewFile(uintptr(fds[0]), "console"), nil
}

// attach connects the caller's terminal, tty, to the sandbox's, master, until master is closed: it puts tty in raw mode, copies between the two, and passes on tty's size as it changes.
// The returned function restores tty.
func attach(tty *os.File, in io.Reader, out io.Writer, master *os.File) (func(), error) {
	state, err := term.MakeRaw(int(tty.Fd()))
	if err != nil {
		return nil, err
	}

	resize := func() {
		if ws, err := unix.IoctlGetWinsize(int(tty.Fd()), unix.TIOCGWINSZ); err == nil {
			unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, ws)
		}
	}
	resize()
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		for range winch {
			resize()
		}
	}()

	go io.Copy(master, in)
	done := make(chan struct{})
	go func() {
		io.Copy(out, master)
		// Once nothing reads out, the command must not wait for it.
		io.Copy(io.Discard, master)
		close(done)
	}()

	return func() {
		signal.Stop(winch)
		close(winch)
		<-done
		term.Restore(int(tty.Fd()), state)
	}, nil
}
