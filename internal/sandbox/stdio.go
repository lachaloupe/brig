package sandbox

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync/atomic"
	"time"

	"golang.org/x/term"
)

// A regular file goes through a pipe, which brig copies: gVisor reads and writes a regular file at offsets of its own, from its start, so that with `brig run > file` the sandbox would overwrite what is already there.
// So does what goes to a terminal: gVisor would make it non-blocking, for brig too, whose reads of what is typed would then fail, or crash.
// Other files, such as pipes, are the sandbox's as they are.

// relay copies to a file what runsc writes on in, a pipe.
type relay struct {
	in, out *os.File
	to      io.Writer
	// delay is how long finish waits for what isn't about to end.
	delay   time.Duration
	writing atomic.Bool
	// written counts the writes.
	written atomic.Int64
	done    chan error
}

func newRelay(to io.Writer, delay time.Duration) (*relay, error) {
	out, in, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	r := &relay{in: in, out: out, to: to, delay: delay, done: make(chan error, 1)}
	go func() { r.done <- r.copy() }()
	return r, nil
}

func (r *relay) copy() error {
	defer r.out.Close()
	b := make([]byte, 32<<10)
	for {
		n, err := r.out.Read(b)
		if n > 0 {
			r.writing.Store(true)
			_, werr := r.to.Write(b[:n])
			r.written.Add(1)
			r.writing.Store(false)
			if werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// finish waits, once runsc ended, until all it wrote is copied, however long the file takes it, as a terminal that is paused, unless ctx ends.
// It doesn't wait for a process that still has the pipe.
func (r *relay) finish(ctx context.Context) error {
	r.in.Close()
	written := r.written.Load()
	for ended := ctx.Done(); ; {
		select {
		case err := <-r.done:
			return err
		case <-ended:
			// The delay starts again, for the last time.
			ended = nil
		case <-time.After(r.delay):
			before := written
			written = r.written.Load()
			if ended == nil && ctx.Done() != nil || !r.writing.Load() && written == before {
				r.out.Close()
				return exec.ErrWaitDelay
			}
		}
	}
}

func readerViaPipe(r io.Reader) io.Reader {
	if regular(r) {
		return struct{ io.Reader }{r}
	}
	return r
}

// sameFile says a and b are the same regular file or terminal.
func sameFile(a, b any) bool {
	if !copied(a) || !copied(b) {
		return false
	}
	sa, err1 := a.(*os.File).Stat()
	sb, err2 := b.(*os.File).Stat()
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// copied says that what is written to v goes through brig.
func copied(v any) bool {
	f, ok := v.(*os.File)
	return ok && (regular(f) || term.IsTerminal(int(f.Fd())))
}

func regular(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode().IsRegular()
}
