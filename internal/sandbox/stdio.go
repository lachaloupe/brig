package sandbox

import (
	"io"
	"os"
)

// A regular file goes through a pipe, which brig copies: gVisor reads and writes a regular file at offsets of its own, from its start, so that with `brig run > file` the sandbox would overwrite what is already there.
// Other files, such as terminals and pipes, are the sandbox's as they are.

func writerViaPipe(w io.Writer) io.Writer {
	if regular(w) {
		return struct{ io.Writer }{w}
	}
	return w
}

func readerViaPipe(r io.Reader) io.Reader {
	if regular(r) {
		return struct{ io.Reader }{r}
	}
	return r
}

// sameFile says a and b are the same regular file.
func sameFile(a, b any) bool {
	if !regular(a) || !regular(b) {
		return false
	}
	sa, err1 := a.(*os.File).Stat()
	sb, err2 := b.(*os.File).Stat()
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func regular(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode().IsRegular()
}
