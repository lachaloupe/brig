package gateway

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestSockets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := Sockets{}
	for _, arg := range []string{"Docker.internal=" + path, "db.internal:5432=/nonexistent"} {
		if err := s.Add(arg); err != nil {
			t.Fatal(err)
		}
	}
	if !s.Has("docker.internal", 80) || s.Has("docker.internal", 81) || !s.Has("db.internal", 5432) {
		t.Errorf("%v", s)
	}

	local := WithLocal(t.Context())
	conn, err := s.Dial(local, "tcp", "docker.internal:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if _, err := s.Dial(t.Context(), "tcp", "docker.internal:80"); err == nil || !strings.Contains(err.Error(), "local") {
		t.Errorf("without the decider's word: %v", err)
	}
	if _, err := s.Dial(local, "tcp", "docker.internal:81"); err == nil || !strings.Contains(err.Error(), "no socket") {
		t.Errorf("another port: %v", err)
	}
	if _, err := s.Dial(t.Context(), "tcp", "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "local address") {
		t.Errorf("another host: %v", err)
	}
	if err := s.Resolve(t.Context(), "db.internal"); err != nil {
		t.Error(err)
	}
	if err := s.Resolve(t.Context(), "nope.invalid"); err == nil {
		t.Error("resolved another name")
	}

	for _, arg := range []string{"", "a", "a=", "a=b", "=/a", "*.a=/a", "1.2.3.4=/a", "a:=/a", "a:0=/a", "a:65536=/a", "docker.internal:80=/a"} {
		if err := s.Add(arg); err == nil {
			t.Errorf("%q: no error", arg)
		}
	}
}
