package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/lachaloupe/brig/api/decide"
	"github.com/lachaloupe/brig/api/plugin"
)

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

var (
	a = strings.Repeat("a", 40)
	b = strings.Repeat("b", 40)
	z = strings.Repeat("0", 40)
	// commands are a push's: a branch updated, one created, and a tag deleted.
	commands = pkt("shallow "+a) + pkt(a+" "+b+" refs/heads/main\x00report-status push-options\n") + pkt(z+" "+b+" refs/heads/new\n") + pkt(a+" "+z+" refs/tags/old") + "0000"
	pushed   = updates{
		Updates: []update{
			{Ref: "refs/heads/main", Old: a, New: b},
			{Ref: "refs/heads/new", Old: z, New: b, Create: true},
			{Ref: "refs/tags/old", Old: a, New: z, Delete: true},
		},
		Capabilities: []string{"report-status", "push-options"},
	}
	nothing = updates{Updates: []update{}, Capabilities: []string{}}
)

func TestPush(t *testing.T) {
	for n := range len(commands) {
		if told, err := classifyPush("r", []byte(commands[:n]), false); err != nil || !told.More {
			t.Fatalf("the first %d bytes: %+v, %v", n, told, err)
		}
		if told, err := classifyPush("r", []byte(commands[:n]), true); (err == nil) != (n == 0) {
			t.Errorf("only %d bytes: %+v, %v", n, told, err)
		}
	}
	for in, want := range map[string]updates{commands: pushed, commands + "PACK": pushed, "0000": nothing} {
		if told, err := classifyPush("r", []byte(in), false); err != nil || told.More || told.Action != "push" || told.Resource != "r" || !reflect.DeepEqual(told.Data, want) {
			t.Errorf("%.10s: %+v, %v", in, told, err)
		}
	}

	// A server might take these for another push, or another ref.
	good := a + " " + b + " refs/heads/agent/x"
	for name, in := range map[string]string{
		"signed":                  pkt("push-cert\x00report-status\n"),
		"no length":               "x000",
		"a delimiter":             "0001",
		"an empty line":           "0004",
		"no ref":                  pkt(a + " " + b + " "),
		"not under refs":          pkt(a + " " + b + " HEAD"),
		"two spaces":              pkt(a + " " + b + "  refs/heads/main"),
		"a space in the ref":      pkt(good + " refs/heads/main"),
		"a newline in the ref":    pkt(good + "\n\n"),
		"dots":                    pkt(good + "/../../main"),
		"an empty part":           pkt(good + "//y"),
		"a short id":              pkt("aa " + b + " refs/heads/x"),
		"upper case":              pkt(strings.ToUpper(a) + " " + b + " refs/heads/x"),
		"a NUL in another's line": pkt(good) + pkt(good+"\x00refs/heads/main"),
		"bad UTF-8":               pkt(good + "\xff"),
		"a bad shallow":           pkt("shallow x"),
	} {
		if told, err := classifyPush("r", []byte(in+"0000"), false); err == nil {
			t.Errorf("%s: %+v", name, told)
		}
	}
}

func zip(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func TestClassify(t *testing.T) {
	request := func(method, url string, encoding ...string) plugin.Classify {
		return plugin.Classify{HTTP: &plugin.Request{Method: method, URL: "https://h" + url, Header: http.Header{"Content-Encoding": encoding}}}
	}
	exec := func(argv ...string) plugin.Classify {
		return plugin.Classify{SSH: &decide.SSHOp{Request: decide.SSHExec, Argv: argv}}
	}
	for _, c := range []struct {
		c    plugin.Classify
		body string
		want *plugin.Classification
	}{
		{request("GET", "/o/r.git/info/refs?service=git-upload-pack"), "", &plugin.Classification{Action: "fetch", Resource: "/o/r.git"}},
		{request("GET", "/o/r.git/info/refs?service=git-receive-pack"), "", &plugin.Classification{Action: "receive-pack", Resource: "/o/r.git"}},
		{request("GET", "/o/r.git/info/refs"), "", nil},
		{request("POST", "/o/r.git/git-upload-pack"), "", &plugin.Classification{Action: "fetch", Resource: "/o/r.git"}},
		{request("POST", "/o/r.git/git-receive-pack"), commands, &plugin.Classification{Action: "push", Resource: "/o/r.git", Data: pushed}},
		{request("POST", "/o/r.git/git-receive-pack", "gzip"), zip(commands), &plugin.Classification{Action: "push", Resource: "/o/r.git", Data: pushed}},
		{request("POST", "/o/r.git/git-receive-pack", "gzip"), zip(commands)[:20], &plugin.Classification{Action: "push", Resource: "/o/r.git", Data: nothing, More: true}},
		{request("PUT", "/o/r.git/git-receive-pack"), "", nil},
		{request("POST", "/o/r.git"), "", nil},

		{exec("git-upload-pack", "r"), "", &plugin.Classification{Action: "fetch", Resource: "r"}},
		{exec("git-receive-pack", "r"), "", &plugin.Classification{Action: "receive-pack", Resource: "r", More: true}},
		{exec("git", "receive-pack", "r"), commands, &plugin.Classification{Action: "push", Resource: "r", Data: pushed}},
		{exec("git-upload-pack", "/srv/r/"), "", &plugin.Classification{Action: "fetch", Resource: "/srv/r/"}},
		{request("GET", "/info/refs?service=git-upload-pack"), "", &plugin.Classification{Action: "fetch"}},
		{exec("git-receive-pack", "--advertise-refs"), "", nil},
		{exec("git", "push", "r"), "", nil},
		{exec("ls"), "", nil},
		{plugin.Classify{SSH: &decide.SSHOp{Request: decide.SSHShell}}, "", nil},
	} {
		c.c.Body = []byte(c.body)
		if told, err := (git{}).Classify(t.Context(), &c.c); err != nil || !reflect.DeepEqual(told, c.want) {
			t.Errorf("%+v %+v: %+v, %v", c.c.HTTP, c.c.SSH, told, err)
		}
	}
	for _, c := range []plugin.Classify{
		request("GET", "/r/info/refs?service=git-upload-pack&service=git-receive-pack"),
		request("GET", "/r/info/refs?x;service=git-receive-pack"),
		request("GET", "/o//r/info/refs?service=git-upload-pack"),
		request("POST", "/o//r/git-upload-pack"),
		request("POST", "/o//r/git-receive-pack"),
		exec("git-upload-pack", "o/../p/r"),
		exec("git", "receive-pack", "o/./r"),
		exec("git-upload-pack", ".."),
		exec("git-upload-pack", "../r"),
		request("POST", "/r/git-receive-pack", "x-gzip"),
		request("POST", "/r/git-receive-pack", "gzip", "gzip"),
	} {
		if told, err := (git{}).Classify(t.Context(), &c); err == nil {
			t.Errorf("%+v %+v: %+v", c.HTTP, c.SSH, told)
		}
	}
	for name, body := range map[string]string{"two members": zip("") + zip(commands), "an empty one": zip(""), "none": "x"} {
		c := request("POST", "/r/git-receive-pack", "gzip")
		c.Body, c.EOF = []byte(body), true
		if told, err := (git{}).Classify(t.Context(), &c); err == nil {
			t.Errorf("%s: %+v", name, told)
		}
	}
	if _, err := (git{}).Sign(t.Context(), nil); err == nil {
		t.Error("it signs")
	}
}
