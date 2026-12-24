package main

import (
	"testing"

	"github.com/lachaloupe/brig/api/decide"
)

func TestOnce(t *testing.T) {
	o := &once{made: map[string]string{}}
	request := func(id, method, path string) (decide.Op, bool) {
		t.Helper()
		op := decide.Op{ID: id, Kind: decide.KindHTTP, Host: "a.test", HTTP: &decide.HTTPOp{Method: method, Path: path}}
		d, err := o.Decide(t.Context(), op)
		if err != nil {
			t.Fatal(err)
		}
		return op, d.Allow
	}
	for _, c := range []struct {
		method, path string
		want         bool
		// result is what comes of it, if it is allowed.
		result decide.Result
	}{
		{"GET", "/a", true, decide.Result{Status: 200}},
		{"GET", "/a", true, decide.Result{Status: 200}},
		{"POST", "/a", true, decide.Result{Status: 503}},
		{"POST", "/a", true, decide.Result{Status: 201}},
		{"POST", "/a", false, decide.Result{}},
		{"DELETE", "/a", true, decide.Result{Status: 502, Error: "no response"}},
		{"DELETE", "/a", false, decide.Result{}},
		{"POST", "/b", true, decide.Result{Status: 201}},
	} {
		op, allow := request("1", c.method, c.path)
		if allow != c.want {
			t.Errorf("%s %s: %v", c.method, c.path, allow)
		}
		if allow {
			o.Done(op, c.result)
		}
	}

	for _, c := range []struct {
		op   decide.Op
		want decide.Decision
	}{
		{decide.Op{Kind: decide.KindDNS}, decide.Decision{Allow: true}},
		{decide.Op{Kind: decide.KindTCP, Port: 443}, decide.Decision{Allow: true, Inspect: "https"}},
		{decide.Op{Kind: decide.KindTCP, Port: 80}, decide.Decision{Reason: "only HTTPS"}},
		{decide.Op{Kind: decide.KindSSH}, decide.Decision{Reason: "no ssh"}},
	} {
		if d, err := o.Decide(t.Context(), c.op); err != nil || d != c.want {
			t.Errorf("%+v: %+v, %v", c.op, d, err)
		}
	}
}
