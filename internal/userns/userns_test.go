package userns

import (
	"os/user"
	"slices"
	"strings"
	"testing"
)

func TestPartial(t *testing.T) {
	for uidMap, want := range map[string]bool{
		"         0          0 4294967295\n":                                   false,
		"         0       1002          1\n         1     231072      65536\n": true,
		"         0          0      65536\n":                                   true,
		"      1002       1002          1\n":                                   true,
	} {
		if got := partial(uidMap); got != want {
			t.Errorf("%q: got %v", uidMap, got)
		}
	}
}

func TestRestricted(t *testing.T) {
	for label, refused := range map[string]bool{"unprivileged_userns (enforce)\n": true, "brig (unconfined)\n": false, "unconfined\n": false, "": false} {
		if err := restricted(label, "/brig"); (err != nil) != refused {
			t.Errorf("%q: got %v", label, err)
		}
	}
}

func TestSubIDs(t *testing.T) {
	u := &user.User{Username: "ann", Uid: "1002"}
	for in, want := range map[string][]idRange{
		"bob:1:2\nann:231072:65536\n":          {{231072, 65536}},
		"ann:100:10\nann:300:5\n1002:400:1\n":  {{100, 10}, {300, 5}, {400, 1}},
		"ann:100:10\n1002:100:10\nann:109:2\n": {{100, 10}},
		"anna:1:2\nann:3\nann:x:1\nann:1:0\n":  nil,
		"ann:1000:5\n":                         {{1000, 2}, {1003, 2}},
		"ann:1002:5\n":                         {{1003, 4}},
		"":                                     nil,
	} {
		got, err := subIDs(strings.NewReader(in), u, 1002)
		if !slices.Equal(got, want) || (err != nil) != (want == nil) {
			t.Errorf("%q: got %v, %v", in, got, err)
		}
	}
}
