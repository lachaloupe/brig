package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestSplitCommand(t *testing.T) {
	for cmd, want := range map[string][]string{
		"echo hello":                       {"echo", "hello"},
		"  echo   a\tb ":                   {"echo", "a", "b"},
		"git-upload-pack 'lachaloupe/cli'": {"git-upload-pack", "lachaloupe/cli"},
		`echo "a  b" 'c d'e`:               {"echo", "a  b", "c de"},
		"echo ''":                          {"echo", ""},
		"ls --color=auto a~b x#y":          {"ls", "--color=auto", "a~b", "x#y"},
		"'FOO=bar' x":                      {"FOO=bar", "x"},
		`echo '$HOME;|&*'`:                 {"echo", "$HOME;|&*"},
	} {
		if got, err := SplitCommand(cmd); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q, %v, want %q", cmd, got, err, want)
		}
	}
	for _, cmd := range []string{
		"", "  ", "echo hi; id", "echo hi && id", "echo hi | sh", "echo $HOME", "echo `id`", "echo $(id)",
		"cat < /etc/shadow", "echo > x", "ls *", "ls ?", "ls [a]", "echo {a,b}", "ls ~", "ls ~/x", "echo #x",
		"LD_PRELOAD=/x.so ls", `echo "$HOME"`, "echo \"`id`\"", `echo "a\b"`, `echo a\ b`, "echo 'x", `echo "x`, "echo hi\nid",
		"(id)", "!ls", "echo a\x00b", "echo 'a\x00b'",
	} {
		if got, err := SplitCommand(cmd); err == nil {
			t.Errorf("%q: %q, want an error", cmd, got)
		}
	}
}

func FuzzQuoteCommand(f *testing.F) {
	for _, s := range []string{"echo hello", "echo|a  b|", "FOO=bar|x", "echo|it's", "echo|$HOME;|&*"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if strings.Contains(s, "\x00") {
			return
		}
		words := strings.Split(s, "|")
		q := QuoteCommand(words)
		if got, err := SplitCommand(q); err != nil || !slices.Equal(got, words) {
			t.Errorf("%q: quoted %q, split %q, %v", words, q, got, err)
		}
	})
}

func TestMatchWords(t *testing.T) {
	for _, c := range []struct {
		pattern, cmd string
		want         bool
	}{
		{"systemctl restart nginx", "systemctl 'restart' nginx", true},
		{"systemctl restart nginx", "systemctl restart nginx sshd", false},
		{"systemctl restart nginx", "systemctl restart", false},
		{"systemctl restart *", "systemctl restart a.service", true},
		{"systemctl restart *", "systemctl restart --root=x", false},
		{"systemctl restart *", "systemctl restart a/b", false},
		{"journalctl -u * **", "journalctl -u nginx", true},
		{"journalctl -u * **", "journalctl -u nginx -n 100 --no-pager", true},
		{"journalctl -u * **", "journalctl -u", false},
		{"** x", "a b x", true},
		{"** x", "a x b", false},
		{"ls /var/log/*", "ls /var/log/a", true},
		{"ls /var/log/*", "ls /var/log/..", false},
		{"ls /var/log/**", "ls /var/log/a/b", true},
		{"ls /var/log/**", "ls /var/log/a/../../../etc", false},
		{"ls /var/log/**", "ls /var/log/a..b", true},
		{"ls ../a", "ls ../a", true},
		{"ls 'a b/'*", "ls 'a b/c'", true},
		{"ls a.c", "ls abc", false},
	} {
		pattern, err := parseWords(c.pattern)
		if err != nil {
			t.Fatal(err)
		}
		words, err := SplitCommand(c.cmd)
		if err != nil {
			t.Fatal(err)
		}
		if got := matchWords(pattern, words); got != c.want {
			t.Errorf("%s on %s: %v", c.pattern, c.cmd, got)
		}
	}

	// A command that a matcher that backtracks would take ages on.
	pattern, err := parseWords(strings.Repeat("** a ", 20) + "b")
	if err != nil {
		t.Fatal(err)
	}
	if matchWords(pattern, slices.Repeat([]string{"a"}, 1000)) {
		t.Error("many wildcards: matched")
	}
}
