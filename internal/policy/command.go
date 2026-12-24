package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// SplitCommand splits cmd, a command as an SSH client sends it for a POSIX shell to run, into its words.
// It takes only what a shell reads as plain words: spaces between words, and quotes.
// Anything the shell would expand or interpret is an error: variables, substitutions, globs, redirections, separators, comments, a leading ~, and an assignment as the first word.
func SplitCommand(cmd string) ([]string, error) {
	return split(cmd, false)
}

// split splits s into words, as SplitCommand does; with pattern, a * out of quotes stays.
func split(s string, pattern bool) ([]string, error) {
	if strings.Contains(s, "\x00") {
		return nil, errors.New("a NUL")
	}
	var words []string
	var word strings.Builder
	inWord, quoted := false, false
	end := func() {
		if inWord {
			words = append(words, word.String())
			word.Reset()
			inWord, quoted = false, false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			end()
		case c == '\'' || c == '"':
			n := strings.IndexByte(s[i+1:], c)
			if n < 0 {
				return nil, fmt.Errorf("a %c without its other", c)
			}
			inner := s[i+1 : i+1+n]
			if c == '"' && strings.ContainsAny(inner, "$`\\") {
				return nil, errors.New("$, ` or \\ in double quotes")
			}
			if pattern && strings.Contains(inner, "*") {
				return nil, errors.New("* in quotes")
			}
			word.WriteString(inner)
			inWord, quoted = true, true
			i += 1 + n
		case strings.IndexByte(";&|<>()$`\\\n\r{}[]!?", c) >= 0 || c == '*' && !pattern:
			return nil, fmt.Errorf("%q out of quotes", c)
		case (c == '~' || c == '#') && !inWord:
			return nil, fmt.Errorf("%q at the start of a word", c)
		case c == '=' && len(words) == 0 && !quoted:
			return nil, errors.New("a variable set before the command")
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	end()
	if len(words) == 0 {
		return nil, errors.New("no command")
	}
	return words, nil
}

// plainRE matches the words a shell reads as themselves: = isn't in them, as it makes a first word an assignment.
var plainRE = regexp.MustCompile(`^[A-Za-z0-9_@%+:,./-]+$`)

// QuoteCommand is words as a command for a POSIX shell to run.
func QuoteCommand(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		if quoted[i] = w; !plainRE.MatchString(w) {
			quoted[i] = "'" + strings.ReplaceAll(w, "'", `'"'"'`) + "'"
		}
	}
	return strings.Join(quoted, " ")
}

// word matches one word of a command, or any number of them if re is nil.
type word struct {
	pattern string
	re      *regexp.Regexp
}

func parseWords(s string) ([]word, error) {
	patterns, err := split(s, true)
	if err != nil {
		return nil, err
	}
	var words []word
	for _, p := range patterns {
		w := word{pattern: p}
		if p != "**" {
			expr := strings.ReplaceAll(regexp.QuoteMeta(p), `\*\*`, `.*`)
			expr = strings.ReplaceAll(expr, `\*`, `[^/]*`)
			if w.re, err = regexp.Compile(`^(?s:` + expr + `)$`); err != nil {
				return nil, err
			}
		}
		words = append(words, w)
	}
	return words, nil
}

// matches reports whether w matches s, a single word.
// A wildcard matches no .. in a path, which would lead out of it, nor, at the start of a word, an option.
func (w word) matches(s string) bool {
	if !strings.Contains(w.pattern, "*") {
		return s == w.pattern
	}
	if slices.Contains(strings.Split(s, "/"), "..") || w.pattern[0] == '*' && strings.HasPrefix(s, "-") {
		return false
	}
	return w.re.MatchString(s)
}

// matchWords reports whether words match pattern.
func matchWords(pattern []word, words []string) bool {
	// at[i] is whether the pattern so far matches the first i words: no backtracking, as the sandbox chooses the words.
	at := make([]bool, len(words)+1)
	at[0] = true
	for _, w := range pattern {
		next := make([]bool, len(at))
		if w.re == nil {
			for i, ok := range at {
				next[i] = ok || i > 0 && next[i-1]
			}
		} else {
			for i, s := range words {
				next[i+1] = at[i] && w.matches(s)
			}
		}
		at = next
	}
	return at[len(words)]
}
