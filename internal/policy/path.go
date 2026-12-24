package policy

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// CleanPath is an escaped path as rules, brig and servers all see it: without the escapes of unreserved characters (RFC 3986), which servers may take off, and with the others in upper case.
// A path that doesn't start with / is an error, and so is one with a dot segment, even escaped, with a / or \ escaped around it, or with parameters after it.
func CleanPath(escaped string) (string, error) {
	if !strings.HasPrefix(escaped, "/") {
		return "", errors.New("a path must start with /")
	}
	path, err := url.PathUnescape(escaped)
	if err != nil {
		return "", fmt.Errorf("a path: %w", err)
	}
	if strings.Contains(path, "\x00") {
		return "", errors.New("a path must have no NUL")
	}
	for seg := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg, _, _ = strings.Cut(seg, ";"); seg == "." || seg == ".." {
			return "", errors.New("a path must have no dot segments")
		}
	}
	return escapeRE.ReplaceAllStringFunc(escaped, func(e string) string {
		if c, _ := strconv.ParseUint(e[1:], 16, 8); unreserved(byte(c)) {
			return string(rune(c))
		}
		return strings.ToUpper(e)
	}), nil
}

var escapeRE = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

func unreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0
}

// inSegment matches a character of a clean path that "*" does, or its escape.
const inSegment = `(?:[^/;%]|%[^25]|%2[^F]|%5[^C])`

var patternRE = regexp.MustCompile(`^[A-Za-z0-9/._~!$&'()*+,;=:@%\[\]-]*$`)

// parsePath compiles a pattern of clean paths, where "*" matches any characters but /, \ and their escapes, and ;, which starts parameters that servers may drop, and "**" any at all.
// A "*" that is a whole segment doesn't match an empty one, which servers may drop too.
func parsePath(pattern string) (*regexp.Regexp, error) {
	if !patternRE.MatchString(pattern) {
		return nil, errors.New("a path has no query, and its other characters are escaped, as in a URL")
	}
	pattern, err := CleanPath(pattern)
	if err != nil {
		return nil, err
	}
	// Not a matcher of its own, that backtracks: the sandbox chooses the paths.
	segs := strings.Split(pattern, "/")
	for i, seg := range segs {
		if seg == "*" {
			segs[i] = inSegment + "+"
			continue
		}
		seg = strings.ReplaceAll(regexp.QuoteMeta(seg), `\*\*`, `.*`)
		segs[i] = strings.ReplaceAll(seg, `\*`, inSegment+"*")
	}
	return regexp.Compile(`^(?s:` + strings.Join(segs, "/") + `)$`)
}
