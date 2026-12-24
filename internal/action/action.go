// Package action is brig's actions: operations the sandbox asks brig for by name, with arguments, which brig does itself, with its own credentials.
//
// The sandbox says what it wants, in arguments that the action's parameters check, and the action, which it can't change, makes the request: an SSH command of exact words, an HTTP request, or a sandbox of a profile's.
package action

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Action is an action, as declared.
// In its strings, "{name}" is an argument; as a whole word of Argv, "{name...}" is an array's items, each a word.
type Action struct {
	Description string            `yaml:"description"`
	Params      map[string]*Param `yaml:"params"`
	SSH         *SSH              `yaml:"ssh"`
	HTTP        *HTTP             `yaml:"http"`
	Sandbox     *Sandbox          `yaml:"sandbox"`
	// Timeout is how long the action may take, 5m by default.
	Timeout time.Duration `yaml:"timeout"`
}

// SSH runs a command on a server, with brig's credentials.
type SSH struct {
	// To is USER@HOST[:PORT].
	To string `yaml:"to"`
	// Argv is the command's words, or Script's arguments.
	Argv []string `yaml:"argv"`
	// Script is a script that the server's sh runs as it is: it has no arguments in it.
	Script string `yaml:"script"`
	// Stdin is the command's input.
	Stdin string `yaml:"stdin"`
}

// HTTP makes a request, signed by the plugin that signs for its host, if any.
type HTTP struct {
	// Method is GET by default, or POST with a body.
	Method string            `yaml:"method"`
	URL    string            `yaml:"url"`
	Header map[string]string `yaml:"header"`
	// JSON is the body, as JSON: a string that is only "{name}" is the argument, of its type.
	JSON any `yaml:"json"`
	// Form is the body, as a form.
	Form map[string]string `yaml:"form"`
}

// Sandbox starts a sandbox of a profile's, with the profile's rights, not the caller's.
type Sandbox struct {
	Profile string `yaml:"profile"`
	// Args are words after the profile's command.
	Args []string `yaml:"args"`
	// Background answers at once, with the sandbox's ID.
	Background bool `yaml:"background"`
}

// Set is actions by name.
type Set map[string]*Action

// Names are the actions' names, sorted.
func (s Set) Names() []string {
	return slices.Sorted(maps.Keys(s))
}

// Load reads the actions of the files at paths.
func Load(paths ...string) (Set, error) {
	all := Set{}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		s, err := parse(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for name, a := range s {
			if all[name] != nil {
				return nil, fmt.Errorf("%s: action %s: another file has it", path, name)
			}
			all[name] = a
		}
	}
	return all, nil
}

// Builtin is the prefix of the names of brig's own actions, on sandboxes.
const Builtin = "sandbox-"

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func parse(b []byte) (Set, error) {
	var f struct {
		Actions Set `yaml:"actions"`
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("more than one document")
	}
	for name, a := range f.Actions {
		if !nameRE.MatchString(name) {
			return nil, fmt.Errorf("action %q: a name is a letter or a digit, then letters, digits, '_', '.' and '-'", name)
		}
		if strings.HasPrefix(name, Builtin) {
			return nil, fmt.Errorf("action %s: names in %s are brig's own", name, Builtin)
		}
		if a == nil {
			return nil, fmt.Errorf("action %s: empty", name)
		}
		if err := a.check(); err != nil {
			return nil, fmt.Errorf("action %s: %w", name, err)
		}
	}
	return f.Actions, nil
}

// check checks a, as declared, and readies it.
func (a *Action) check() error {
	if a.Timeout == 0 {
		a.Timeout = 5 * time.Minute
	}
	if a.Timeout < 0 {
		return errors.New("timeout: want more than 0")
	}
	for name, p := range a.Params {
		if !paramRE.MatchString(name) {
			return fmt.Errorf("parameter %q: a name is a letter or '_', then letters, digits, '_' and '-'", name)
		}
		if p == nil {
			p = &Param{}
			a.Params[name] = p
		}
		if err := p.check(); err != nil {
			return fmt.Errorf("parameter %s: %w", name, err)
		}
	}
	kinds := 0
	for _, is := range []bool{a.SSH != nil, a.HTTP != nil, a.Sandbox != nil} {
		if is {
			kinds++
		}
	}
	switch {
	case kinds != 1:
		return errors.New("want ssh, http or sandbox, and only one")
	case a.SSH != nil:
		if err := a.checkSSH(); err != nil {
			return fmt.Errorf("ssh: %w", err)
		}
	case a.HTTP != nil:
		if err := a.checkHTTP(); err != nil {
			return fmt.Errorf("http: %w", err)
		}
	default:
		if a.Sandbox.Profile == "" {
			return errors.New("sandbox: want a profile")
		}
		if err := a.checkWords(a.Sandbox.Args); err != nil {
			return fmt.Errorf("sandbox: %w", err)
		}
	}
	return nil
}

func (a *Action) checkSSH() error {
	s := a.SSH
	if len(s.Argv) == 0 && s.Script == "" {
		return errors.New("want argv or script")
	}
	if err := a.checkServer(s.To); err != nil {
		return err
	}
	if !strings.Contains(s.To, "{") {
		if _, _, _, err := parseServer(s.To); err != nil {
			return err
		}
	}
	if err := a.checkWords(s.Argv); err != nil {
		return err
	}
	return a.checkTemplate(s.Stdin)
}

// checkWords checks words, templates of a command's.
func (a *Action) checkWords(words []string) error {
	for _, w := range words {
		if m := spreadRE.FindStringSubmatch(w); m != nil {
			if p := a.Params[m[1]]; p == nil || p.Type != "array" {
				return fmt.Errorf("%q: no array parameter %s", w, m[1])
			}
			continue
		}
		if err := a.checkTemplate(w); err != nil {
			return err
		}
		if !optionRE.MatchString(w) {
			continue
		}
		for _, name := range argNames(w) {
			if !a.Params[name].constrained() {
				return fmt.Errorf("%q: {%s} says which option: it wants a pattern, an enum or a minimum", w, name)
			}
		}
	}
	return nil
}

// optionRE matches a word that is an option of an argument's choice.
var optionRE = regexp.MustCompile(`^-+\{`)

var (
	urlRE    = regexp.MustCompile(`^https?://([^/?#@\\]+)(/[^?#\\]*)?(\?[^#\\]*)?$`)
	methodRE = regexp.MustCompile(`^[A-Z]+$`)
)

func (a *Action) checkHTTP() error {
	h := a.HTTP
	m := urlRE.FindStringSubmatch(h.URL)
	if m == nil {
		return fmt.Errorf("url %q: want http or https, a host, and perhaps a path and a query", h.URL)
	}
	if err := a.checkServer(m[1]); err != nil {
		return err
	}
	if err := a.checkTemplate(h.URL); err != nil {
		return err
	}
	for _, name := range argNames(m[2]) {
		if a.Params[name].Optional {
			return fmt.Errorf("url: {%s} is in the path, but optional", name)
		}
	}
	if _, err := url.Parse(argRE.ReplaceAllString(h.URL, "1")); err != nil {
		return err
	}
	if h.JSON != nil && h.Form != nil {
		return errors.New("want json or form, not both")
	}
	if h.Method == "" {
		h.Method = http.MethodGet
		if h.JSON != nil || h.Form != nil {
			h.Method = http.MethodPost
		}
	}
	if !methodRE.MatchString(h.Method) {
		return fmt.Errorf("method %q: want one in upper case", h.Method)
	}
	for _, fields := range []map[string]string{h.Header, h.Form} {
		for name, value := range fields {
			if strings.Contains(name, "{") {
				return fmt.Errorf("%q: a name has no arguments", name)
			}
			if err := a.checkTemplate(value); err != nil {
				return err
			}
		}
	}
	return a.checkJSON(h.JSON)
}

// checkServer checks t, the template of a server: its arguments must be of the operator's choice.
func (a *Action) checkServer(t string) error {
	if err := a.checkTemplate(t); err != nil {
		return err
	}
	for _, name := range argNames(t) {
		if p := a.Params[name]; p.Enum == nil || p.Optional {
			return fmt.Errorf("%q: {%s} says which server: it wants an enum, and not to be optional", t, name)
		}
	}
	return nil
}

// checkTemplate checks that t's arguments are parameters', and no arrays.
func (a *Action) checkTemplate(t string) error {
	if strings.Contains(t, "...}") {
		return fmt.Errorf("%q: {name...} is only for a whole word of argv", t)
	}
	for _, name := range argNames(t) {
		switch p := a.Params[name]; {
		case p == nil:
			return fmt.Errorf("%q: no parameter %s", t, name)
		case p.Type == "array":
			return fmt.Errorf("%q: %s is an array", t, name)
		}
	}
	return nil
}

func (a *Action) checkJSON(t any) error {
	switch t := t.(type) {
	case string:
		if m := wholeRE.FindStringSubmatch(t); m != nil && a.Params[m[1]] != nil {
			return nil
		}
		return a.checkTemplate(t)
	case map[string]any:
		for name, v := range t {
			if strings.Contains(name, "{") {
				return fmt.Errorf("%q: a name has no arguments", name)
			}
			if err := a.checkJSON(v); err != nil {
				return err
			}
		}
	case map[any]any:
		return errors.New("json: a name must be a string")
	case []any:
		for _, v := range t {
			if err := a.checkJSON(v); err != nil {
				return err
			}
		}
	}
	return nil
}

// Schema is the JSON Schema of a's arguments.
func (a *Action) Schema() map[string]any {
	properties, required := map[string]any{}, []string{}
	for _, name := range slices.Sorted(maps.Keys(a.Params)) {
		properties[name] = a.Params[name]
		if !a.Params[name].Optional {
			required = append(required, name)
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}
