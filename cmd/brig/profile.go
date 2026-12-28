package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/lachaloupe/brig/internal/policy"
	"github.com/lachaloupe/brig/profiles"
	"github.com/lachaloupe/cli"
	"go.yaml.in/yaml/v3"
)

// profile is a named set of brig run's flags, and a command.
type profile struct {
	Name string
	// Path is its file.
	Path        string
	Description string
	Command     []string
	// Flags are brig run's, as on its command line.
	Flags []string
	// state is the directory of what the profile keeps, and makes the paths in it that a run makes first, relative to it.
	state string
	makes []string
}

var (
	profileNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	flagNameRE    = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// findProfile is the profile name, from the first of configDirs that has it, or nil if none does.
// They are never the working directory, which a sandbox may write to: a profile says what the sandbox may do.
func findProfile(name string) (*profile, error) {
	if !profileNameRE.MatchString(name) {
		return nil, nil
	}
	dirs, err := configDirs()
	if err != nil {
		return nil, err
	}
	for _, dir := range dirs {
		path := filepath.Join(dir, "profiles", name+".yaml")
		b, err := os.ReadFile(path)
		if err != nil && notHere(err, path, os.Stderr) {
			continue
		}
		if err != nil {
			return nil, err
		}
		p, err := parseProfile(name, b)
		if err != nil {
			return nil, fmt.Errorf("profile %s: %w", path, err)
		}
		p.Path = path
		return p, nil
	}
	return nil, nil
}

// otherStates are the directories of what the profiles but this one keep: a sandbox of its must not reach their tokens.
func otherStates(name string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	all := filepath.Join(filepath.Dir(stateDir(home, "x")), "*")
	dirs, err := filepath.Glob(all)
	// With all itself, which no file is: a mount can't hold a state that isn't there yet either.
	return append(slices.DeleteFunc(dirs, func(dir string) bool { return filepath.Base(dir) == name }), all), err
}

// stateDir is the directory of what the profile name keeps: $XDG_STATE_HOME/brig/NAME, or ~/.local/state/brig/NAME.
func stateDir(home, name string) string {
	dir := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "brig", name)
}

// parseProfile parses the profile name.
// In its values, ${cwd} is brig's working directory, ${state} the profile's state's, and ~/ brig's home.
func parseProfile(name string, b []byte) (*profile, error) {
	var keys map[string]any
	if err := yaml.Unmarshal(b, &keys); err != nil {
		return nil, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	p := &profile{Name: name, state: stateDir(home, name)}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		values, err := profileValues(keys[key])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		for _, v := range values {
			// It would show as something else than it is.
			if strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) {
				return nil, fmt.Errorf("%s: %q has a control character", key, v)
			}
		}
		if key == "description" {
			p.Description = strings.Join(strings.Fields(strings.Join(values, " ")), " ")
			continue
		}
		if !flagNameRE.MatchString(key) {
			return nil, fmt.Errorf("%q isn't a flag of brig run", key)
		}
		for _, v := range values {
			if key == "mount" && strings.Contains(v, "${cwd}") && strings.Contains(cwd, ":") {
				return nil, fmt.Errorf("mount: %s has a colon, which ends a path there", cwd)
			}
			if strings.Contains(v, "${state}") {
				p.makes = append(p.makes, ".")
			}
			if rest, ok := strings.CutPrefix(v, "${state}/"); ok && key == "mount" {
				dir, _, _ := strings.Cut(rest, ":")
				p.makes = append(p.makes, filepath.Clean(dir))
			}
			if rest, ok := strings.CutPrefix(v, "~/"); ok {
				v = home + "/" + rest
			}
			v = strings.NewReplacer("${cwd}", cwd, "${state}", p.state).Replace(v)
			if key == "command" {
				p.Command = append(p.Command, v)
			} else {
				p.Flags = append(p.Flags, "--"+key+"="+v)
			}
		}
	}
	if len(p.Command) == 0 {
		return nil, errors.New("no command")
	}
	return p, nil
}

// profileValues is v, a value or a list of them, as strings.
func profileValues(v any) ([]string, error) {
	switch v := v.(type) {
	case string:
		return []string{v}, nil
	case bool:
		return []string{strconv.FormatBool(v)}, nil
	case int:
		return []string{strconv.Itoa(v)}, nil
	case []any:
		var all []string
		for _, item := range v {
			if _, ok := item.([]any); ok {
				return nil, errors.New("a list in a list")
			}
			values, err := profileValues(item)
			if err != nil {
				return nil, err
			}
			all = append(all, values...)
		}
		return all, nil
	}
	return nil, errors.New("want a string, an integer or a boolean, or a list of them")
}

// flag is the last value p gives to a flag, or empty.
func (p *profile) flag(name string) string {
	value := ""
	for _, f := range p.Flags {
		if v, ok := strings.CutPrefix(f, "--"+name+"="); ok {
			value = v
		}
	}
	return value
}

// makeState makes the directories of its state that p mounts.
// A sandbox may have written there: a link of its making leads nowhere else.
func (p *profile) makeState() error {
	if len(p.makes) == 0 {
		return nil
	}
	if err := os.MkdirAll(p.state, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(p.state)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, dir := range p.makes {
		if err := root.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("profile %s: %w", p.Name, err)
		}
	}
	return nil
}

// line is the command line, argv, of a brig run whose command is args, which starts with p's name, as p has it: p's flags, then argv's, which win, then p's command with the arguments after its name, or, after NAME --, the command there instead.
func (p *profile) line(argv, args []string) ([]string, error) {
	flags := argv[:max(0, len(argv)-len(args))]
	if len(flags) == 0 || flags[0] != "run" || !slices.Equal(argv[len(flags):], args) {
		return nil, fmt.Errorf("profile %s: want brig run [flags] %s", p.Name, p.Name)
	}
	command := slices.Concat(p.Command, args[1:])
	if len(args) > 2 && args[1] == "--" {
		command = args[2:]
	}
	return p.run(flags[1:], command), nil
}

// run is the command line of a brig run with p's flags, then more, and command, whose words are its own, even one that starts with -.
func (p *profile) run(more, command []string) []string {
	return slices.Concat([]string{"run"}, p.Flags, more, []string{"--"}, command)
}

// profileKey is that of a context's *profile, which brig run runs.
type profileKey struct{}

// rerun runs brig again, with other arguments; main sets it, as CLI refers to its callers.
var rerun func(ctx context.Context, argv []string) error

// runProfile runs the profile that a brig run's command names, if it does.
func runProfile(ctx context.Context, args []string) (ran bool, err error) {
	argv := os.Args[1:]
	// brig run -- NAME runs a program.
	if i := len(argv) - len(args) - 1; ctx.Value(profileKey{}) != nil || i >= 0 && argv[i] == "--" {
		return false, nil
	}
	p, err := findProfile(args[0])
	if err == nil && p == nil && profiles.Has(args[0]) {
		// The host's may have rules that brig's own doesn't.
		if _, err := os.Lstat(filepath.Join(hostConfig, "profiles", args[0]+".yaml")); errors.Is(err, fs.ErrPermission) {
			return true, fmt.Errorf("the host may have a profile %s: %w: brig install %s installs brig's own for you", args[0], err, args[0])
		}
		stderr := cli.Stderr(ctx)
		fmt.Fprintf(stderr, "brig: no profile %s yet: installing it from %s\n", args[0], source(""))
		if err := install(ctx, InstallArgs{Name: args[0]}, stderr); err != nil {
			return true, err
		}
		p, err = findProfile(args[0])
	}
	if p == nil {
		return false, err
	}
	line, err := p.line(argv, args)
	if err != nil {
		return true, err
	}
	if err := p.makeState(); err != nil {
		return true, err
	}
	return true, rerun(context.WithValue(ctx, profileKey{}, p), line)
}

// profileName is the name of the profile that brig run runs, or empty.
func profileName(ctx context.Context) string {
	if p, ok := ctx.Value(profileKey{}).(*profile); ok {
		return p.Name
	}
	return ""
}

// RunProfileList lists the profiles.
func RunProfileList(ctx context.Context) error {
	dirs, err := configDirs()
	if err != nil {
		return err
	}
	w := newTable(cli.Stdout(ctx))
	fmt.Fprintln(w, "NAME\tDESCRIPTION\tFILE")
	seen := map[string]bool{}
	for _, dir := range dirs {
		paths, err := filepath.Glob(filepath.Join(dir, "profiles", "*.yaml"))
		if err != nil {
			return err
		}
		for _, path := range paths {
			name := strings.TrimSuffix(filepath.Base(path), ".yaml")
			if seen[name] {
				continue
			}
			seen[name] = true
			p, err := findProfile(name)
			if err != nil {
				fmt.Fprintf(w, "%s\terror: %v\t%s\n", name, err, path)
			} else if p != nil {
				fmt.Fprintf(w, "%s\t%s\t%s\n", name, p.Description, path)
			}
		}
	}
	return w.Flush()
}

type ProfileShowArgs struct {
	// Name of the profile.
	//cli:arg
	//cli:required
	Name string
}

// RunProfileShow shows the brig run that a profile stands for, in this directory.
func RunProfileShow(ctx context.Context, args ProfileShowArgs) error {
	p, err := findProfile(args.Name)
	if err != nil {
		return err
	}
	if p == nil {
		return fmt.Errorf("no profile %s", args.Name)
	}
	_, err = fmt.Fprintf(cli.Stdout(ctx), "# %s\n# %s\n%s\n", p.Path, p.Description, policy.QuoteCommand(slices.Concat([]string{"brig", "run"}, p.Flags, []string{"--"}, p.Command)))
	return err
}
