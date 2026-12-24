package image

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lachaloupe/brig/internal/workdir"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
	"github.com/moby/patternmatcher"
	"github.com/moby/patternmatcher/ignorefile"
	"golang.org/x/sys/unix"
)

// Build says what to build, and how.
type Build struct {
	// Name is what the store keeps the image as.
	Name string
	// Context is the directory that COPY and ADD take files from, and Dockerfile the path of the Dockerfile, if not Dockerfile in Context.
	Context, Dockerfile string
	// Args are the build arguments, by name.
	Args map[string]string
	// Target is the stage to build, by default the last one.
	Target string
	// Pull has the base images pulled again.
	Pull bool
	// NoCache has every step done again, whatever layers the store has.
	NoCache bool
	// Run runs the command of a RUN step.
	Run func(ctx context.Context, step Step) error
	// Work is a directory, which no sandbox reaches, for what is mounted during the build.
	Work string
	// Progress gets each step, and Quiet leaves out those whose layer the store has.
	Progress io.Writer
	Quiet    bool
}

// Step is a RUN step's command.
type Step struct {
	// Rootfs is its root filesystem: what it writes there makes the step's layer.
	Rootfs   string
	Args     []string
	Env      []string
	Dir      string
	UID, GID int
	// Text is the instruction.
	Text string
}

// BuildTrustPath is where a step's sandbox finds the certificates it trusts, out of the way of what the step installs.
const BuildTrustPath = "/run/brig/ca-certificates.crt"

// mountpoints are what a sandbox's mounts are on, directories, and files: a step has them under its image's layers, so that none is made in its own.
var mountpoints = []string{"/proc/", "/sys/", "/dev/", "/tmp/", BuildTrustPath, "/etc/resolv.conf"}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,127}$`)

// IsName reports whether brig can keep an image as name.
func IsName(name string) bool { return nameRE.MatchString(name) }

func (s *Store) buildPath(name string) string { return s.path("builds", name+".json") }

// Built is the image brig built as name, or nil if there is none.
func (s *Store) Built(name string) (*Image, error) {
	if !IsName(name) {
		return nil, nil
	}
	return s.load(s.buildPath(name))
}

// unsupported is the error for what brig's Dockerfiles don't have.
func unsupported(what string) error {
	return fmt.Errorf("brig doesn't support %s", what)
}

// builder does a Build.
type builder struct {
	Build
	store  *Store
	ctx    context.Context
	stages []instructions.Stage
	// built are the images of the first stages, those the target wants.
	built map[int]*Image
	lex   *shell.Lex
	// global are the arguments from before the first FROM.
	global   map[string]string
	usedArgs map[string]bool
	// context is the context's root, and ignore what .dockerignore has.
	context *os.File
	ignore  *patternmatcher.PatternMatcher
	// base is the directory with the mountpoints.
	base   string
	mounts int
	// announced says that Progress has the image's name.
	announced bool
}

// stage is a stage as its steps go: its image so far, whose Digest stands for all it is made of, and its arguments.
type stage struct {
	index int
	name  string
	img   Image
	args  map[string]string
}

// Build builds an image from a Dockerfile, and keeps it as b.Name.
func (s *Store) Build(ctx context.Context, b Build) (*Image, error) {
	if !IsName(b.Name) {
		return nil, fmt.Errorf("image name %q: want lower-case letters, digits, '_', '.' and '-'", b.Name)
	}
	bl := &builder{Build: b, store: s, ctx: ctx, built: map[int]*Image{}, usedArgs: map[string]bool{}, global: map[string]string{}}
	var err error
	if bl.context, err = openRootfs(b.Context); err != nil {
		return nil, err
	}
	defer bl.context.Close()
	if err := bl.readIgnore(); err != nil {
		return nil, fmt.Errorf(".dockerignore: %w", err)
	}
	if bl.base, err = makeMountpoints(filepath.Join(b.Work, "mountpoints")); err != nil {
		return nil, err
	}
	img, err := bl.build()
	if err != nil {
		return nil, fmt.Errorf("build %s: %w", b.Name, err)
	}
	img.Name, img.Created = b.Name, time.Now().UTC()
	return img, s.save(s.buildPath(b.Name), img)
}

func (b *builder) build() (*Image, error) {
	dockerfile, err := b.dockerfile()
	if err != nil {
		return nil, err
	}
	if syntax, _, _, ok := parser.DetectSyntax(dockerfile); ok && !strings.HasPrefix(syntax, "docker/dockerfile:") {
		return nil, unsupported("# syntax=" + syntax)
	}
	ast, err := parser.Parse(bytes.NewReader(dockerfile))
	if err != nil {
		return nil, err
	}
	var globals []instructions.ArgCommand
	if b.stages, globals, err = instructions.Parse(ast.AST, nil); err != nil {
		return nil, err
	}
	if len(b.stages) == 0 {
		return nil, errors.New("no FROM")
	}
	b.lex = shell.NewLex(ast.EscapeToken)
	for _, prefix := range []string{"TARGET", "BUILD"} {
		b.global[prefix+"PLATFORM"] = platform.OS + "/" + platform.Architecture
		b.global[prefix+"OS"] = platform.OS
		b.global[prefix+"ARCH"] = platform.Architecture
	}
	for _, a := range globals {
		if err := a.Expand(expander(b.lex, b.global, nil)); err != nil {
			return nil, err
		}
		b.declare(a.Args, b.global)
	}
	target := len(b.stages) - 1
	if b.Target != "" {
		if target = b.stageIndex(b.Target, len(b.stages)); target < 0 {
			return nil, fmt.Errorf("no stage %s", b.Target)
		}
	}
	img, err := b.stage(target)
	if err != nil {
		return nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(b.Args)) {
		if !b.usedArgs[name] {
			fmt.Fprintf(b.Progress, "warning: no ARG %s\n", name)
		}
	}
	return img, nil
}

// Sources are the paths in its context that a Dockerfile's COPY and ADD take, as it writes them.
func Sources(dockerfile []byte) ([]string, error) {
	ast, err := parser.Parse(bytes.NewReader(dockerfile))
	if err != nil {
		return nil, err
	}
	stages, _, err := instructions.Parse(ast.AST, nil)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, st := range stages {
		for _, cmd := range st.Commands {
			switch c := cmd.(type) {
			case *instructions.CopyCommand:
				if c.From == "" {
					paths = append(paths, c.SourcePaths...)
				}
			case *instructions.AddCommand:
				paths = append(paths, c.SourcePaths...)
			}
		}
	}
	return paths, nil
}

func (b *builder) dockerfile() ([]byte, error) {
	if b.Dockerfile != "" {
		return os.ReadFile(b.Dockerfile)
	}
	f, err := openIn(b.context, "Dockerfile", os.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func (b *builder) readIgnore() error {
	f, err := openIn(b.context, ".dockerignore", os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	patterns, err := ignorefile.ReadAll(f)
	if err != nil {
		return err
	}
	b.ignore, err = patternmatcher.New(patterns)
	return err
}

// makeMountpoints makes the mountpoints in dir.
func makeMountpoints(dir string) (string, error) {
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	for _, p := range mountpoints {
		p, isDir := strings.CutSuffix(p[1:], "/")
		if isDir {
			err = mkdirAll(root, p)
		} else if err = mkdirAll(root, path.Dir(p)); err == nil {
			err = root.WriteFile(p, nil, 0o644)
		}
		if err != nil {
			return "", err
		}
	}
	return dir, root.Chmod("tmp", 0o777|os.ModeSticky)
}

// stageIndex is the index of the stage name, or of the number name, among the first n, or -1.
func (b *builder) stageIndex(name string, n int) int {
	for i, st := range b.stages[:n] {
		if st.Name != "" && strings.EqualFold(st.Name, name) {
			return i
		}
	}
	if i, err := strconv.Atoi(name); err == nil && i >= 0 && i < n {
		return i
	}
	return -1
}

// declare sets args in vars: to the build's arguments, or to their default values, or to those from before the first FROM.
func (b *builder) declare(args []instructions.KeyValuePairOptional, vars map[string]string) {
	for _, a := range args {
		if v, ok := b.Args[a.Key]; ok {
			b.usedArgs[a.Key] = true
			vars[a.Key] = v
		} else if a.Value != nil {
			vars[a.Key] = *a.Value
		} else if v, ok := b.global[a.Key]; ok {
			vars[a.Key] = v
		}
	}
}

// environ is args, then env, which wins.
func environ(args map[string]string, env []string) []string {
	var all []string
	for _, name := range slices.Sorted(maps.Keys(args)) {
		all = append(all, name+"="+args[name])
	}
	return setEnv(all, env...)
}

// setEnv is env with vars, NAME=VALUE, set.
func setEnv(env []string, vars ...string) []string {
	env = slices.Clone(env)
	for _, v := range vars {
		name, _, _ := strings.Cut(v, "=")
		env = append(slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, name+"=") }), v)
	}
	return env
}

func hasEnv(env []string, name string) bool {
	return slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, name+"=") })
}

// expander expands the variables in an instruction's words.
func expander(lex *shell.Lex, args map[string]string, env []string) instructions.SingleWordExpander {
	return func(word string) (string, error) {
		v, _, err := lex.ProcessWord(word, shell.EnvsFromSlice(environ(args, env)))
		return v, err
	}
}

// stage builds the stage i, once.
func (b *builder) stage(i int) (*Image, error) {
	if img := b.built[i]; img != nil {
		return img, nil
	}
	from := &b.stages[i]
	s := &stage{index: i, name: from.Name, args: map[string]string{}}
	if s.name == "" {
		s.name = strconv.Itoa(i)
	}
	if err := b.from(s, from); err != nil {
		return nil, fmt.Errorf("FROM %s: %w", from.BaseName, err)
	}
	if b.NoCache {
		s.img.Digest = hashKey(s.img.Digest, rand.Text())
	}
	for _, cmd := range from.Commands {
		if err := b.command(s, cmd); err != nil {
			line := 0
			if l := cmd.Location(); len(l) > 0 {
				line = l[0].Start.Line
			}
			return nil, fmt.Errorf("line %d: %s: %w", line, strings.ToUpper(cmd.Name()), err)
		}
	}
	s.img.Digest = "build:" + hashKey(s.img.Digest, s.config())
	b.built[i] = &s.img
	return &s.img, nil
}

// from has s start from its base: a stage before it, a registry's image, or nothing.
func (b *builder) from(s *stage, st *instructions.Stage) error {
	if len(st.Reset) > 0 {
		return unsupported("FROM --reset")
	}
	expand := expander(b.lex, b.global, nil)
	if st.Platform != "" {
		p, err := expand(st.Platform)
		if err != nil {
			return err
		}
		if host := b.global["TARGETPLATFORM"]; p != host && !strings.HasPrefix(p, host+"/") {
			return unsupported("another platform than " + host)
		}
	}
	name, err := expand(st.BaseName)
	if err != nil {
		return err
	}
	if !b.Quiet {
		b.say(s, "FROM "+name)
	}
	if name == "scratch" {
		s.img.Digest = name
		return nil
	}
	img, err := b.image(name, s.index)
	if err != nil {
		return err
	}
	s.img = *img
	s.img.Layers, s.img.Env, s.img.Shell = slices.Clone(img.Layers), slices.Clone(img.Env), slices.Clone(img.Shell)
	return nil
}

// image is the image of the stage name, if it is before the stage n, or else a registry's.
func (b *builder) image(name string, n int) (*Image, error) {
	if i := b.stageIndex(name, n); i >= 0 {
		return b.stage(i)
	}
	if b.Pull {
		return b.store.Pull(b.ctx, name, b.Progress)
	}
	return b.store.Get(b.ctx, name, b.Progress)
}

func (b *builder) say(s *stage, what string) {
	if !b.announced {
		b.announced = true
		fmt.Fprintf(b.Progress, "build %s\n", b.Name)
	}
	fmt.Fprintf(b.Progress, "[%s] %s\n", s.name, what)
}

// config is what a step depends on, besides the files before it.
func (s *stage) config() string {
	b, _ := json.Marshal([]any{s.img.Env, s.img.WorkingDir, s.img.User, s.img.Shell, s.args})
	return string(b)
}

// hashKey is a hash of parts, each apart from the others.
func hashKey(parts ...string) string {
	h := newHash()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s\n", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (b *builder) command(s *stage, cmd instructions.Command) error {
	run, isRun := cmd.(*instructions.RunCommand)
	if e, ok := cmd.(instructions.SupportsSingleWordExpansion); ok && !isRun {
		if err := e.Expand(expander(b.lex, s.args, s.img.Env)); err != nil {
			return err
		}
	}
	if isRun {
		return b.run(s, run)
	}
	if e, ok := cmd.(instructions.SupportsSingleWordExpansionRaw); ok {
		// A heredoc's lines, whose quotes and escapes are its own.
		raw := *b.lex
		raw.RawQuotes, raw.RawEscapes = true, true
		if err := e.ExpandRaw(expander(&raw, s.args, s.img.Env)); err != nil {
			return err
		}
	}
	switch c := cmd.(type) {
	case *instructions.ArgCommand:
		b.declare(c.Args, s.args)
	case *instructions.EnvCommand:
		if c.Unset {
			return unsupported("ENV --unset")
		}
		for _, v := range c.Env {
			s.img.Env = setEnv(s.img.Env, v.String())
		}
	case *instructions.UserCommand:
		s.img.User = c.User
	case *instructions.ShellCommand:
		s.img.Shell = c.Shell
	case *instructions.WorkdirCommand:
		return b.workdir(s, c)
	case *instructions.CopyCommand:
		if c.Parents || len(c.ExcludePatterns) > 0 {
			return unsupported("--parents and --exclude")
		}
		return b.copy(s, fmt.Sprint(cmd), copyStep{c.SourcesAndDest, c.From, c.Chown, c.Chmod, false})
	case *instructions.AddCommand:
		if c.Checksum != "" || c.KeepGitDir != nil || len(c.ExcludePatterns) > 0 {
			return unsupported("--checksum, --keep-git-dir and --exclude")
		}
		for _, p := range c.SourcePaths {
			if strings.Contains(p, "://") || strings.HasPrefix(p, "git@") {
				return unsupported("a URL: fetch it with RUN, which the network's rules hold")
			}
		}
		return b.copy(s, fmt.Sprint(cmd), copyStep{c.SourcesAndDest, "", c.Chown, c.Chmod, c.Unpack == nil || *c.Unpack})
	case *instructions.CmdCommand, *instructions.EntrypointCommand, *instructions.ExposeCommand, *instructions.VolumeCommand,
		*instructions.LabelCommand, *instructions.MaintainerCommand, *instructions.StopSignalCommand, *instructions.HealthCheckCommand:
		if !b.Quiet {
			b.say(s, strings.ToUpper(cmd.Name())+" (ignored: brig run says what runs)")
		}
	default:
		return unsupported("it")
	}
	return nil
}

// layer adds the layer of a step to s: the store's, if it has it, or what do does to the root filesystem.
// what is what the step depends on, besides s.
func (b *builder) layer(s *stage, text, what string, do func(rootfs string, root *os.File) error) error {
	key := hashKey(s.img.Digest, s.config(), text, what)
	id := shortHash(key)
	if b.store.hasLayer(id) {
		if !b.Quiet {
			b.say(s, text+" (cached)")
		}
	} else {
		b.say(s, text)
		if err := b.store.addLayer(id, func(upper string) error { return b.mount(s.img.Layers, upper, do) }); err != nil {
			return err
		}
	}
	s.img.Digest = key
	s.img.Layers = append(s.img.Layers, id)
	return nil
}

func (b *builder) mountDir() string {
	b.mounts++
	return filepath.Join(b.Work, "build-"+strconv.Itoa(b.mounts))
}

// mount mounts layers, on the mountpoints, for do, whose changes go to upper, in the store's tmp.
func (b *builder) mount(layers []string, upper string, do func(rootfs string, root *os.File) error) (err error) {
	work, err := os.MkdirTemp(b.store.path("tmp"), "")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if err := os.Chmod(upper, 0o755); err != nil {
		return err
	}
	dir := b.mountDir()
	defer func() {
		if rerr := workdir.Remove(dir); err == nil {
			err = rerr
		}
	}()
	rootfs, err := newRoot(dir)
	if err != nil {
		return err
	}
	lower := b.base
	if len(layers) > 0 {
		ids, err := lowerdir(layers)
		if err != nil {
			return err
		}
		lower = ids + ":" + b.base
	}
	inTmp := func(p string) string { return filepath.Join("..", "tmp", filepath.Base(p)) }
	if err := overlay(rootfs, b.store.path("layers"), lower, inTmp(upper), inTmp(work)); err != nil {
		return err
	}
	root, err := openRootfs(rootfs)
	if err != nil {
		return err
	}
	defer root.Close()
	return do(rootfs, root)
}

func (b *builder) workdir(s *stage, c *instructions.WorkdirCommand) error {
	dir := c.Path
	if !path.IsAbs(dir) {
		dir = path.Join("/", s.img.WorkingDir, dir)
	}
	s.img.WorkingDir = path.Clean(dir)
	return b.layer(s, "WORKDIR "+s.img.WorkingDir, "", func(_ string, root *os.File) error {
		o, _, err := lookupUser(root, s.img.User)
		if err != nil {
			return err
		}
		d, err := makeDir(root, s.img.WorkingDir, o)
		if err != nil {
			return err
		}
		return d.Close()
	})
}

func (b *builder) run(s *stage, c *instructions.RunCommand) error {
	if len(c.FlagsUsed) > 0 {
		return unsupported("--" + strings.Join(c.FlagsUsed, ", --"))
	}
	args := slices.Clone(c.CmdLine)
	if len(c.Files) > 0 {
		if len(args) != 1 || !c.PrependShell {
			return unsupported("a heredoc in exec form")
		}
		if parser.MustParseHeredoc(args[0]) != nil {
			// The heredoc is the script.
			script := c.Files[0].Data
			if c.Files[0].Chomp {
				script = parser.ChompHeredocContent(script)
			}
			if strings.HasPrefix(script, "#!") {
				return unsupported("a heredoc with an interpreter of its own")
			}
			args[0] = script
		} else {
			for _, f := range c.Files {
				args[0] += "\n" + f.Data + f.Name
			}
		}
	}
	if c.PrependShell {
		sh := s.img.Shell
		if len(sh) == 0 {
			sh = []string{"/bin/sh", "-c"}
		}
		args = append(slices.Clone(sh), strings.Join(args, " "))
	}
	text := "RUN " + strings.Join(c.CmdLine, " ")
	return b.layer(s, text, hashKey(args...), func(rootfs string, root *os.File) error {
		o, home, err := lookupUser(root, s.img.User)
		if err != nil {
			return err
		}
		env := environ(s.args, s.img.Env)
		if !hasEnv(env, "PATH") {
			env = append(env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
		}
		if !hasEnv(env, "HOME") {
			env = append(env, "HOME="+home)
		}
		dir := s.img.WorkingDir
		if dir == "" {
			dir = "/"
		}
		return b.Run(b.ctx, Step{Rootfs: rootfs, Args: args, Env: env, Dir: dir, UID: o.uid, GID: o.gid, Text: text})
	})
}

// copyStep is a COPY or an ADD.
type copyStep struct {
	instructions.SourcesAndDest
	from, chown, chmod string
	unpack             bool
}

func (b *builder) copy(s *stage, text string, step copyStep) error {
	c := copier{src: b.context, ignore: b.ignore, hash: newHash(), owner: &owner{}, unpack: step.unpack}
	if step.chmod != "" {
		m, err := strconv.ParseUint(step.chmod, 8, 12)
		if err != nil {
			return unsupported("--chmod other than an octal mode")
		}
		mode := fileMode(uint32(m))
		c.mode = &mode
	}
	dest := step.DestPath
	if !path.IsAbs(dest) {
		dest = "/" + s.img.WorkingDir + "/" + dest
	}
	if base := path.Base(dest); base == "." || base == ".." {
		dest += "/"
	}

	// What it copies is in the step's key: an image's digest, or a hash of the context's files.
	var from *Image
	var what string
	if step.from != "" {
		var err error
		if from, err = b.image(step.from, s.index); err != nil {
			return err
		}
		what = from.Digest
	} else {
		if err := c.copy(step.SourcePaths, dest); err != nil {
			return err
		}
		what = hex.EncodeToString(c.hash.Sum(nil))
	}
	contents, err := json.Marshal(step.SourceContents)
	if err != nil {
		return err
	}
	return b.layer(s, text, hashKey(what, string(contents)), func(_ string, root *os.File) error {
		c := c
		c.dst, c.hash = root, newHash()
		if from != nil {
			dir := b.mountDir()
			defer workdir.Remove(dir)
			rootfs, err := b.store.Mount(dir, from)
			if err != nil {
				return err
			}
			if c.src, err = openRootfs(rootfs); err != nil {
				return err
			}
			defer c.src.Close()
			c.ignore, c.owner = nil, nil
		}
		if step.chown != "" {
			o, _, err := lookupUser(root, step.chown)
			if err != nil {
				return err
			}
			c.owner = &o
		}
		if err := c.copy(step.SourcePaths, dest); err != nil {
			return err
		}
		// The layer is kept for the files that were hashed first.
		if from == nil && hex.EncodeToString(c.hash.Sum(nil)) != what {
			return errChanged
		}
		for _, content := range step.SourceContents {
			if err := c.write(content.Path, content.Data, dest); err != nil {
				return err
			}
		}
		return nil
	})
}
