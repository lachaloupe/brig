package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lachaloupe/brig/internal/image"
	"github.com/lachaloupe/cli"
)

// defaultSource is brig's own repository, as of brig's release: what a later one says a sandbox may do comes with that one.
func defaultSource() string {
	return "https://raw.githubusercontent.com/lachaloupe/brig/" + cmp.Or(cli.Version, "main")
}

type InstallArgs struct {
	// Name of the profile.
	//cli:arg
	//cli:required
	Name string

	// Directory or https URL to take profiles/NAME.yaml from, and images/IMAGE/, the recipe of its image: brig's repository by default, or $BRIG_SOURCE.
	Source string

	// Replace a profile or a recipe with changes of yours.
	Force bool
}

// RunInstall installs a profile, and the recipe of its image, in brig's configuration, or their new version.
func RunInstall(ctx context.Context, args InstallArgs) error {
	return install(ctx, args, cli.Stdout(ctx))
}

// install installs args.Name, and tells w what it installed.
func install(ctx context.Context, args InstallArgs, w io.Writer) error {
	src := source(args.Source)
	parts, err := src.profile(ctx, args.Name)
	if err != nil {
		return err
	}
	// Nothing is written unless all of it can be.
	installed, err := loadInstalled()
	if err != nil {
		return err
	}
	for _, p := range parts {
		if p.state(installed[p.path]) == changed && !args.Force {
			return fmt.Errorf("%s isn't as brig installed it, nor as %s has it: --force replaces it", p.path, src)
		}
	}
	// The recipe first: a profile without it would run a registry's image of that name.
	for _, p := range slices.Backward(parts) {
		state := "unchanged"
		if p.state("") != same {
			if err := p.write(); err != nil {
				return err
			}
			state = "installed"
		}
		installed[p.path] = digest(p.files)
		if err := installed.save(); err != nil {
			return err
		}
		fmt.Fprintf(w, "%s: %s\n", p.path, state)
		for _, name := range slices.Sorted(maps.Keys(p.files)) {
			fmt.Fprintf(w, "  sha256:%x  %s\n", sha256.Sum256(p.files[name].content), path.Join(filepath.Base(p.path), name))
		}
	}
	return nil
}

// A source has profiles, and their images' recipes: a directory, or an https URL.
type source string

func (s source) String() string {
	s = source(strings.TrimRight(string(s), "/"))
	if s == "" {
		s = source(strings.TrimRight(os.Getenv("BRIG_SOURCE"), "/"))
	}
	if s == "" {
		s = source(defaultSource())
	}
	return string(s)
}

func (s source) remote() bool { return strings.Contains(s.String(), "://") }

// maxSource is the most that a file of a source holds.
const maxSource = 1 << 20

// maxCopied is how many files a recipe at a URL may copy.
const maxCopied = 64

// sourceFile is a file of a profile or a recipe.
type sourceFile struct {
	content []byte
	exec    bool
}

func (f sourceFile) equal(g sourceFile) bool {
	return f.exec == g.exec && bytes.Equal(f.content, g.content)
}

// part is a profile, a file, or a recipe, a directory, as a source has it.
type part struct {
	// path is where it is installed.
	path string
	// files are its files, by their path in it: "." for a profile's own.
	files map[string]sourceFile
}

// profile is the profile name, and the recipe of its image if s has one.
func (s source) profile(ctx context.Context, name string) ([]part, error) {
	if !profileNameRE.MatchString(name) {
		return nil, fmt.Errorf("%q isn't a profile's name: lowercase letters, digits, - and _", name)
	}
	dirs, err := configDirs()
	if err != nil {
		return nil, err
	}
	file := "profiles/" + name + ".yaml"
	f, err := s.read(ctx, file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("no profile %s in %s", name, s)
	}
	if err != nil {
		return nil, err
	}
	p, err := parseProfile(name, f.content)
	if err != nil {
		return nil, fmt.Errorf("%s/%s: %w", s, file, err)
	}
	parts := []part{{filepath.Join(dirs[0], file), map[string]sourceFile{".": f}}}
	if img := p.flag("image"); image.IsName(img) {
		files, err := s.recipe(ctx, "images/"+img)
		if err != nil {
			return nil, err
		}
		if files != nil {
			parts = append(parts, part{filepath.Join(dirs[0], "images", img), files})
		}
	}
	return parts, nil
}

// recipe is the files of the recipe in dir, or nil if s has none.
// A URL lists no directory: there, it is the Dockerfile, .dockerignore, and the files that the Dockerfile copies.
func (s source) recipe(ctx context.Context, dir string) (map[string]sourceFile, error) {
	dockerfile, err := s.read(ctx, dir+"/Dockerfile")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !s.remote() {
		return readTree(filepath.Join(s.String(), dir))
	}
	files := map[string]sourceFile{"Dockerfile": dockerfile}
	if f, err := s.read(ctx, dir+"/.dockerignore"); err == nil {
		files[".dockerignore"] = f
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	copied, err := image.Sources(dockerfile.content)
	if err != nil {
		return nil, fmt.Errorf("%s/%s/Dockerfile: %w", s, dir, err)
	}
	if len(copied) > maxCopied {
		return nil, fmt.Errorf("%s/%s/Dockerfile copies %d files, more than %d: install from a directory", s, dir, len(copied), maxCopied)
	}
	for _, name := range copied {
		clean := strings.TrimPrefix(path.Clean("/"+name), "/")
		if clean == "" || strings.ContainsAny(clean, `*?[\$%#`) {
			return nil, fmt.Errorf("%s/%s/Dockerfile copies %s, which a URL can't list: install from a directory", s, dir, name)
		}
		if files[clean], err = s.read(ctx, dir+"/"+clean); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// read reads the file name of s.
func (s source) read(ctx context.Context, name string) (sourceFile, error) {
	if !s.remote() {
		return readFile(filepath.Join(s.String(), name))
	}
	url := s.String() + "/" + name
	if !strings.HasPrefix(url, "https://") {
		return sourceFile{}, fmt.Errorf("%s: want a directory, or an https URL", s)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return sourceFile{}, err
	}
	resp, err := httpsOnly.Do(req)
	if err != nil {
		return sourceFile{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return sourceFile{}, fmt.Errorf("%s: %w", url, fs.ErrNotExist)
	default:
		return sourceFile{}, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := readAtMost(resp.Body)
	if err != nil {
		return sourceFile{}, fmt.Errorf("%s: %w", url, err)
	}
	return sourceFile{content: b}, nil
}

// httpsOnly follows no redirect to anything but HTTPS.
var httpsOnly = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 10 {
			return fmt.Errorf("refused a redirect to %s", req.URL.Redacted())
		}
		return nil
	},
}

func readAtMost(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSource+1))
	if err == nil && len(b) > maxSource {
		err = fmt.Errorf("more than %d bytes", maxSource)
	}
	return b, err
}

func readFile(name string) (sourceFile, error) {
	fi, err := os.Stat(name)
	if err != nil {
		return sourceFile{}, err
	}
	if !fi.Mode().IsRegular() {
		return sourceFile{}, fmt.Errorf("%s isn't a regular file", name)
	}
	f, err := os.Open(name)
	if err != nil {
		return sourceFile{}, err
	}
	defer f.Close()
	b, err := readAtMost(f)
	if err != nil {
		return sourceFile{}, fmt.Errorf("%s: %w", name, err)
	}
	return sourceFile{b, fi.Mode()&0o100 != 0}, nil
}

// readTree is the files of the directory, or the file, at root, by their path in it.
func readTree(root string) (map[string]sourceFile, error) {
	files := map[string]sourceFile{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s isn't a regular file", p)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files[rel], err = readFile(p)
		return err
	})
	return files, err
}

const (
	missing = iota
	same
	// outdated is as brig installed it, from another version of the source.
	outdated
	changed
)

// state says whether p is installed, and as it is, or else as the digest installed says.
func (p part) state(installed string) int {
	if _, err := os.Lstat(p.path); errors.Is(err, fs.ErrNotExist) {
		return missing
	}
	files, err := readTree(p.path)
	switch {
	case err != nil:
		return changed
	case maps.EqualFunc(files, p.files, sourceFile.equal):
		return same
	case digest(files) == installed:
		return outdated
	}
	return changed
}

// digest is that of files, with their names.
func digest(files map[string]sourceFile) string {
	h := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f := files[name]
		fmt.Fprintf(h, "%q %t %x\n", name, f.exec, sha256.Sum256(f.content))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// installs are the digests of what brig installed, by its path: what is still so has no change of the user's.
type installs map[string]string

func installsPath() (string, error) {
	dirs, err := configDirs()
	if err != nil {
		return "", err
	}
	return filepath.Join(dirs[0], "installed.json"), nil
}

func loadInstalled() (installs, error) {
	path, err := installsPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return installs{}, nil
	}
	if err != nil {
		return nil, err
	}
	all := installs{}
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return all, nil
}

func (all installs) save() error {
	path, err := installsPath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// write installs p whole, in place of what is there.
func (p part) write() error {
	dir := filepath.Dir(p.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, ".install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	fresh := filepath.Join(tmp, "new")
	for name, f := range p.files {
		mode := fs.FileMode(0o644)
		if f.exec {
			mode = 0o755
		}
		file := filepath.Join(fresh, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(file, f.content, mode); err != nil {
			return err
		}
	}
	old := filepath.Join(tmp, "old")
	if err := os.Rename(p.path, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(fresh, p.path); err != nil {
		return errors.Join(err, os.Rename(old, p.path))
	}
	return nil
}
