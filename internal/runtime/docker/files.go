package docker

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Container files (model.File) live in <DataRoot>/platform/<container>/,
// which is bind-mounted read-only at the files' parent directory. The
// directory, not each file, is mounted so an atomic rename is seen inside
// the container. File contents are never logged or put in errors.

// fileSet is where a container's files are written and mounted.
type fileSet struct {
	dir     string // host directory
	mountAt string // container directory
}

// planFiles validates every container's files before anything changes and
// returns, for each container with files, its fileSet.
func planFiles(dataRoot string, cs []model.Container) (map[string]fileSet, error) {
	out := map[string]fileSet{}
	base := filepath.Clean(filepath.Join(dataRoot, "platform"))
	for _, c := range cs {
		if len(c.Files) == 0 {
			continue
		}
		if !filepath.IsAbs(dataRoot) {
			return nil, &containerErr{c.Name, fmt.Errorf("data root %q is not an absolute path; set data_root in agent.yaml", dataRoot)}
		}
		dir := filepath.Clean(filepath.Join(base, c.Name))
		if rel, err := filepath.Rel(base, dir); err != nil || rel != c.Name || strings.ContainsAny(c.Name, `/\`) {
			return nil, &containerErr{c.Name, fmt.Errorf("files directory is not inside %s", base)}
		}
		fset := fileSet{dir: dir}
		seen := map[string]bool{}
		for _, f := range c.Files {
			if !path.IsAbs(f.Path) || path.Clean(f.Path) != f.Path {
				return nil, &containerErr{c.Name, fmt.Errorf("file %q: path must be absolute and clean", f.Path)}
			}
			parent := path.Dir(f.Path)
			if parent == "/" {
				return nil, &containerErr{c.Name, fmt.Errorf("file %q: must be in a directory, not /", f.Path)}
			}
			if fset.mountAt == "" {
				fset.mountAt = parent
			} else if parent != fset.mountAt {
				return nil, &containerErr{c.Name, fmt.Errorf("files %q and %q: all files must be in one directory", fset.mountAt, f.Path)}
			}
			if seen[f.Path] {
				return nil, &containerErr{c.Name, fmt.Errorf("file %q appears twice", f.Path)}
			}
			seen[f.Path] = true
		}
		out[c.Name] = fset
	}
	return out, nil
}

// filesDirMode is the mode of a container's files directory. It is
// world-readable so that a container running as a non-root user (the
// OpenTelemetry collector runs as uid 10001) can read its files; a
// model.File never holds a secret value.
const filesDirMode fs.FileMode = 0o755

// writeFiles writes c's files into fset.dir (0755) and reports the paths
// (inside the container) whose content or mode changed. Each file gets its
// declared Mode, 0644 when none is set.
func writeFiles(c model.Container, fset fileSet) ([]string, error) {
	if err := os.MkdirAll(fset.dir, filesDirMode); err != nil {
		return nil, fmt.Errorf("files directory: %w", err)
	}
	if err := os.Chmod(fset.dir, filesDirMode); err != nil {
		return nil, fmt.Errorf("files directory: %w", err)
	}
	var changed []string
	for _, f := range c.Files {
		mode := fs.FileMode(f.Mode) & fs.ModePerm
		if mode == 0 {
			mode = 0o644
		}
		ch, err := writeFileAtomic(filepath.Join(fset.dir, path.Base(f.Path)), f.Content, mode)
		if err != nil {
			return changed, fmt.Errorf("file %s: %w", f.Path, err)
		}
		if ch {
			changed = append(changed, f.Path)
		}
	}
	return changed, nil
}

// writeFileAtomic replaces p with content and mode through a temporary file
// in the same directory and a rename, so readers see the old or the new
// file, never a partial one. A file with the same content is not rewritten
// (changed false); only its mode is set.
func writeFileAtomic(p string, content []byte, mode fs.FileMode) (changed bool, err error) {
	old, err := os.ReadFile(p)
	switch {
	case err == nil && bytes.Equal(old, content):
		return false, os.Chmod(p, mode)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".tmp-*")
	if err != nil {
		return false, err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		return false, err
	}
	if err = tmp.Chmod(mode); err != nil {
		return false, err
	}
	if err = tmp.Sync(); err != nil {
		return false, err
	}
	if err = tmp.Close(); err != nil {
		return false, err
	}
	if err = os.Rename(tmp.Name(), p); err != nil {
		return false, err
	}
	return true, nil
}
