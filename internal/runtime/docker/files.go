package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Container files (model.File) live in <DataRoot>/platform/<container>/,
// which is bind-mounted read-only at the files' parent directory. The
// directory, not each file, is mounted so an atomic rename is seen inside
// the container. File contents are never logged or put in errors.
//
// A roll's new container gets a directory of its own,
// <DataRoot>/platform/<container>@<suffix>/ ('@' is never in a container
// name, so no other container's directory looks like one), so the old
// container, kept when the roll fails, never sees the new files. The
// container keeps that directory under its own name: a container's files
// are always written to the directory its mount points at (mountedDir).
// Once a roll is done, and at the end of each apply (sweepFiles), the
// directories of a container that nothing mounts any more are removed.

// fileSet is where a container's files are written and mounted. priorDir
// is the plain directory of the name a container had before a live rename
// in this apply: the renamed container still mounts it, and it is still
// that container's own.
type fileSet struct {
	dir      string // host directory
	mountAt  string // container directory
	priorDir string
}

// rollDir is the files directory of a roll's new container: fset.dir with
// "@<suffix>". The zero fileSet (no files) stays so.
func (fset fileSet) rollDir(suffix string) fileSet {
	if fset.dir != "" {
		fset.dir += "@" + suffix
	}
	return fset
}

// ownDir reports whether src is one of the files directories of the
// container whose plain directory is dir (or, renamed in this apply,
// priorDir): that directory itself, or it with "@<suffix>".
func (fset fileSet) ownDir(src string) bool {
	if fset.dir == "" {
		return false
	}
	src = filepath.Clean(src)
	for _, dir := range []string{fset.dir, fset.priorDir} {
		if dir == "" {
			continue
		}
		if src == dir {
			return true
		}
		rest, ok := strings.CutPrefix(src, dir+"@")
		if ok && rest != "" && !strings.ContainsAny(rest, `/\`) {
			return true
		}
	}
	return false
}

// mountedDir is fset with dir set to the files directory mounted at
// fset.mountAt among ms (the mounts a container was created with,
// createdMounts), and true; or fset as planned (<container>/), and false,
// when none of the container's directories is mounted there.
func mountedDir(ms []mount.Mount, fset fileSet) (fileSet, bool) {
	for _, m := range ms {
		if m.Type == mount.TypeBind && m.Target == fset.mountAt && fset.ownDir(m.Source) {
			fset.dir = filepath.Clean(m.Source)
			return fset, true
		}
	}
	return fset, false
}

// createdMounts are the mounts container id was created with, their
// sources as given. The listing's (and the inspect's) mount points are
// not used: Docker Desktop reports a bind's source there by another path.
func (d *Driver) createdMounts(ctx context.Context, id string) ([]mount.Mount, error) {
	r, err := d.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return nil, err
	}
	if r.Container.HostConfig == nil {
		return nil, nil
	}
	return r.Container.HostConfig.Mounts, nil
}

// sweepFiles removes the files directories of cs's containers that no
// container mounts, once the managed container that holds the name mounts
// one of its own (mountedDir): those a finished roll left behind, a roll
// that stopped before it began, or a crash. It fails closed:
//   - A directory any listed container mounts, managed or not, stays. An
//     unmanaged container is only read from the listing, never inspected.
//   - Each managed container with a mount is inspected for the mounts it
//     was created with; an error other than NotFound stops the sweep.
//   - A mount of the platform directory itself stops the sweep.
//   - A name whose holder mounts none of its directories, or has no
//     holder, keeps every directory.
//
// Nothing here fails the apply: a directory that cannot be removed is
// reported in an event.
func (d *Driver) sweepFiles(ctx context.Context, files map[string]fileSet, event func(string, ...any)) {
	if len(files) == 0 {
		return
	}
	base := filepath.Clean(filepath.Join(d.DataRoot, "platform"))
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	extra := map[string][]string{} // container name -> its directories
	for _, e := range entries {
		owner, _, _ := strings.Cut(e.Name(), "@")
		if _, ok := files[owner]; ok && e.IsDir() {
			extra[owner] = append(extra[owner], filepath.Join(base, e.Name()))
		}
	}
	maps.DeleteFunc(extra, func(_ string, dirs []string) bool { return len(dirs) < 2 })
	if len(extra) == 0 {
		return
	}
	list, err := d.listContainers(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		event("files directories were not swept: list containers: %v", err)
		return
	}
	mounted := map[string]bool{} // directories in base that a container mounts
	escapes := func(rel string) bool { return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) }
	// note records src, the source of one of container name's mounts, when
	// it is in base. It reports false, with an event, when src is base
	// itself: then every directory is mounted. A directory above base (a
	// monitoring agent's /) does not count: it is not a use of the files.
	note := func(name, src string) bool {
		if !filepath.IsAbs(src) {
			return true // a volume's name, or a path from another host
		}
		rel, err := filepath.Rel(base, filepath.Clean(src))
		switch {
		case err != nil || escapes(rel):
			return true
		case rel == ".":
			event("files directories were not swept: container %s mounts %s", name, base)
			return false
		}
		first, _, _ := strings.Cut(rel, string(filepath.Separator))
		mounted[filepath.Join(base, first)] = true
		return true
	}
	holder := map[string][]mount.Mount{}
	for _, c := range list.Items {
		name := containerName(c)
		for _, m := range c.Mounts {
			if !note(name, m.Source) {
				return
			}
		}
		if !isManaged(c.Labels, d.Selector) || len(c.Mounts) == 0 {
			continue // an unmanaged container is never inspected
		}
		ms, err := d.createdMounts(ctx, c.ID)
		if cerrdefs.IsNotFound(err) {
			continue
		}
		if err != nil {
			event("files directories were not swept: inspect %s: %v", name, err)
			return
		}
		for _, m := range ms {
			if !note(name, m.Source) {
				return
			}
		}
		holder[name] = ms
	}
	for _, name := range slices.Sorted(maps.Keys(extra)) {
		if _, ok := mountedDir(holder[name], files[name]); !ok {
			continue
		}
		for _, dir := range extra[name] {
			if mounted[dir] {
				continue
			}
			if err := os.RemoveAll(dir); err != nil {
				event("files directory %s of container %s was not removed: %v", dir, name, err)
				continue
			}
			event("removed files directory %s of container %s (no container mounts it)", dir, name)
		}
	}
}

// planFiles is planFilesEach with the first container refused, in the
// order of cs, as its error.
func planFiles(dataRoot string, cs []model.Container) (map[string]fileSet, error) {
	out, refused, err := planFilesEach(dataRoot, cs)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if err := refused[c.Name]; err != nil {
			return nil, err
		}
	}
	return out, nil
}

// planFilesEach validates every container's name and files before anything
// changes and returns, for each container with files, its fileSet, and for
// each refused why (Apply holds back its app). A name becomes a directory
// under <DataRoot>/platform, so one that is empty, . or .., or holds a path
// separator, is refused whether or not the container has files: the agent
// does not rely on the server's names. The error is the node's: a data
// root that is not absolute.
func planFilesEach(dataRoot string, cs []model.Container) (map[string]fileSet, map[string]error, error) {
	refused := map[string]error{}
	for _, c := range cs {
		if c.Name == "" || c.Name == "." || c.Name == ".." || strings.ContainsAny(c.Name, `/\`) {
			refused[c.Name] = &containerErr{c.Name, fmt.Errorf("container name %q is not a single path element", c.Name)}
		}
	}
	out := map[string]fileSet{}
	base := filepath.Clean(filepath.Join(dataRoot, "platform"))
	for _, c := range cs {
		if len(c.Files) == 0 || refused[c.Name] != nil {
			continue
		}
		if !filepath.IsAbs(dataRoot) {
			return nil, nil, &containerErr{c.Name, fmt.Errorf("data root %q is not an absolute path; set data_root in agent.yaml", dataRoot)}
		}
		fset, err := planFileSet(base, c)
		if err != nil {
			refused[c.Name] = err
			continue
		}
		out[c.Name] = fset
	}
	return out, refused, nil
}

// planFileSet is c's fileSet under base, or why c's files are refused.
func planFileSet(base string, c model.Container) (fileSet, error) {
	dir := filepath.Clean(filepath.Join(base, c.Name))
	if rel, err := filepath.Rel(base, dir); err != nil || rel != c.Name || strings.ContainsAny(c.Name, `/\`) {
		return fileSet{}, &containerErr{c.Name, fmt.Errorf("files directory is not inside %s", base)}
	}
	fset := fileSet{dir: dir}
	seen := map[string]bool{}
	for _, f := range c.Files {
		if !path.IsAbs(f.Path) || path.Clean(f.Path) != f.Path {
			return fileSet{}, &containerErr{c.Name, fmt.Errorf("file %q: path must be absolute and clean", f.Path)}
		}
		parent := path.Dir(f.Path)
		if parent == "/" {
			return fileSet{}, &containerErr{c.Name, fmt.Errorf("file %q: must be in a directory, not /", f.Path)}
		}
		if fset.mountAt == "" {
			fset.mountAt = parent
		} else if parent != fset.mountAt {
			return fileSet{}, &containerErr{c.Name, fmt.Errorf("files %q and %q: all files must be in one directory", fset.mountAt, f.Path)}
		}
		if seen[f.Path] {
			return fileSet{}, &containerErr{c.Name, fmt.Errorf("file %q appears twice", f.Path)}
		}
		seen[f.Path] = true
	}
	return fset, nil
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
