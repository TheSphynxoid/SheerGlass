package cli

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/volumeread"
)

// cp copies a file or a directory out of an app's volume. A file is
// written to the local path (inside it when it is a directory), never over
// an existing file. A directory arrives as a tar stream and is extracted
// into the local directory, which the archive cannot leave: entry names
// that are absolute, hold "..", or go through a symlink are refused, a
// symlink is made only when its target stays inside, modes are 0755 or
// 0644, and no existing file is overwritten. Nothing past --max is read.
func (c *CLI) cp(ctx context.Context, args []string) error {
	f := c.newFlags("cp", "cp <app>:<volume>/<path> <local path> [--max 2GiB]")
	maxFlag := f.String("max", "2GiB", "the most bytes to copy (at most 2GiB)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return f.usageError()
	}
	app, volume, p, err := parseCopySource(pos[0])
	if err != nil {
		return err
	}
	max, err := resolve.ParseBytes(*maxFlag)
	if err != nil || max <= 0 {
		return fmt.Errorf("--max %q is not a size like 500MiB or 2GiB", *maxFlag)
	}
	if max > api.DefaultCopyMax {
		return fmt.Errorf("--max %s is over the limit of 2GiB", *maxFlag)
	}
	dest := pos[1]
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	body, kind, err := cl.CopyOut(ctx, app, volume, p, max)
	if err != nil {
		return err
	}
	defer body.Close()
	r := &capReader{r: body, left: max, max: max}
	src := app + ":" + volume
	if p != "." {
		src += "/" + p
	}
	if kind == api.CopyFile {
		target, n, err := writeCopiedFile(dest, p, r)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.Stdout, "copied %s to %s (%s)\n", src, target, humanBytes(n))
		return nil
	}
	files, err := c.extractTar(dest, r)
	if err != nil {
		// Its text may hold a name from the volume (and the system's errors
		// quote one): kept on one line.
		return oneLineErr{err}
	}
	fmt.Fprintf(c.Stdout, "copied %s into %s (%d files, %s)\n", src, dest, files, humanBytes(max-r.left))
	return nil
}

// parseCopySource splits "<app>:<volume>/<path>" ("<app>:<volume>" for the
// whole volume). The path is cleaned after ".." is refused.
func parseCopySource(s string) (app, volume, p string, err error) {
	bad := fmt.Errorf("source %q must look like <app>:<volume>/<path>", s)
	app, rest, ok := strings.Cut(s, ":")
	if !ok || app == "" || rest == "" {
		return "", "", "", bad
	}
	volume, p, _ = strings.Cut(rest, "/")
	if volume == "" {
		return "", "", "", bad
	}
	for _, el := range strings.Split(p, "/") {
		if el == ".." {
			return "", "", "", fmt.Errorf("source %q: the path must not hold ..", s)
		}
	}
	if p = strings.TrimRight(p, "/"); p != "" {
		p = path.Clean(p)
	}
	if p, err = volumeread.CleanPath(p); err != nil {
		return "", "", "", fmt.Errorf("source %q: %v", s, err)
	}
	return app, volume, p, nil
}

// oneLineErr is err shown on one line, every control character in it
// escaped (termLine).
type oneLineErr struct{ err error }

func (e oneLineErr) Error() string { return termLine(e.err.Error()) }
func (e oneLineErr) Unwrap() error { return e.err }

// errOverMax is the error of a copy that sends more than --max.
var errOverMax = errors.New("the copy is over --max")

// capReader reads at most max bytes of r; a byte past them is errOverMax.
type capReader struct {
	r         io.Reader
	left, max int64
}

func (m *capReader) Read(p []byte) (int, error) {
	if m.left <= 0 {
		var b [1]byte
		for {
			n, err := m.r.Read(b[:])
			if n > 0 {
				return 0, fmt.Errorf("%w (%s); raise it with --max, up to 2GiB", errOverMax, humanBytes(m.max))
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if int64(len(p)) > m.left {
		p = p[:m.left]
	}
	n, err := m.r.Read(p)
	m.left -= int64(n)
	return n, err
}

// writeCopiedFile writes r to dest, or inside dest under the base name of
// the volume path p when dest is a directory. An existing file is never
// overwritten; a copy that fails leaves no file behind.
func writeCopiedFile(dest, p string, r io.Reader) (string, int64, error) {
	target := dest
	if fi, err := os.Stat(dest); err == nil && fi.IsDir() {
		target = filepath.Join(dest, path.Base(p))
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return "", 0, fmt.Errorf("%s exists; not overwriting it", target)
	}
	if err != nil {
		return "", 0, err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(target)
		return "", 0, fmt.Errorf("copy to %s: %w", target, err)
	}
	return target, n, nil
}

// extractTar extracts the tar stream r into the directory dest (made if
// missing) and returns how many files it wrote. It reads r to its end, so
// a stream cut short is an error even after the archive's last entry.
func (c *CLI) extractTar(dest string, r io.Reader) (int, error) {
	fi, err := os.Stat(dest)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(dest, 0o755); err != nil {
			return 0, err
		}
	case err != nil:
		return 0, err
	case !fi.IsDir():
		return 0, fmt.Errorf("%s exists and is not a directory: a directory is copied into a directory", dest)
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	files := 0
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return files, fmt.Errorf("reading the copy: %w", err)
		}
		name, err := entryName(h.Name)
		if err != nil {
			return files, err
		}
		if name == "." {
			continue
		}
		local := filepath.FromSlash(name)
		// The name is the volume's: shown with its control characters
		// escaped, on the line of the CLI's own that names it.
		shown, shownAt := termLine(name), termLine(filepath.Join(dest, local))
		if err := ensureParents(root, name); err != nil {
			return files, err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			fi, err := root.Lstat(local)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				if err := root.Mkdir(local, 0o755); err != nil {
					return files, fmt.Errorf("%s: %w", shown, err)
				}
			case err != nil:
				return files, fmt.Errorf("%s: %w", shown, err)
			case !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0:
				return files, fmt.Errorf("%s exists and is not a directory; not overwriting it", shownAt)
			}
		case tar.TypeReg:
			if err := writeEntry(root, local, h, tr); err != nil {
				return files, fmt.Errorf("%s: %w", shownAt, err)
			}
			files++
		case tar.TypeSymlink:
			if !symlinkInside(root, name, h.Linkname) {
				fmt.Fprintf(c.Stderr, "sheerglass: skipped symlink %s -> %q: its target is outside %s\n", shown, h.Linkname, termLine(dest))
				continue
			}
			if err := root.Symlink(filepath.FromSlash(h.Linkname), local); err != nil {
				if errors.Is(err, fs.ErrExist) {
					return files, fmt.Errorf("%s exists; not overwriting it", shownAt)
				}
				fmt.Fprintf(c.Stderr, "sheerglass: skipped symlink %s: %s\n", shown, termLine(err.Error()))
			}
		default:
			fmt.Fprintf(c.Stderr, "sheerglass: skipped %s: not a file, directory or symlink\n", shown)
		}
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return files, fmt.Errorf("reading the copy: %w", err)
	}
	return files, nil
}

// entryName checks a tar entry name and returns it cleaned (slash-separated,
// "." for the destination itself). Absolute names, names holding "..", a
// NUL byte or a backslash, and names that are not local on this system
// (a Windows drive or reserved name) are refused.
func entryName(raw string) (string, error) {
	refuse := func(why string) (string, error) {
		return "", fmt.Errorf("refusing the copy's entry %q: %s", raw, why)
	}
	switch {
	case raw == "":
		return refuse("empty name")
	case strings.ContainsRune(raw, 0):
		return refuse("it holds a NUL byte")
	case strings.Contains(raw, `\`):
		return refuse("it holds a backslash")
	case strings.HasPrefix(raw, "/"):
		return refuse("it is absolute")
	}
	for _, el := range strings.Split(raw, "/") {
		if el == ".." {
			return refuse("it holds ..")
		}
	}
	name := path.Clean(raw)
	if name != "." && !filepath.IsLocal(filepath.FromSlash(name)) {
		return refuse("it is not a plain path here")
	}
	return name, nil
}

// ensureParents makes the missing parent directories of name (0755) and
// refuses a parent that is a symlink or not a directory.
func ensureParents(root *os.Root, name string) error {
	dir := path.Dir(name)
	if dir == "." {
		return nil
	}
	prefix := ""
	for _, el := range strings.Split(dir, "/") {
		prefix = path.Join(prefix, el)
		local := filepath.FromSlash(prefix)
		fi, err := root.Lstat(local)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := root.Mkdir(local, 0o755); err != nil {
				return fmt.Errorf("%s: %w", prefix, err)
			}
		case err != nil:
			return fmt.Errorf("%s: %w", prefix, err)
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("refusing the copy's entry %q: it goes through the symlink %s", name, prefix)
		case !fi.IsDir():
			return fmt.Errorf("refusing the copy's entry %q: %s is not a directory", name, prefix)
		}
	}
	return nil
}

// writeEntry writes the regular file entry h from r as local, a new file:
// 0755 if any execute bit is set, else 0644. A partial file is removed.
func writeEntry(root *os.Root, local string, h *tar.Header, r io.Reader) error {
	mode := os.FileMode(0o644)
	if h.Mode&0o111 != 0 {
		mode = 0o755
	}
	f, err := root.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, fs.ErrExist) {
		return errors.New("exists; not overwriting it")
	}
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		root.Remove(local)
		return err
	}
	return nil
}

// symlinkInside reports whether a symlink name -> target made in root
// stays inside it: target is relative, its ".." elements all lead (they
// climb from name's directory, whose parents were checked to be real
// directories), the result is inside root, and no existing part of it is a
// symlink (which could lead anywhere).
func symlinkInside(root *os.Root, name, target string) bool {
	switch {
	case target == "", strings.ContainsRune(target, 0), strings.Contains(target, `\`),
		strings.HasPrefix(target, "/"), filepath.IsAbs(target), filepath.VolumeName(target) != "":
		return false
	}
	climbing := true
	for _, el := range strings.Split(target, "/") {
		switch {
		case el == ".." && !climbing:
			return false
		case el != "..":
			climbing = false
		}
	}
	resolved := path.Join(path.Dir(name), target)
	if resolved == "." {
		return true
	}
	if !filepath.IsLocal(filepath.FromSlash(resolved)) {
		return false
	}
	prefix := ""
	for _, el := range strings.Split(resolved, "/") {
		prefix = path.Join(prefix, el)
		fi, err := root.Lstat(filepath.FromSlash(prefix))
		if errors.Is(err, fs.ErrNotExist) {
			return true
		}
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			return false
		}
	}
	return true
}
