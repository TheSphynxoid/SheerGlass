package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// What the CLI does with an app's former name (api.Error.OldName): it names
// the command to use now, and never acts on the other name by itself.

// oldNameRe finds the former name in the server's refusal. The text may be
// reworded one day: then no command is named.
var oldNameRe = regexp.MustCompile(`^"([a-z][a-z0-9-]*)" was renamed to `)

// appFirstRe matches the usage of a command whose first argument is an app,
// or something of one (<app>/<resource>, <app>:<volume>).
var appFirstRe = regexp.MustCompile(`^[^<|]*<app>`)

// commandNow is the command that ran with the app's name now in place of the
// former one that ae refuses, "" when it cannot be told. Only the argument
// that names the app is replaced, or the value of --app or --from: the same
// word elsewhere (a folder, a service) means something else. It repeats the
// command's own words and the name alone: what else was typed may be a
// secret (an env value), and "..." stands for it.
func (c *CLI) commandNow(ae *api.Error) string {
	m := oldNameRe.FindStringSubmatch(ae.Message)
	if m == nil || ae.RenamedTo == "" || c.ran == nil {
		return ""
	}
	f, n := c.ran, len(c.args)-len(c.ran.args)
	if n < 1 || !slices.Equal(c.args[n:], f.args) {
		return ""
	}
	now := func(val string) (string, bool) {
		rest, ok := strings.CutPrefix(val, m[1])
		return ae.RenamedTo + rest, ok && (rest == "" || rest[0] == '/' || rest[0] == ':')
	}
	words := []string{} // the arguments before the app's, flags left out
	command := func(app ...string) string {
		out := strings.Join(slices.Concat([]string{"sheerglass"}, c.args[:n], words, app), " ")
		if len(words)+len(app) < len(f.args) {
			out += " ... (the rest as before)"
		}
		return out
	}
	first := appFirstRe.MatchString(f.usage) // the next argument is the app
	for i := 0; i < len(f.args) && f.args[i] != "--"; i++ {
		a := f.args[i]
		if len(a) < 2 || a[0] != '-' {
			if val, ok := now(a); ok && first {
				return command(val)
			}
			first, words = false, append(words, a)
			continue
		}
		name, val, inline := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if i+1 < len(f.args) && f.takesValue(f.args, i+1) {
			i++
			val = f.args[i]
		}
		// --from is another secret of an app, or in other commands a
		// folder or a backup target.
		val, ok := now(val)
		switch {
		case !ok || name != "app" && (name != "from" || !strings.Contains(f.usage, "--from <app>/")):
		case inline:
			return command("--" + name + "=" + val)
		default:
			return command("--"+name, val)
		}
	}
	return ""
}

// deployName looks at the name of the spec raw (at path, read as app)
// before anything is built or sent. Under an app's former name the deploy is
// refused, unless newApp is set, and the refusal says both ways on; on a
// terminal it first offers to change the name in the file, and returns the
// changed spec to go on with. It says when the deploy makes a new app. The
// server checks it all again.
func (c *CLI) deployName(ctx context.Context, cl *api.Client, path string, raw []byte, app *spec.App, newApp bool) ([]byte, *spec.App, error) {
	_, err := cl.App(ctx, app.Name)
	var ae *api.Error
	switch {
	case err == nil && newApp:
		return nil, nil, &api.Error{Status: http.StatusConflict, Code: api.CodeConflict,
			Message: fmt.Sprintf("there is an app called %s already; to deploy to it, leave out --new-app", app.Name)}
	case !errors.As(err, &ae) || ae.Status != http.StatusNotFound:
		return raw, app, nil // there is one, or the deploy itself tells
	case !ae.OldName || newApp:
		fmt.Fprintf(c.Stdout, "there is no deployed app called %s: this makes a new app\n", app.Name)
		return raw, app, nil
	case ae.RenamedTo == "" || !stdinIsTerminal(c.Stdin):
		refused := *ae
		advice := ""
		if ae.RenamedTo != "" {
			advice += fmt.Sprintf(".\nTo deploy to it, change the name in %s to %q (name: %s; ask first if the project isn't yours), then deploy again", path, ae.RenamedTo, ae.RenamedTo)
		}
		advice += fmt.Sprintf(".\nOnly if a second, empty app called %q is wanted: the same command with --new-app", app.Name)
		return nil, nil, &adviceErr{err: &refused, advice: advice}
	}
	fmt.Fprintln(c.Stdout, ae.Message)
	if err := c.confirm(c.Stdout, fmt.Sprintf("The app was renamed on %s, in one organisation only: if the project is also deployed elsewhere as %s, leave it. Change the name in %s to %s, and deploy to %s?",
		cl.BaseURL, app.Name, path, ae.RenamedTo, ae.RenamedTo)); err != nil {
		return nil, nil, err
	}
	if raw, err = changeSpecName(c.Stdout, path, raw, ae.RenamedTo); err != nil {
		return nil, nil, err
	}
	app, err = spec.Parse(raw)
	return raw, app, err
}

// changeSpecName changes the name in the spec at path, read as raw, to name,
// and says so. The name's own characters alone change: every comment, quote
// and line end stays. The file is replaced whole or not at all, and left
// alone when it changed since raw was read, may not be written, or is a link
// to something outside its folder.
func changeSpecName(out io.Writer, path string, raw []byte, name string) ([]byte, error) {
	byHand := fmt.Sprintf("change its name to %s by hand (name: %s)", name, name)
	changed, err := spec.SetName(raw, name)
	if err != nil {
		// The cause may quote the file.
		return nil, fmt.Errorf("the name in %s can't be changed in place, so the file was left as it is; %s", path, byHand)
	}
	real, err := insideFolder(path)
	if err == nil {
		err = replaceFile(real, raw, changed)
	}
	if err != nil {
		return nil, fmt.Errorf("%s was left as it is: %w; %s", path, err, byHand)
	}
	fmt.Fprintf(out, "changed the name in %s to %s; the change still has to be committed\n", path, name)
	return changed, nil
}

// insideFolder is the file that path names, links followed, if that is in
// path's own folder or below it.
func insideFolder(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	folder, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	if rel, err := filepath.Rel(folder, real); err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("it is a link to a file outside the project's folder")
	}
	return real, nil
}

// replaceFile replaces the file at path, which holds was, with one that
// holds now and has its permissions and group: whole, by a rename, or not at
// all.
func replaceFile(path string, was, now []byte) (err error) {
	// Opened for writing, so that a file that may not be written stays,
	// though its folder would let it be replaced.
	old, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	info, err := old.Stat()
	if err := errors.Join(err, old.Close()); err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("it is not a regular file")
	}
	// Beside it, so that the new file takes the folder's inherited access
	// rules (a default ACL, Windows' inherited entries) as the old one had
	// them; a file moved in from elsewhere keeps that place's.
	return replaceFrom(filepath.Dir(path), path, info, was, now)
}

// tmpPrefix starts the name of the temporary file written beside a spec; the
// docs say that one a crash left can be deleted.
const tmpPrefix = ".sheerglass-tmp-"

// replaceFrom writes now to a temporary file in dir, with the permissions and
// group of old, and renames it to path if path still holds was.
func replaceFrom(dir, path string, old os.FileInfo, was, now []byte) (err error) {
	tmp, err := os.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	_, err = tmp.Write(now)
	// On the open file, not its path, which another could swap for a link.
	// The group first: a change of group may take away a mode's bits.
	if err == nil {
		err = keepGroup(tmp, old)
	}
	if err == nil {
		err = tmp.Chmod(old.Mode().Perm())
	}
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, was) {
		return errors.New("it changed meanwhile")
	}
	return renameSpec(tmp.Name(), path)
}

// renameSpec puts the new spec in place; a test sees what it is given.
var renameSpec = os.Rename

// specFollows takes the project along after an app was renamed (or moved)
// from old to now on server: if the spec in this folder has the old name, it
// changes it with update (--update-spec), or once told yes on a terminal when
// ask is set, and else says what is left to do. The file doesn't say which
// servers or organisations it is deployed to: one that still has the old name
// would get a second app from the changed file, so --yes alone never changes
// it. The app has its new name whatever becomes of the file, so nothing here
// fails the command.
func (c *CLI) specFollows(out io.Writer, server, old, now string, update, ask bool) {
	if old == now {
		return
	}
	left := fmt.Sprintf("left to do: change the name in the project's %s to %s (name: %s) and commit it; a deploy under %s does not reach this app, and may reach another one", SpecFile, now, now, old)
	path, err := filepath.Abs(SpecFile)
	if err != nil {
		fmt.Fprintln(out, left)
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(out, left)
		return
	}
	if app, err := spec.Parse(raw); err != nil || app.Name != old {
		fmt.Fprintln(out, left)
		return
	}
	if !update {
		if !ask || !stdinIsTerminal(c.Stdin) || c.confirm(out, fmt.Sprintf("%s has the old name. The app was renamed on %s, in one organisation only: if the project is also deployed elsewhere as %s, leave it. Change the name in the file to %s?", path, server, old, now)) != nil {
			fmt.Fprintln(out, left)
			return
		}
	}
	if _, err := changeSpecName(out, path, raw, now); err != nil {
		fmt.Fprintln(out, err)
	}
}

// adviceErr is the server's refusal with the CLI's own advice after it, on
// lines of its own: only the server's words are kept to one line when shown.
type adviceErr struct {
	err    *api.Error
	advice string
}

func (e *adviceErr) Error() string { return e.err.Error() + e.advice }
func (e *adviceErr) Unwrap() error { return e.err }
