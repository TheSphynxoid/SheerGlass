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
		if ae.RenamedTo != "" {
			refused.Message += fmt.Sprintf(".\nTo deploy to it, change the name in %s to %q (name: %s; ask first if the project isn't yours), then deploy again", path, ae.RenamedTo, ae.RenamedTo)
		}
		refused.Message += fmt.Sprintf(".\nOnly if a second, empty app called %q is wanted: the same command with --new-app", app.Name)
		return nil, nil, &refused
	}
	fmt.Fprintln(c.Stdout, ae.Message)
	if err := c.confirm(c.Stdout, fmt.Sprintf("change the name in %s to %s, and deploy to %s?", path, ae.RenamedTo, ae.RenamedTo)); err != nil {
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
// and line end stays. A file that changed since raw was read is left alone.
func changeSpecName(out io.Writer, path string, raw []byte, name string) ([]byte, error) {
	byHand := fmt.Sprintf("change its name to %s by hand (name: %s)", name, name)
	changed, err := spec.SetName(raw, name)
	if err != nil {
		// The cause may quote the file.
		return nil, fmt.Errorf("the name in %s can't be changed in place, so the file was left as it is; %s", path, byHand)
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, raw) {
		return nil, fmt.Errorf("%s changed meanwhile, so it was left as it is; %s", path, byHand)
	}
	// Written over, not replaced: its permissions, its owner and a link to
	// it stay.
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("%s was left as it is: %w; %s", path, err, byHand)
	}
	_, err = f.Write(changed)
	if err == nil {
		err = f.Truncate(int64(len(changed)))
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("write %s: %w; check the file", path, err)
	}
	fmt.Fprintf(out, "changed the name in %s to %s; the change still has to be committed\n", path, name)
	return changed, nil
}

// specFollows takes the project along after an app was renamed (or moved)
// from old to now: if the spec in this folder has the old name, it changes
// it, once told yes (or with yes), and else says what is left to do. The app
// has its new name whatever becomes of the file, so nothing here fails the
// command.
func (c *CLI) specFollows(out io.Writer, old, now string, yes, keep bool) {
	if old == now {
		return
	}
	left := fmt.Sprintf("left to do: the project's %s has to say name: %s; until then, its deploys are refused", SpecFile, now)
	path, err := filepath.Abs(SpecFile)
	if err != nil || keep {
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
	if !yes {
		if err := c.confirm(out, fmt.Sprintf("change the name in %s to %s too?", path, now)); err != nil {
			fmt.Fprintln(out, left)
			return
		}
	}
	if _, err := changeSpecName(out, path, raw, now); err != nil {
		fmt.Fprintf(out, "%v\n", err)
	}
}
