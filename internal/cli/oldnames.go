package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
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

// deployName looks at the name of the spec at path before anything is built
// or sent. Under an app's former name the deploy is refused, unless newApp is
// set, and the refusal says both ways on. It says when the deploy makes a new
// app. The server checks it all again.
func (c *CLI) deployName(ctx context.Context, cl *api.Client, path, name string, newApp bool) error {
	_, err := cl.App(ctx, name)
	var ae *api.Error
	switch {
	case err == nil && newApp:
		return &api.Error{Status: http.StatusConflict, Code: api.CodeConflict,
			Message: fmt.Sprintf("there is an app called %s already; to deploy to it, leave out --new-app", name)}
	case !errors.As(err, &ae) || ae.Status != http.StatusNotFound:
		return nil // there is one, or the deploy itself tells
	case !ae.OldName || newApp:
		fmt.Fprintf(c.Stdout, "there is no deployed app called %s: this makes a new app\n", name)
		return nil
	}
	refused := *ae
	if ae.RenamedTo != "" {
		refused.Message += fmt.Sprintf(".\nTo deploy to it, change the name in %s to %q (name: %s; ask first if the project isn't yours), then deploy again", path, ae.RenamedTo, ae.RenamedTo)
	}
	refused.Message += fmt.Sprintf(".\nOnly if a second, empty app called %q is wanted: the same command with --new-app", name)
	return &refused
}
