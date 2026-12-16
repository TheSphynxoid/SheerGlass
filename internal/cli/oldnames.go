package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// What the CLI does with an app's former name (api.CodeAppRenamed): it names
// the command to use now, and never acts on the other name by itself.

// oldNameRe finds the former name in the server's refusal. The text may be
// reworded one day: then no command is named.
var oldNameRe = regexp.MustCompile(`^"([a-z][a-z0-9-]*)" was renamed to `)

// commandNow is the command line args with the app's name now in place of
// the former one that ae refuses, "" when it cannot be told. It repeats the
// command's own words and the name alone: what else was typed may be a
// secret (an env value), and "..." stands for it.
func commandNow(args []string, ae *api.Error) string {
	m := oldNameRe.FindStringSubmatch(ae.Message)
	if m == nil || ae.RenamedTo == "" {
		return ""
	}
	words := []string{"sheerglass"}
	flags := false // past the first flag, an argument may be a flag's value
	for i, a := range args {
		if a == "--" {
			break
		}
		flag, val := "", a
		if f, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
			flag, val = f+"=", v
		}
		// The name alone, or before a resource, a secret or a volume
		// (<app>/<resource>, <app>:<volume>).
		rest, ok := strings.CutPrefix(val, m[1])
		if ok && (rest == "" || rest[0] == '/' || rest[0] == ':') {
			if i > 0 && strings.HasPrefix(args[i-1], "-") && !strings.Contains(args[i-1], "=") {
				words = append(words, args[i-1]) // the flag it may be the value of
			}
			words = append(words, flag+ae.RenamedTo+rest)
			if len(words)-1 < len(args) {
				words = append(words, "... (the rest as before)")
			}
			return strings.Join(words, " ")
		}
		if flags = flags || strings.HasPrefix(a, "-"); !flags {
			words = append(words, a)
		}
	}
	return ""
}

// deployName looks at the name of the spec raw (at path, read as app)
// before anything is built or sent. Under an app's former name the deploy is
// refused, unless newApp is set; on a terminal it first offers to change the
// name in the file, and returns the changed spec to go on with. It says when
// the deploy makes a new app. The server checks it all again.
func (c *CLI) deployName(ctx context.Context, cl *api.Client, path string, raw []byte, app *spec.App, newApp bool) ([]byte, *spec.App, error) {
	_, err := cl.App(ctx, app.Name)
	var ae *api.Error
	switch {
	case err == nil && newApp:
		return nil, nil, &api.Error{Status: http.StatusConflict, Code: api.CodeConflict,
			Message: fmt.Sprintf("there is an app called %s already; to deploy to it, leave out --new-app", app.Name)}
	case !errors.As(err, &ae) || ae.Status != http.StatusNotFound:
		return raw, app, nil // there is one, or the deploy itself tells
	case ae.Code != api.CodeAppRenamed || newApp:
		fmt.Fprintf(c.Stdout, "there is no deployed app called %s: this makes a new app\n", app.Name)
		return raw, app, nil
	case ae.RenamedTo == "" || !stdinIsTerminal(c.Stdin):
		refused := *ae
		if ae.RenamedTo != "" {
			refused.Message += fmt.Sprintf(".\nTo deploy to it, change the name in %s to %q (name: %s; ask first if the project isn't yours), then deploy again", path, ae.RenamedTo, ae.RenamedTo)
		}
		refused.Message += fmt.Sprintf(".\nOnly if a second, empty app called %q is wanted: sheerglass deploy --new-app", app.Name)
		return nil, nil, &refused
	}
	fmt.Fprintln(c.Stdout, ae.Message)
	if err := c.confirm(c.Stdout, fmt.Sprintf("change the name in %s to %s, and deploy to %s?", path, ae.RenamedTo, ae.RenamedTo)); err != nil {
		return nil, nil, err
	}
	if raw, err = c.changeSpecName(path, raw, ae.RenamedTo); err != nil {
		return nil, nil, err
	}
	app, err = spec.Parse(raw)
	return raw, app, err
}

// changeSpecName changes the name in the spec at path, read as raw, to name,
// and says so. The name's own characters alone change: every comment, quote
// and line end stays. A file that changed since raw was read is left alone.
func (c *CLI) changeSpecName(path string, raw []byte, name string) ([]byte, error) {
	byHand := fmt.Sprintf("change its name to %s by hand (name: %s)", name, name)
	out, err := spec.SetName(raw, name)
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
	_, err = f.Write(out)
	if err == nil {
		err = f.Truncate(int64(len(out)))
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("write %s: %w; check the file", path, err)
	}
	fmt.Fprintf(c.Stdout, "changed the name in %s to %s; the change still has to be committed\n", path, name)
	return out, nil
}
