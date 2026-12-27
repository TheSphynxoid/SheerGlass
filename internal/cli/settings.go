package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

const settingsUsage = "usage: sheerglass settings list|get|set|reset|explain"

func (c *CLI) settings(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return c.settingsList(ctx, args[1:])
		case "get":
			return c.settingsGet(ctx, args[1:])
		case "set":
			return c.settingsSet(ctx, args[1:])
		case "reset":
			return c.settingsReset(ctx, args[1:])
		case "explain":
			return c.settingsExplain(ctx, args[1:])
		}
	}
	return unknownSub(args, errors.New(settingsUsage))
}

// showValue renders a setting's value for a table cell or a get.
func showValue(v api.SettingView) string {
	if v.Secret || v.Masked {
		if v.Set {
			return "set"
		}
		return "unset"
	}
	if v.Required && v.Source == "default" {
		return "(required, unset)"
	}
	return rawText(v.Value)
}

// rawText shows a JSON value; strings lose their quotes.
func rawText(r json.RawMessage) string {
	if len(r) == 0 || string(r) == "null" {
		return "-"
	}
	var s string
	if json.Unmarshal(r, &s) == nil {
		return orDash(s)
	}
	return string(r)
}

func (c *CLI) settingsList(ctx context.Context, args []string) error {
	f := c.newFlags("settings list", "settings list [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	resp, err := cl.Settings(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, resp)
	}
	tw := newTable(c.Stdout)
	fmt.Fprintln(tw, "KEY\tVALUE\tSOURCE\tAPPLY")
	for _, v := range resp.Settings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", v.Key, showValue(v), v.Source, v.Apply)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(resp.Ignored) > 0 {
		fmt.Fprintf(c.Stdout, "\nignored keys in sheerglassd.yaml (now set here; remove them): %s\n", strings.Join(resp.Ignored, ", "))
	}
	return nil
}

func (c *CLI) settingsGet(ctx context.Context, args []string) error {
	f := c.newFlags("settings get", "settings get <key> [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	v, err := cl.Setting(ctx, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, v)
	}
	fmt.Fprintln(c.Stdout, showValue(*v))
	return nil
}

func (c *CLI) settingsExplain(ctx context.Context, args []string) error {
	f := c.newFlags("settings explain", "settings explain <key>")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	v, err := cl.Setting(ctx, pos[0])
	if err != nil {
		return err
	}
	def := "required"
	if !v.Required && !v.Secret {
		def = rawText(v.Default)
	} else if v.Secret {
		def = "none (secret)"
	}
	fmt.Fprintf(c.Stdout, "key:     %s\ngroup:   %s\nscope:   %s\napply:   %s\ndefault: %s\nexample: %s\n\n%s\n",
		v.Key, v.Group, v.Scope, v.Apply, def, orDash(v.Example), v.Explain)
	return nil
}

// encodeSetting turns the text after "=" into JSON by the setting's type.
// An unknown type is an error, never a string.
func encodeSetting(v api.SettingView, text string) (json.RawMessage, error) {
	bad := func(want string) error {
		return fmt.Errorf("%s: %q is not %s", v.Key, text, want)
	}
	switch v.Type {
	case "string":
		b, _ := json.Marshal(text)
		return b, nil
	case "int":
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return nil, bad("a whole number")
		}
		return json.RawMessage(strconv.FormatInt(n, 10)), nil
	case "bool":
		if text != "true" && text != "false" {
			return nil, bad("true or false")
		}
		return json.RawMessage(text), nil
	case "list", "map":
		var x any
		if err := json.Unmarshal([]byte(text), &x); err != nil {
			return nil, bad("JSON text")
		}
		_, isList := x.([]any)
		_, isMap := x.(map[string]any)
		if (v.Type == "list" && !isList) || (v.Type == "map" && !isMap) {
			return nil, bad("a JSON " + map[string]string{"list": "array", "map": "object"}[v.Type])
		}
		return json.RawMessage(text), nil
	}
	return nil, fmt.Errorf("%s has type %q, which this sheerglass does not know; upgrade it", v.Key, v.Type)
}

// views fetches every setting by key.
func settingViews(ctx context.Context, cl *api.Client) (map[string]api.SettingView, error) {
	resp, err := cl.Settings(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[string]api.SettingView, len(resp.Settings))
	for _, v := range resp.Settings {
		m[v.Key] = v
	}
	return m, nil
}

// sameGroup refuses keys from more than one group.
func sameGroup(keys []string, views map[string]api.SettingView) error {
	group := ""
	for _, k := range keys {
		g := views[k].Group
		if group != "" && g != group {
			return fmt.Errorf("one save covers one group: %s and %s are in different groups; run one command for each group", group, g)
		}
		group = g
	}
	return nil
}

// errSettingSecretArgv never repeats the value.
func errSettingSecretArgv(key string) error {
	return fmt.Errorf("%s is secret: name it without =<value> and pipe the value on stdin", key)
}

func (c *CLI) settingsSet(ctx context.Context, args []string) error {
	usage := "settings set [--dry-run] [--accept-stop <domain>,...] <key>=<value>... | <secret-key>"
	f := c.newFlags("settings set", usage)
	dry := f.Bool("dry-run", false, "report what the save would do and save nothing")
	accept := f.String("accept-stop", "", acceptStopUsage)
	pos, err := f.parse(args)
	if errors.Is(err, errHelpShown) {
		return err
	}
	if err != nil || len(pos) == 0 {
		return f.usageError()
	}
	// Secrets are refused before any request, so a value on argv goes
	// nowhere.
	for _, a := range pos {
		if key, _, ok := strings.Cut(a, "="); ok {
			if e, known := settings.Lookup(key); known && e.Secret {
				return errSettingSecretArgv(key)
			}
		}
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	views, err := settingViews(ctx, cl)
	if err != nil {
		return err
	}
	type item struct {
		key, text string
		bare      bool
	}
	var items []item
	var keys []string
	bareSecret := ""
	for _, a := range pos {
		key, text, hasValue := strings.Cut(a, "=")
		v, ok := views[key]
		if !ok {
			return fmt.Errorf("unknown setting %q; run sheerglass settings list", key)
		}
		if v.ReadOnly {
			if e, known := settings.Lookup(key); known && e.Action != "" {
				return fmt.Errorf("%s is read-only; use `%s`", key, e.Action)
			}
			return fmt.Errorf("%s is read-only", key)
		}
		switch {
		case v.Secret && hasValue:
			return errSettingSecretArgv(key)
		case v.Secret:
			if bareSecret != "" {
				return errors.New("only one secret per command: stdin carries one value; run settings set again for " + key)
			}
			bareSecret = key
		case !hasValue:
			return fmt.Errorf("%s is not secret: give it a value as %s=<value>", key, key)
		}
		items = append(items, item{key, text, !hasValue})
		keys = append(keys, key)
	}
	if err := sameGroup(keys, views); err != nil {
		return err
	}
	values := make(map[string]json.RawMessage, len(items))
	for _, it := range items {
		if _, dup := values[it.key]; dup {
			return fmt.Errorf("%s is given twice", it.key)
		}
		if it.bare {
			continue
		}
		raw, err := encodeSetting(views[it.key], it.text)
		if err != nil {
			return err
		}
		values[it.key] = raw
	}
	if bareSecret != "" {
		s, err := c.readSecret(bareSecret)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(s)
		values[bareSecret] = b
	}
	return c.saveSettings(ctx, cl, api.SettingsRequest{Values: values, AcceptStop: acceptStops(*accept)}, *dry)
}

func (c *CLI) settingsReset(ctx context.Context, args []string) error {
	f := c.newFlags("settings reset", "settings reset [--accept-stop <domain>,...] <key>...")
	accept := f.String("accept-stop", "", acceptStopUsage)
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	views, err := settingViews(ctx, cl)
	if err != nil {
		return err
	}
	values := make(map[string]json.RawMessage, len(pos))
	for _, k := range pos {
		v, ok := views[k]
		if !ok {
			return fmt.Errorf("unknown setting %q; run sheerglass settings list", k)
		}
		if v.Secret {
			return fmt.Errorf("%s is secret: replace it with `sheerglass settings set %s` (value on stdin); it cannot be reset", k, k)
		}
		if _, dup := values[k]; dup {
			return fmt.Errorf("%s is given twice", k)
		}
		values[k] = json.RawMessage("null")
	}
	if err := sameGroup(pos, views); err != nil {
		return err
	}
	return c.saveSettings(ctx, cl, api.SettingsRequest{Values: values, AcceptStop: acceptStops(*accept)}, false)
}

// acceptStopUsage is the --accept-stop flag's help.
const acceptStopUsage = "the app domains the box serves itself that the save may stop (turning direct mode off, or moving public.hostname), as a dry run lists them, comma-separated"

// acceptStops is --accept-stop's domains (none for "").
func acceptStops(v string) []string {
	var out []string
	for _, d := range strings.Split(v, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// putSettings saves one group and prints the effects, warnings marked "!".
func (c *CLI) putSettings(ctx context.Context, cl *api.Client, values map[string]json.RawMessage, dry bool) error {
	return c.saveSettings(ctx, cl, api.SettingsRequest{Values: values}, dry)
}

func (c *CLI) saveSettings(ctx context.Context, cl *api.Client, req api.SettingsRequest, dry bool) error {
	res, err := cl.SaveSettings(ctx, req, dry)
	if err != nil {
		return err
	}
	if dry {
		fmt.Fprintf(c.Stdout, "dry run: nothing saved (%s)\n", res.Group)
	} else {
		fmt.Fprintf(c.Stdout, "saved %s\n", res.Group)
	}
	for _, e := range res.Effects {
		fmt.Fprintf(c.Stdout, "  %s\n", e)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(c.Stdout, "  ! %s\n", w)
	}
	if dry && len(res.Stops) > 0 {
		fmt.Fprintf(c.Stdout, "  ! stops %s, which the box serves itself: save with --accept-stop=%s to stop them\n", strings.Join(res.Stops, ", "), strings.Join(res.Stops, ","))
	}
	return nil
}
