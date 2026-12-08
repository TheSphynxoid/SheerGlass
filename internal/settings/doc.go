package settings

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Markdown renders the settings reference for docs/install.md: one section
// per group, one entry per key. The text is generated from the registry, so
// the docs cannot drift from it.
func Markdown() string {
	var b strings.Builder
	for _, g := range Groups() {
		fmt.Fprintf(&b, "### %s\n\n", g.Title())
		for _, e := range All() {
			if e.Group != g {
				continue
			}
			writeEntry(&b, e)
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func writeEntry(b *strings.Builder, e Entry) {
	fmt.Fprintf(b, "#### `%s`\n\n", e.Key)
	fmt.Fprintf(b, "%s. Type: %s. Default: %s. Scope: %s. Applies: %s.\n\n",
		e.Title, e.Type, defaultText(e), e.Scope, e.Apply)
	fmt.Fprintf(b, "%s\n\n", e.Explain)
	switch {
	case e.Scope == ScopeServer:
		fmt.Fprintf(b, "System setting: an operator saves it.\n\n")
	case e.System:
		fmt.Fprintf(b, "System setting in the default organisation: an operator saves it there.\n\n")
	}
	if e.Example != "" {
		fmt.Fprintf(b, "Example: `%s`\n\n", e.Example)
	}
}

func defaultText(e Entry) string {
	switch {
	case e.Secret:
		return "secret, set-only"
	case e.Required:
		return "required"
	}
	j, err := json.Marshal(e.Default)
	if err != nil {
		return "(unprintable)"
	}
	return "`" + string(j) + "`"
}
