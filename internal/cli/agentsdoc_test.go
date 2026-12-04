package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// usageCommands are the command paths in a usage text's command list:
// "env set" from "  env set <app> <service>.<NAME>=<value>".
func usageCommands(text, header string) []string {
	_, rest, ok := strings.Cut(text, header+"\n")
	if !ok {
		return nil
	}
	var out []string
	for _, line := range strings.Split(rest, "\n") {
		if line == "" {
			break
		}
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(strings.TrimSpace(line), "(") {
			continue
		}
		var path []string
		for _, w := range strings.Fields(line) {
			if strings.ContainsAny(w[:1], "[<-(|") {
				break
			}
			path = append(path, w)
		}
		if len(path) > 0 {
			out = append(out, strings.Join(path, " "))
		}
	}
	return out
}

// agentsDoc reads docs/agents.md.
func agentsDoc(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller information")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "docs", "agents.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Every sheerglass command is named in the operating guide for agents.
func TestAgentsDocNamesEveryCommand(t *testing.T) {
	cmds := usageCommands(usage, "commands:")
	if len(cmds) < 20 {
		t.Fatalf("parsed only %d commands from usage: %v", len(cmds), cmds)
	}
	doc := agentsDoc(t)
	for _, c := range cmds {
		if !strings.Contains(doc, "sheerglass "+c) {
			t.Errorf("docs/agents.md does not name `sheerglass %s`", c)
		}
	}
}
