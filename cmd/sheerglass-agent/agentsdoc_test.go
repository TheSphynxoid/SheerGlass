package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every sheerglass-agent subcommand is named in the operating guide for agents.
func TestAgentsDocNamesEverySubcommand(t *testing.T) {
	_, rest, ok := strings.Cut(usage, "subcommands:\n")
	if !ok {
		t.Fatal("usage has no subcommands list")
	}
	var cmds []string
	for _, line := range strings.Split(rest, "\n") {
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue // continuation lines are indented further
		}
		if f := strings.Fields(line); len(f) > 0 {
			cmds = append(cmds, f[0])
		}
	}
	if len(cmds) < 5 {
		t.Fatalf("parsed only %v", cmds)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "agents.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmds {
		if !strings.Contains(string(raw), "sheerglass-agent "+c) {
			t.Errorf("docs/agents.md does not name `sheerglass-agent %s`", c)
		}
	}
}
