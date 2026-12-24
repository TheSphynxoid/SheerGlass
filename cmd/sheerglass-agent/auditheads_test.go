package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
)

// audit-heads prints the node's file, and with --org the one line that
// `sheerglass audit verify --head` reads; a node that keeps none says why.
func TestAuditHeadsPrints(t *testing.T) {
	cfg, stateDir := agentConf(t, "https://127.0.0.1:7700", "")
	heads := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append([]string{"audit-heads", "--config", cfg}, args...), &out)
		return out.String(), err
	}
	if _, err := heads(); err == nil || !strings.Contains(err.Error(), "no heads yet") {
		t.Errorf("no file: %v", err)
	}
	hash := strings.Repeat("ab", 32)
	line := "sheerglass-audit-head 1 " + hash + " o1 7 " + hash + " 2026-12-17T10:00:00Z"
	file := "# x\n" + line + "\nconflict had sheerglass-audit-head 1 " + hash + " o1 3 " + strings.Repeat("cd", 32) + " 2026-12-16T10:00:00Z\n"
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, agent.HeadsFile), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := heads(); err != nil || got != file {
		t.Errorf("the file: %q, %v", got, err)
	}
	if got, err := heads("--org", "o1"); err != nil || got != line+"\n" {
		t.Errorf("--org o1: %q, %v", got, err)
	}
	if _, err := heads("--org", "o2"); err == nil {
		t.Error("--org o2 printed a head")
	}
}
