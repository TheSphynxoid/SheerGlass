package api

import (
	"context"
	"errors"
	"os/exec"
	"testing"
)

// A tool that isn't there says so (RepoHosts then names it), and what a tool
// prints is read up to its bound only.
func TestRunToolBounds(t *testing.T) {
	if _, err := RunTool(context.Background(), "sg-no-such-tool"); !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("a missing tool: %v", err)
	}
	b := &boundedBuffer{max: 4}
	if n, err := b.Write([]byte("abcdef")); n != 6 || err != nil || !b.over || b.b.String() != "abcd" {
		t.Errorf("wrote %d, %v: over %v, kept %q", n, err, b.over, b.b.String())
	}
}
