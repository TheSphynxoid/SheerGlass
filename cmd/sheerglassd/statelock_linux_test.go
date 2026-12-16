package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

// The server has the state folder while it runs: scrub refuses, and so does a
// second server. A lock that was left is none.
func TestOneProcessHasTheState(t *testing.T) {
	b, _, state := servedBox(t)
	release, err := lockState(state)
	if err != nil {
		t.Fatal(err)
	}
	before := dirFiles(t, state)
	if err := run([]string{"scrub", "-config", b.cfg}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "stop it and its socket first") {
		t.Errorf("scrub beside a server: %v", err)
	}
	sameDir(t, "scrub", before, dirFiles(t, state))
	if err := serve(context.Background(), b.cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "another sheerglassd") {
		t.Errorf("a second server: %v", err)
	}
	release()
	if err := run([]string{"scrub", "-config", b.cfg}, &bytes.Buffer{}); err != nil {
		t.Error(err)
	}
}
