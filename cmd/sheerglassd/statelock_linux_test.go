package main

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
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

// Without a lock the server starts and warns: here serve.lock is a folder, as a
// stand-in for a file system without locks. It then removes no copy that another
// server might be using. The folder's owner is scrub's matter alone.
func TestServeWithoutALock(t *testing.T) {
	b, _, state := servedBox(t)
	if err := os.Mkdir(filepath.Join(state, "serve.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	leaveCopies(t, state)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logw syncBuffer
	go func() {
		defer cancel()
		testwait.For(t, "the server", func() bool { return strings.Contains(logw.String(), "serving the API") })
	}()
	if err := serve(ctx, b.cfg, &logw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logw.String(), "WARNING") || !strings.Contains(logw.String(), "can't be locked") {
		t.Errorf("the log: %s", logw.String())
	}
	if _, err := os.Stat(filepath.Join(state, "self-backup-1234567")); err != nil {
		t.Error("a copy was removed without the lock")
	}
	if err := run([]string{"scrub", "-config", b.cfg}, io.Discard); err == nil {
		t.Error("scrub ran without the lock")
	}
}

// A start while another process holds the lock for an instant (rotate-keys'
// probe) waits for it, about a second, instead of failing; a lock held longer
// is another server.
func TestServeWaitsForAnInstantLock(t *testing.T) {
	state := t.TempDir()
	held, err := lockState(state)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Now())
	done := make(chan error, 1)
	go func() {
		release, err := lockStateWaiting(context.Background(), state, clk)
		if err == nil {
			release()
		}
		done <- err
	}()
	clk.BlockUntil(1)
	held()
	clk.Advance(100 * time.Millisecond)
	if err := <-done; err != nil {
		t.Errorf("a lock held for an instant: %v", err)
	}
	held, err = lockState(state)
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	go func() {
		_, err := lockStateWaiting(context.Background(), state, clk)
		done <- err
	}()
	for range 10 {
		clk.BlockUntil(1)
		clk.Advance(100 * time.Millisecond)
	}
	if err := <-done; !errors.Is(err, errStateInUse) {
		t.Errorf("a lock held for good: %v", err)
	}
}
