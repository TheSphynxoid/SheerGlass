package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
)

func pinOf(b byte) string { return "sha256:" + strings.Repeat(string("0123456789abcdef"[b%16]), 64) }

func TestPinsAddListRemove(t *testing.T) {
	a, b := pinOf(1), pinOf(2)
	cfg, stateDir := agentConf(t, "https://127.0.0.1:7700", "")
	file := filepath.Join(stateDir, agent.ServerPinFile)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pins := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append([]string{"pins", args[0], "--config", cfg}, args[1:]...), &out)
		return out.String(), err
	}
	if _, err := pins("add", b); err != nil {
		t.Fatal(err)
	}
	// Adding a pin already there changes nothing.
	if _, err := pins("add", strings.ToUpper(b)); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(file)
	if string(got) != a+"\n"+b+"\n" {
		t.Fatalf("server-pin = %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	}
	out, err := pins("list")
	if err != nil || !strings.Contains(out, a) || !strings.Contains(out, b) {
		t.Fatalf("list: %q, %v", out, err)
	}
	// Retire the old pin.
	if _, err := pins("remove", a); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(file)
	if string(got) != b+"\n" {
		t.Fatalf("after remove: %q", got)
	}
	// A pin that is not in the file is an error that points at agent.yaml.
	if _, err := pins("remove", a); err == nil || !strings.Contains(err.Error(), "server_pins") {
		t.Errorf("removing an absent pin: %v", err)
	}
	// The last pin stays: nothing would be trusted.
	_, err = pins("remove", b)
	if err == nil || !strings.Contains(err.Error(), "join") {
		t.Fatalf("removing the last pin: %v, want a refusal naming a re-join", err)
	}
	if got, _ = os.ReadFile(file); string(got) != b+"\n" {
		t.Errorf("a refused remove changed the file: %q", got)
	}
	if _, err := pins("add", "nonsense"); err == nil {
		t.Error("a malformed pin was added")
	}
}

func TestPinsRemoveAllowedWhenConfigStillHoldsAPin(t *testing.T) {
	a, b := pinOf(3), pinOf(4)
	cfg, stateDir := agentConf(t, "https://127.0.0.1:7700", "server_pins: ["+b+"]\n")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(stateDir, agent.ServerPinFile)
	if err := os.WriteFile(file, []byte(a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"pins", "remove", a, "--config", cfg}, &out); err != nil {
		t.Fatalf("agent.yaml still holds a pin: %v", err)
	}
	if got, _ := os.ReadFile(file); strings.TrimSpace(string(got)) != "" {
		t.Errorf("file = %q", got)
	}
	// What the file no longer holds, agent.yaml still does: listed, and the
	// output says where to edit it.
	out.Reset()
	if err := run([]string{"pins", "list", "--config", cfg}, &out); err != nil || !strings.Contains(out.String(), b) || !strings.Contains(out.String(), "agent.yaml") {
		t.Errorf("list: %q, %v", out.String(), err)
	}
}

func TestJoinWritesServerPinBeforeTheNodeToken(t *testing.T) {
	p := newTLSPlane(t)
	cfg, stateDir := agentConf(t, p.url, "")
	tokFile := filepath.Join(filepath.Dir(stateDir), "agent.token")
	// Make the node token unwritable: a directory in its place. The join
	// fails, but the pin was written first.
	if err := os.MkdirAll(filepath.Join(tokFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"join", "--config", cfg, "--token", p.token(t, p.pin)}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("join succeeded with an unwritable token file")
	}
	if b, rerr := os.ReadFile(filepath.Join(stateDir, agent.ServerPinFile)); rerr != nil || strings.TrimSpace(string(b)) != p.pin {
		t.Errorf("server-pin = %q, %v: written after the node token", b, rerr)
	}
}
