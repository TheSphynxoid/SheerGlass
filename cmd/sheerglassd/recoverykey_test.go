package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

func TestCheckRecoveryKey(t *testing.T) {
	b := newBox(t)
	master, err := secrets.ReadMasterKey(filepath.Join(b.dir, "state", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	backups := filepath.Join(t.TempDir(), "backups")
	marker := filepath.Join(backups, "recovery-key-checked")
	old, oldLock := stdin, recoveryLockFile
	t.Cleanup(func() { stdin, recoveryLockFile = old, oldLock })
	recoveryLockFile = filepath.Join(t.TempDir(), "upgrade.lock")
	oldNote := recoveryNote
	t.Cleanup(func() { recoveryNote = oldNote })
	recoveryNote = ""
	check := func(key string) (string, error) {
		stdin = strings.NewReader(key + "\n")
		var said bytes.Buffer
		err := run([]string{"check-recovery-key", "-config", b.cfg, "--backups", backups}, &said)
		all := said.String()
		if err != nil {
			all += err.Error()
		}
		if strings.Contains(strings.ReplaceAll(all, "-", ""), recoveryKey(master)) || strings.Contains(all, key) && key != "" {
			t.Errorf("a key is in the output: %s", all)
		}
		return all, err
	}
	for _, wrong := range []string{recoveryKey(bytes.Repeat([]byte{9}, 32)), "not a key", ""} {
		if said, err := check(wrong); err == nil || !strings.Contains(said, "Nothing was changed") {
			t.Errorf("%q: %v\n%s", wrong, err, said)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("a wrong key was taken")
		}
	}
	said, err := check(strings.ToLower(recoveryKey(master)))
	if err != nil || !strings.Contains(said, "is the one of") {
		t.Fatalf("%v\n%s", err, said)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error(err)
	}
	if err := run([]string{"check-recovery-key", "extra"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Errorf("an argument: %v", err)
	}
}

// A reboot in the middle of a rollback starts the server: it refuses, says
// what to run, and leaves the database as it is.
func TestServeRefusesAStoppedRollback(t *testing.T) {
	b := newBox(t)
	db := filepath.Join(b.dir, "state", "state.db")
	if err := os.WriteFile(filepath.Join(b.dir, "state", ".state.db-wal.aside"), []byte("wal"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err = serve(ctx, b.cfg, &log)
	if err == nil || !strings.Contains(err.Error(), "sudo sheerglassd rollback") {
		t.Fatalf("err = %v", err)
	}
	if after, _ := os.ReadFile(db); !bytes.Equal(after, before) {
		t.Error("the database changed")
	}
}
