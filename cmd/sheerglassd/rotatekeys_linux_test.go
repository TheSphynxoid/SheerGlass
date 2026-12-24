package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Run as root over a state folder of another user: a master.key.next that a
// killed run left as root's is given back to that user by the next run, and
// master.key ends as that user's, so the server can read it.
func TestMasterRotationKeepsTheServersOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const server = 65534
	b := newRotBox(t)
	if err := filepath.Walk(b.state, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, server, server)
	}); err != nil {
		t.Fatal(err)
	}
	// What a kill between the write and the chown left: root recorded the
	// rotation, then wrote the key.
	if err := upgrade.NoteRotationStarted(b.backups, madeUpNextMaster); err != nil {
		t.Fatal(err)
	}
	if err := secrets.WriteNextMasterKey(b.state, madeUpNextMaster, nil); err != nil {
		t.Fatal(err)
	}
	if said, err := b.rotate(answers(madeUpNextMaster)); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	for _, n := range []string{masterKeyFile, stateDB} {
		fi, err := os.Stat(filepath.Join(b.state, n))
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != server {
			t.Errorf("%s belongs to %d, not the server's user", n, st.Uid)
		}
	}
}

// A server that holds serve.lock outside systemd (run by hand, in a container,
// under another supervisor) and seals with the old key keeps master.key.old.enc
// in place, and rotate-keys says to restart it. Once the lock is free, no server
// runs, and the rotation ends.
func TestOldKeyKeptWhileAServerHoldsTheLock(t *testing.T) {
	b := newRotBox(t)
	serverHoldsState = serverHoldsLock
	b.restarts.onRestart = nil // systemd knows no such server
	release, err := lockState(b.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := noteSealingKey(b.state, b.old); err != nil {
		t.Fatal(err)
	}
	said, err := b.rotate(answers(madeUpNextMaster))
	if err == nil || !strings.Contains(err.Error(), "restart the server") {
		release()
		t.Fatalf("a server holding the lock with the old key: %v\n%s", err, said)
	}
	if _, err := os.Stat(filepath.Join(b.state, secrets.OldMasterKeyFile)); err != nil {
		t.Fatalf("the old key is gone: %v", err)
	}
	release()
	if said, err := b.rotate("yes\n"); err != nil {
		t.Fatalf("no server holds the lock: %v\n%s", err, said)
	}
	b.finished(t)
}
