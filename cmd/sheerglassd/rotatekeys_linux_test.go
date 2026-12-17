package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/secrets"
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
	// What a kill between the write and the chown left.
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
