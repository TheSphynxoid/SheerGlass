package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// As root, the files SQLite adds beside the database are the server's.
func TestRootLeavesTheDatabaseFilesTheServers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root on Linux")
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "state.db")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(db, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	prepareDBFiles(db)
	for _, p := range []string{db + "-wal", db + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != 65534 {
			t.Errorf("%s belongs to %d", p, st.Uid)
		}
	}
}
