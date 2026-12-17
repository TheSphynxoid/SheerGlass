package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// chownTree gives every file under dir to uid.
func chownTree(t *testing.T, dir string, uid int) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, uid)
	}); err != nil {
		t.Fatal(err)
	}
}

// With the key bound, root runs scrub and clear-setting, and every file of
// the state folder is the server's afterwards; without a bound key root is
// refused as before.
func TestRootLeavesTheStateFolderTheServers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const server = 65534
	b := newBindBox(t)
	ctx := context.Background()
	damageDomain(t, b.st)
	if _, err := store.Unscoped(b.st, "the test gives the scrub up").ExecContext(ctx, `UPDATE at_rest SET scrub='pending'`); err != nil {
		t.Fatal(err)
	}
	b.typed(b.master)
	if _, err := b.bind(); err != nil {
		t.Fatal(err)
	}
	b.st.Close()
	chownTree(t, b.state, server)
	var out bytes.Buffer
	if err := run([]string{"scrub", "-config", b.cfg}, &out); err != nil {
		t.Fatalf("scrub: %v\n%s", err, out.String())
	}
	stdin = strings.NewReader("yes\n")
	if err := run([]string{"clear-setting", "-config", b.cfg, "domain"}, &out); err != nil {
		t.Fatalf("clear-setting: %v\n%s", err, out.String())
	}
	ents, err := os.ReadDir(b.state)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		fi, err := os.Lstat(filepath.Join(b.state, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if uid := fi.Sys().(*syscall.Stat_t).Uid; uid != server {
			t.Errorf("%s belongs to %d, not the server's user", e.Name(), uid)
		}
	}
	if _, err := os.Stat(filepath.Join(b.state, clearedNote)); err != nil {
		t.Errorf("no note: %v", err)
	}

	// Not bound: root is refused, as before.
	plain := newBox(t)
	plainState := filepath.Join(plain.dir, "state")
	plain.st.Close()
	chownTree(t, plainState, server)
	if err := run([]string{"scrub", "-config", plain.cfg}, &out); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("scrub as root, not bound: %v", err)
	}
}
