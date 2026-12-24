package audit

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// rotateMaster is another master key, for a rotation.
var rotatedMaster = bytes.Repeat([]byte{0x5a}, 32)

// A rotation of the master key moves the signing key's files to the new key
// (rotate-keys --master): the log goes on under the same log id, signed by the
// same key, and the old master key opens the files no more. Until then a
// signer that knows both keys opens them, as the server does while a rotation
// is unfinished. It is done again without harm.
func TestKeyFilesMoveToANewMaster(t *testing.T) {
	b := newBox(t)
	ctx := context.Background()
	b.add(t, "o1", 3)
	before := b.checkAll(t)
	if len(before.Problems) != 0 {
		t.Fatalf("before: %+v", before.Problems)
	}
	both := box{b.dir, b.st, New(b.st, WithSigner(FileSigner(b.dir, rotatedMaster, storetest.Master)))}
	both.add(t, "o1", 1)
	for range 2 {
		if err := RewrapKeyFiles(ctx, b.st, b.dir, rotatedMaster, storetest.Master); err != nil {
			t.Fatal(err)
		}
	}
	after := box{b.dir, b.st, New(b.st, WithSigner(FileSigner(b.dir, rotatedMaster)))}
	after.add(t, "o1", 2)
	r := after.checkAll(t)
	if len(r.Problems) != 0 || r.LogID != before.LogID {
		t.Errorf("after: %+v, log id %s, want %s", r.Problems, r.LogID, before.LogID)
	}
	if _, err := FileSigner(b.dir, storetest.Master).(*fileSigner).read(KeyFile); err == nil {
		t.Error("the old master key still opens audit.key")
	}
	if err := after.l.MoveKey(ctx); err != nil {
		t.Fatal(err)
	}
	after.add(t, "o1", 1)
	if r := after.checkAll(t); len(r.Problems) != 0 || r.LogID != before.LogID {
		t.Errorf("after a move: %+v", r.Problems)
	}
	for _, n := range []string{KeyFile + ".rewrap"} {
		if _, err := os.Stat(filepath.Join(b.dir, n)); err == nil {
			t.Errorf("%s is left", n)
		}
	}
}

// A file that none of the keys opens is left as it is, and said.
func TestRewrapLeavesAFileItCannotOpen(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 1)
	raw, err := os.ReadFile(filepath.Join(b.dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := RewrapKeyFiles(context.Background(), b.st, b.dir, rotatedMaster, bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Error("no error for a key file that no key opens")
	}
	if now, _ := os.ReadFile(filepath.Join(b.dir, KeyFile)); !bytes.Equal(now, raw) {
		t.Error("the file was changed")
	}
}
