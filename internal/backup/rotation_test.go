package backup

import (
	"bytes"
	"context"
	"testing"
)

// During a rotation of the master key the state repository gets the new
// recovery key as well; the old one's key stays, so snapshots from before the
// rotation open with the old recovery key alone, and later ones with the new.
func TestMasterRotationRepo(t *testing.T) {
	r := newFakeRunner()
	r.keys = map[string]map[string]bool{}
	self, _, _ := selfHarness(t, r)
	ctx := context.Background()
	if res, _ := self.Once(ctx); !res.OK {
		t.Fatalf("before: %+v", res)
	}
	next := bytes.Repeat([]byte{0x42}, 32)
	self.MasterNext = next
	if res, _ := self.Once(ctx); !res.OK {
		t.Fatalf("during: %+v", res)
	}
	oldPW, _ := SelfRecoveryPassword(testMaster)
	newPW, _ := SelfRecoveryPassword(next)
	if keys := r.keys[offboxTarget.Repo]; !keys[oldPW] || !keys[newPW] {
		t.Fatalf("the old recovery key %v, the new %v", keys[oldPW], keys[newPW])
	}
	// After it, the server has the new key alone; the old one's key stays.
	self.Master, self.MasterNext = next, nil
	if res, _ := self.Once(ctx); !res.OK {
		t.Fatalf("after: %+v", res)
	}
	if keys := r.keys[offboxTarget.Repo]; !keys[oldPW] || !keys[newPW] {
		t.Errorf("after: the old recovery key %v, the new %v", keys[oldPW], keys[newPW])
	}
	for _, c := range r.all() {
		for _, pw := range []string{oldPW, newPW} {
			if bytes.Contains([]byte(c.stdin), []byte(pw)) {
				t.Fatal("a recovery password reached stdin")
			}
		}
	}
	// Each recovery key opens the repository, for a restore.
	for _, m := range [][]byte{testMaster, next} {
		rr := r
		rr.out["snapshots"] = stateSnapshots
		rr.out["dump"] = sqliteHeader + "restored state"
		dst := t.TempDir() + "/state.db"
		if _, err := RestoreSelf(ctx, &Restic{Runner: rr}, offboxTarget.Repo, m, "", "default", "", dst); err != nil {
			t.Errorf("a restore with a recovery key: %v", err)
		}
	}
}
