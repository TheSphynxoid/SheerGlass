package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// The first seal of a new log names the signing keys of an earlier one that a
// rollback put aside: a log that begins again says so.
func TestFirstSealNamesAPutAsideKey(t *testing.T) {
	dir := t.TempDir()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for _, n := range []string{KeyFile + ".aside-20261217T100000Z", HeadsFile + ".aside-20261217T100000Z"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := New(st, WithSigner(FileSigner(dir, storetest.Master)))
	ctx := context.Background()
	if _, err := l.Append(ctx, Entry{OrgID: platformLog, Actor: "test", Action: "test.entry"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Start(ctx); err != nil {
		t.Fatal(err)
	}
	es, err := l.List(ctx, st.For(store.NewScope(platformLog, store.AppSet{All: true})), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.Action == SealAction {
			got, _ := e.Data["put_aside"].([]any)
			if len(got) != 1 || got[0] != KeyFile+".aside-20261217T100000Z" {
				t.Errorf("the first seal says %v", e.Data)
			}
			return
		}
	}
	t.Fatal("no seal")
}
