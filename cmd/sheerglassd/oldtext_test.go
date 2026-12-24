package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// Whoever opens a database may be the one that migrates it, and the texts
// from before v0.18.0 can be rewritten only then: every program opens it with
// dbOptions.
func TestEveryOpenRewritesOldTexts(t *testing.T) {
	got := dbOptions(storetest.Master).OldText
	if got == nil || got("backup_runs", "error", "pg_dump: a text") != api.OldReasonHidden {
		t.Error("dbOptions keeps the old texts")
	}
	made := 0
	for _, dir := range []string{"..", filepath.Join("..", "..", "internal")} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || d.Name() == "storetest.go" {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			n := strings.Count(string(b), "store.Options{")
			if made += n; n > 0 && filepath.Base(path) != "main.go" {
				t.Errorf("%s makes its own store.Options: use dbOptions", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if made != 1 {
		t.Errorf("store.Options is made %d times, want once, in dbOptions", made)
	}
}
