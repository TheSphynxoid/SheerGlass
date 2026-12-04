package volume

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A sparse file counts the blocks it has, not its apparent size.
func TestUsageCountsAllocatedBlocks(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "sparse"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err := Usage(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got >= 1<<20 {
		t.Errorf("Usage of a 1 GiB sparse file = %d, want under 1 MiB", got)
	}
}
