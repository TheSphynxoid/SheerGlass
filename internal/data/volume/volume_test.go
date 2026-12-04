package volume

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVolumeNoSizeGrows(t *testing.T) {
	for _, used := range []int64{0, 1, 1 << 40} {
		if got := Level(used, 0); got != OK {
			t.Errorf("Level(%d, 0) = %q, want %q", used, got, OK)
		}
	}
}

func TestLevels(t *testing.T) {
	for _, tc := range []struct {
		used, cap int64
		want      string
	}{
		{0, 100, OK},
		{89, 100, OK},
		{90, 100, Warn},
		{99, 100, Warn},
		{100, 100, Full},
		{150, 100, Full},
		{8_999_999_999, 10_000_000_000, OK},
		{9_000_000_000, 10_000_000_000, Warn},
	} {
		if got := Level(tc.used, tc.cap); got != tc.want {
			t.Errorf("Level(%d, %d) = %q, want %q", tc.used, tc.cap, got, tc.want)
		}
	}
}

func TestUsageSumsRegularFiles(t *testing.T) {
	dir := t.TempDir()
	var want int64
	write := func(rel string, n int) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		want += fileBytes(fi)
	}
	write("a", 100)
	write("sub/b", 250)
	write("sub/deeper/c", 7)
	outside := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(outside, make([]byte, 5000), 0o644); err != nil {
		t.Fatal(err)
	}
	// A symlink is not followed (skipped if the OS will not make one).
	_ = os.Symlink(outside, filepath.Join(dir, "link"))

	got, err := Usage(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != want || want == 0 {
		t.Errorf("Usage = %d, want %d", got, want)
	}
}

func TestUsageStopsWhenContextEnds(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Usage(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestUsageMissingDirIsZero(t *testing.T) {
	got, err := Usage(context.Background(), filepath.Join(t.TempDir(), "absent"))
	if err != nil || got != 0 {
		t.Errorf("Usage = %d, %v", got, err)
	}
}

func TestHuman(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want string
	}{
		{0, "0 B"},
		{999, "999 B"},
		{1500, "1.5 KB"},
		{20_000_000_000, "20.0 GB"},
		{21_474_836_480, "21.5 GB"},
		{3_000_000_000_000, "3.0 TB"},
	} {
		if got := Human(tc.n); got != tc.want {
			t.Errorf("Human(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}
