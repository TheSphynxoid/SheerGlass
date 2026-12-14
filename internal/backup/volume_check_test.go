package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A full check restores the snapshot in batches: each is checked and
// removed before the next is restored, and every batch reads the snapshot
// the listing named.
func TestVolumeFullCheckRestoresInBatches(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 25)
	h.r.out["ls"] = lsOutput(t, dir)
	restore := copyRestore(t, dir, "")
	var leftover []string
	h.r.restore = func(target string, includes []string) {
		if _, err := os.Stat(target); err == nil {
			leftover = append(leftover, target)
		}
		restore(target, includes)
	}
	h.s.batch = batchLimits{Bytes: 1 << 30, Files: 10, Args: 1 << 20, Reserve: 0}
	if rs := h.s.Check(context.Background(), volJob(), true); len(rs) != 1 || !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
	rr := h.r.sub("restore")
	var counts []int
	for _, r := range rr {
		counts = append(counts, strings.Count(strings.Join(r.args, " "), "--include"))
		if r.args[1] != "abc" {
			t.Errorf("restore %q, want the listed snapshot abc", r.args)
		}
	}
	if !slices.Equal(counts, []int{10, 10, 5}) {
		t.Errorf("batches of %v files, want 10, 10 and 5", counts)
	}
	if leftover != nil {
		t.Errorf("a batch was restored over the last one's files: %v", leftover)
	}
	if es, _ := os.ReadDir(filepath.Join(h.root, "state")); slices.ContainsFunc(es, func(e os.DirEntry) bool {
		return strings.HasPrefix(e.Name(), "restore-check-")
	}) {
		t.Errorf("restore dir left behind")
	}
}

func TestVolumeFullCheckBatchesByBytes(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 5) // 128 bytes each
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	h.s.batch = batchLimits{Bytes: 300, Files: 100, Args: 1 << 20}
	if rs := h.s.Check(context.Background(), volJob(), true); !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
	if n := len(h.r.sub("restore")); n != 3 {
		t.Errorf("%d restores, want 3 (two files of 128 bytes per 300)", n)
	}
}

// A file larger than a batch goes alone.
func TestVolumeFullCheckLargeFileAlone(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 4)
	big := filepath.Join(dir, "sub", "f01.bin")
	if err := os.WriteFile(big, make([]byte, 1000), 0o644); err != nil {
		t.Fatal(err)
	}
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	h.s.batch = batchLimits{Bytes: 300, Files: 100, Args: 1 << 20}
	if rs := h.s.Check(context.Background(), volJob(), true); !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
	for _, r := range h.r.sub("restore") {
		if slices.Contains(r.args, filepath.ToSlash(big)) && strings.Count(strings.Join(r.args, " "), "--include") != 1 {
			t.Errorf("the large file shares a batch: %q", r.args)
		}
	}
}

func TestVolumeFullCheckBatchesByArgumentLength(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 6)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	one := int64(len(escapePattern(filepath.ToSlash(filepath.Join(dir, "sub", "f00.bin"))))) + int64(len("--include")) + 2
	h.s.batch = batchLimits{Bytes: 1 << 30, Files: 100, Args: 2 * one}
	if rs := h.s.Check(context.Background(), volJob(), true); !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
	if n := len(h.r.sub("restore")); n != 3 {
		t.Errorf("%d restores, want 3 (two patterns each)", n)
	}
}

// A file that cannot fit on the disk with the reserve kept refuses the
// check before anything is restored, naming the file and the space.
func TestVolumeFullCheckRefusesWhatDoesNotFit(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 3)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	h.s.batch = batchLimits{Bytes: 1 << 30, Files: 100, Args: 1 << 20, Reserve: 1000}
	h.s.DiskFree = func(string) (int64, bool) { return 1100, true } // 100 usable, files are 128
	rs := h.s.Check(context.Background(), volJob(), true)
	if len(rs) != 1 || rs[0].OK || !strings.Contains(rs[0].Error, "does not fit") || !strings.Contains(rs[0].Error, "1100 bytes free") {
		t.Fatalf("results = %+v, want refused as not fitting", rs)
	}
	if rr := h.r.sub("restore"); len(rr) != 0 {
		t.Errorf("restored %d batches of a check that cannot fit", len(rr))
	}
}

// Space is checked again before each batch: a disk that fills up during
// the check stops it before the batch that would not fit.
func TestVolumeFullCheckStopsWhenTheDiskFills(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 6)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	h.s.batch = batchLimits{Bytes: 1 << 30, Files: 2, Args: 1 << 20, Reserve: 0}
	free := int64(10000)
	h.s.DiskFree = func(string) (int64, bool) { return free, true }
	restore := h.r.restore
	h.r.restore = func(target string, inc []string) {
		restore(target, inc)
		free = 200 // the next batch of two 128-byte files does not fit
	}
	rs := h.s.Check(context.Background(), volJob(), true)
	if rs[0].OK || !strings.Contains(rs[0].Error, "next one (256 bytes) does not fit") {
		t.Fatalf("results = %+v, want stopped before the second batch", rs)
	}
	if n := len(h.r.sub("restore")); n != 1 {
		t.Errorf("%d restores, want 1", n)
	}
}

// A corrupt file in a later batch fails the check.
func TestVolumeFullCheckCorruptInALaterBatch(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 12)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "f11.bin")
	h.s.batch = batchLimits{Bytes: 1 << 30, Files: 4, Args: 1 << 20}
	rs := h.s.Check(context.Background(), volJob(), true)
	if rs[0].OK || !strings.Contains(rs[0].Error, "f11.bin") {
		t.Fatalf("results = %+v, want failed naming f11.bin", rs)
	}
}

// The sample is drawn from the whole listing as it streams: a file listed
// last is sampled as often as one listed first.
func TestVolumeCheckSamplesTheWholeListing(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 30)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	last := filepath.ToSlash(filepath.Join(dir, "sub", "f29.bin"))
	sampled := 0
	for range 40 {
		h.r.mu.Lock()
		h.r.calls = nil
		h.r.mu.Unlock()
		if rs := h.s.Check(context.Background(), volJob(), false); !rs[0].OK {
			t.Fatalf("results = %+v", rs)
		}
		rr := h.r.sub("restore")
		if n := strings.Count(strings.Join(rr[0].args, " "), "--include"); n != SampleFiles {
			t.Fatalf("sampled %d files, want %d", n, SampleFiles)
		}
		if slices.Contains(rr[0].args, last) {
			sampled++
		}
	}
	// Each file is in the sample with chance 20/30; never in 40 runs is
	// (1/3)^40.
	if sampled == 0 {
		t.Errorf("the last listed file was never sampled in 40 checks")
	}
}

func TestLsLinesReadsSplitWrites(t *testing.T) {
	var got []string
	l := &lsLines{fn: func(n snapNode) error { got = append(got, n.Path); return nil }}
	in := `{"struct_type":"node","path":"/a"}` + "\n\n" + `{"struct_type":"node","path":"/b"}` + "\nnot json\n" + `{"struct_type":"node","path":"/c"}`
	for i := range len(in) {
		if n, err := l.Write([]byte{in[i]}); n != 1 || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"/a", "/b", "/c"}) {
		t.Errorf("lines = %q", got)
	}
}

// An error stops reading but never fails Write, so restic is not cut off;
// close returns it.
func TestLsLinesKeepsTheFirstError(t *testing.T) {
	calls := 0
	l := &lsLines{fn: func(snapNode) error { calls++; return fmt.Errorf("stop %d", calls) }}
	in := []byte(`{"path":"/a"}` + "\n" + `{"path":"/b"}` + "\n")
	if n, err := l.Write(in); n != len(in) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if err := l.close(); err == nil || err.Error() != "stop 1" || calls != 1 {
		t.Errorf("close = %v after %d calls, want stop 1 after 1", err, calls)
	}
	long := &lsLines{fn: func(snapNode) error { return nil }}
	chunk := make([]byte, 1<<20)
	for range maxLsLine/len(chunk) + 1 {
		long.Write(chunk)
	}
	if err := long.close(); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("overlong line: %v", err)
	}
}
