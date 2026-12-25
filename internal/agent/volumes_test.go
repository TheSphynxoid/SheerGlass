package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// newMeter is a volume meter over root that measures with measure.
func newMeter(t *testing.T, root string, measure func(context.Context, string) (int64, error)) (*volumeMeter, *[]string) {
	t.Helper()
	var mu sync.Mutex
	logs := &[]string{}
	m := &volumeMeter{dataRoot: root, stateDir: filepath.Join(root, "state"), timeout: time.Hour, measure: measure,
		kick: make(chan struct{}, 1), logf: func(f string, a ...any) {
			mu.Lock()
			*logs = append(*logs, fmt.Sprintf(f, a...))
			mu.Unlock()
		}}
	return m, logs
}

// A walk that runs out of time keeps the volume's last value, says so, and
// does not hold the other volumes' values back.
func TestVolumeMeterTimeoutKeepsLastValue(t *testing.T) {
	root := t.TempDir()
	writeSized(t, filepath.Join(root, "volumes", "m", "x"), 300)
	writeSized(t, filepath.Join(root, "volumes", "n", "x"), 300)
	slow := ""
	m, logs := newMeter(t, root, func(ctx context.Context, dir string) (int64, error) {
		if dir == slow {
			return 0, fmt.Errorf("volume usage %s: %w", dir, context.DeadlineExceeded)
		}
		return volume.Usage(ctx, dir)
	})
	m.want([]model.VolumeSpec{{Name: "sg-a-m", Path: "m"}, {Name: "sg-a-n", Path: "n", CapBytes: 1 << 20}})
	m.pass(context.Background())
	first := m.usage()
	if len(first) != 2 || first[0].UsedBytes == 0 || first[1].CapBytes != 1<<20 {
		t.Fatalf("first = %+v", first)
	}
	writeSized(t, filepath.Join(root, "volumes", "m", "x"), 300_000)
	writeSized(t, filepath.Join(root, "volumes", "n", "x"), 300_000)
	slow = filepath.Join(root, "volumes", "m")
	m.pass(context.Background())
	got := m.usage()
	if got[0] != first[0] {
		t.Errorf("timed-out volume = %+v, want its last value %+v", got[0], first[0])
	}
	if got[1].UsedBytes <= first[1].UsedBytes {
		t.Errorf("the other volume = %+v, want it measured again", got[1])
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "sg-a-m took over") {
		t.Errorf("logs = %q, want one line naming the slow volume", *logs)
	}
}

// A report sent while a volume is being walked does not wait for the walk:
// a deploy's result reaches the control plane at once, and the volume's
// use follows once measured.
func TestReportNeverWaitsForAVolumeWalk(t *testing.T) {
	root := t.TempDir()
	writeSized(t, filepath.Join(root, "volumes", "default", "a", "media", "x"), 4096)
	gen1 := asg(1, "sg-a-web")
	gen1.Volumes = []model.VolumeSpec{{Name: "sg-a-media", Path: "default/a/media"}}
	fs := newFakeServer(t, gen1)
	fs.always = gen1
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	a.DataRoot = root
	release := make(chan struct{})
	walking := make(chan struct{})
	var once sync.Once
	a.measureHook = func(ctx context.Context, dir string) (int64, error) {
		once.Do(func() { close(walking) })
		select {
		case <-release:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
		return volume.Usage(ctx, dir)
	}
	released := false
	runFor(t, a, func() bool {
		rs := fs.reportList()
		if !released {
			for _, r := range rs {
				if r.Generation == 1 {
					select {
					case <-walking:
					default:
						return false
					}
					if len(r.Volumes) != 0 {
						t.Fatalf("report %+v carries a use measured while the walk was held", r)
					}
					close(release)
					released = true
					return false
				}
			}
			return false
		}
		return fs.lastVolumes()["sg-a-media"].UsedBytes > 0
	})
	if !released {
		t.Fatal("no report of generation 1 while the walk was held")
	}
}

// A deploy that keeps the same volumes asks for no new walk; one that adds
// a volume does.
func TestVolumeMeterWalksOnlyOnAChangedSet(t *testing.T) {
	m, _ := newMeter(t, t.TempDir(), volume.Usage)
	vols := []model.VolumeSpec{{Name: "sg-a-media", Path: "o/a/media"}}
	m.want(vols)
	if len(m.kick) != 1 {
		t.Fatal("a first set asked for no walk")
	}
	<-m.kick
	capped := []model.VolumeSpec{{Name: "sg-a-media", Path: "o/a/media", CapBytes: 5 << 30}}
	m.want(capped) // a new generation, same volumes (a cap changed)
	if len(m.kick) != 0 {
		t.Fatal("the same volumes asked for a walk")
	}
	m.pass(context.Background())
	if u := m.usage(); len(u) != 1 || u[0].CapBytes != 5<<30 {
		t.Errorf("usage = %+v, want the new cap", u)
	}
	m.want(append(capped, model.VolumeSpec{Name: "sg-a-thumbs", Path: "o/a/thumbs"}))
	if len(m.kick) != 1 {
		t.Fatal("a new volume asked for no walk")
	}
}

// New volumes are measured before those already known, so a big volume
// does not hold back a new one's first value.
func TestVolumeMeterMeasuresNewVolumesFirst(t *testing.T) {
	root := t.TempDir()
	var order []string
	m, _ := newMeter(t, root, func(_ context.Context, dir string) (int64, error) {
		order = append(order, filepath.Base(dir))
		return 1, nil
	})
	m.want([]model.VolumeSpec{{Name: "sg-a-media", Path: "o/a/media"}})
	m.pass(context.Background())
	m.want([]model.VolumeSpec{{Name: "sg-a-media", Path: "o/a/media"}, {Name: "sg-a-thumbs", Path: "o/a/thumbs"}})
	m.pass(context.Background())
	if want := []string{"media", "thumbs", "media"}; strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("measured %q, want %q", order, want)
	}
	// A volume no longer assigned is dropped.
	m.want([]model.VolumeSpec{{Name: "sg-a-thumbs", Path: "o/a/thumbs"}})
	m.pass(context.Background())
	if _, ok := m.used["sg-a-media"]; ok || len(m.usage()) != 1 {
		t.Errorf("used = %v", m.used)
	}
}

// The last values are kept in the state dir, so a restarted agent reports
// them before its first walk ends.
func TestVolumeUsageKeptAcrossRestart(t *testing.T) {
	root := t.TempDir()
	writeSized(t, filepath.Join(root, "volumes", "m", "x"), 300)
	vols := []model.VolumeSpec{{Name: "sg-a-m", Path: "m"}}
	m, _ := newMeter(t, root, volume.Usage)
	m.want(vols)
	m.pass(context.Background())
	want := m.usage()
	fi, err := os.Stat(filepath.Join(m.stateDir, VolumeUsageFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	m2, _ := newMeter(t, root, func(context.Context, string) (int64, error) {
		t.Fatal("measured before the saved values were read")
		return 0, nil
	})
	m2.load()
	m2.want(vols)
	if got := m2.usage(); len(got) != 1 || got[0] != want[0] {
		t.Errorf("after restart = %+v, want %+v", got, want)
	}
}

// The meter walks again every interval, on its clock.
func TestVolumeMeterWalksEveryInterval(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	var mu sync.Mutex
	n := 0
	m, _ := newMeter(t, t.TempDir(), func(context.Context, string) (int64, error) {
		mu.Lock()
		n++
		mu.Unlock()
		return 1, nil
	})
	m.clk, m.interval = clk, 5*time.Minute
	m.want([]model.VolumeSpec{{Name: "sg-a-m", Path: "m"}})
	<-m.kick // the set's walk is the first pass
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.run(ctx) }()
	passes := func() int { m.mu.Lock(); defer m.mu.Unlock(); return m.passes }
	testwait.For(t, "the first pass", func() bool { return passes() == 1 })
	clk.BlockUntil(1)
	clk.Advance(5 * time.Minute)
	testwait.For(t, "a pass after the interval", func() bool { return passes() == 2 })
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if n != 2 {
		t.Errorf("walks = %d, want 2", n)
	}
}

// A volume with directories too deep to walk is measured as far as the
// walk went, and the node's log says what was left out.
func TestVolumeMeterCountsWhatATooDeepWalkReached(t *testing.T) {
	root := t.TempDir()
	m, logs := newMeter(t, root, func(ctx context.Context, dir string) (int64, error) {
		return 4096, fmt.Errorf("volume usage %s: 2 directories lie over 4096 levels deep: %w", dir, volume.ErrTooDeep)
	})
	m.want([]model.VolumeSpec{{Name: "sg-a-m", Path: "m"}})
	m.pass(context.Background())
	if got := m.usage(); len(got) != 1 || got[0].UsedBytes != 4096 {
		t.Errorf("usage %+v, want what the walk reached", got)
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "sg-a-m") || !strings.Contains((*logs)[0], "levels deep") {
		t.Errorf("logs = %q", *logs)
	}
}
