package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// VolumeUsageFile, in the agent's state dir, keeps the last measured use of
// each volume, so a restarted agent reports it before it has walked the
// volumes again. Mode 0600; it holds names and byte counts only.
const VolumeUsageFile = "volume-usage.json"

// volumeUsage returns the use of the current assignment's volumes as last
// measured, without measuring: the volume meter walks them in its own
// goroutine (see volumeMeter), so a report, and with it a deploy's result,
// never waits for a walk of a volume's files. A volume not yet measured
// (new, or the meter not started) is left out until it is. A volume
// outside <DataRoot>/volumes is never measured or reported.
func (a *Agent) volumeUsage(_ context.Context) []api.VolumeUsage {
	if a.current == nil {
		return nil
	}
	m := a.meter()
	m.want(a.current.Volumes)
	return m.usage()
}

// meter is the agent's volume meter, made on first use.
func (a *Agent) meter() *volumeMeter {
	a.meterOnce.Do(func() {
		a.volumeMeter = &volumeMeter{dataRoot: a.DataRoot, stateDir: a.StateDir,
			interval: a.VolumeInterval, timeout: a.VolumeTimeout, clk: a.volumeClock, logf: a.logf,
			measure: a.measureVolume, kick: make(chan struct{}, 1)}
		a.volumeMeter.load()
	})
	return a.volumeMeter
}

// runVolumes starts the volume meter; the returned func stops it and waits.
func (a *Agent) runVolumes(ctx context.Context) func() {
	m := a.meter()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.run(ctx)
	}()
	return func() { cancel(); <-done }
}

// volumeMeter measures the use of the assignment's volumes in its own
// goroutine: at start, when the assignment's set of volumes changes (new
// volumes first) and every interval. A deploy that changes no volume
// measures nothing. Each volume's walk takes at most timeout; one that
// fails or runs out of time keeps its last value.
type volumeMeter struct {
	dataRoot, stateDir string
	interval, timeout  time.Duration
	clk                clock.Clock // clock.Real when nil
	logf               func(format string, args ...any)
	measure            func(ctx context.Context, dir string) (int64, error)

	mu     sync.Mutex
	vols   []model.VolumeSpec // the current assignment's volumes
	set    string             // their names and paths, to tell a change
	used   map[string]int64   // last measured use, by volume name
	kick   chan struct{}      // a change of set, or a test, asks for a pass
	passes int                // completed passes (tests)
}

// volumeSet names vols' volumes and paths: a change asks for a pass.
func volumeSet(vols []model.VolumeSpec) string {
	var b strings.Builder
	for _, v := range vols {
		b.WriteString(v.Name)
		b.WriteByte(0)
		b.WriteString(v.Path)
		b.WriteByte(0)
	}
	return b.String()
}

// want sets the volumes to measure; a changed set is measured at once.
func (m *volumeMeter) want(vols []model.VolumeSpec) {
	set := volumeSet(vols)
	m.mu.Lock()
	changed := set != m.set
	if changed {
		m.vols, m.set = append([]model.VolumeSpec(nil), vols...), set
	} else {
		m.vols = append(m.vols[:0], vols...) // caps may change
	}
	m.mu.Unlock()
	if changed {
		m.wake()
	}
}

func (m *volumeMeter) wake() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// usage is the last measured use of the wanted volumes, in their order.
func (m *volumeMeter) usage() []api.VolumeUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.VolumeUsage{}
	for _, v := range m.vols {
		if used, ok := m.used[v.Name]; ok {
			out = append(out, api.VolumeUsage{Name: v.Name, UsedBytes: used, CapBytes: v.CapBytes})
		}
	}
	return out
}

func (m *volumeMeter) now() clock.Clock {
	if m.clk != nil {
		return m.clk
	}
	return clock.Real
}

// run measures at once, then after each kick or interval, until ctx ends.
func (m *volumeMeter) run(ctx context.Context) {
	clk := m.now()
	every := m.interval
	if every <= 0 {
		every = 5 * time.Minute
	}
	t := clk.NewTimer(every)
	defer t.Stop()
	for {
		m.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.kick:
		case <-t.C():
		}
		t.Stop()
		t.Reset(every)
	}
}

// pass measures every wanted volume, those never measured first.
func (m *volumeMeter) pass(ctx context.Context) {
	m.mu.Lock()
	vols := append([]model.VolumeSpec(nil), m.vols...)
	var fresh, known []model.VolumeSpec
	for _, v := range vols {
		if _, ok := m.used[v.Name]; ok {
			known = append(known, v)
		} else {
			fresh = append(fresh, v)
		}
	}
	m.mu.Unlock()
	for _, v := range append(fresh, known...) {
		if ctx.Err() != nil {
			return
		}
		dir, err := volume.Dir(m.dataRoot, v)
		if err != nil {
			m.logf("sheerglass-agent: not measuring %v", err)
			continue
		}
		vctx, cancel := ctx, context.CancelFunc(func() {})
		if m.timeout > 0 {
			vctx, cancel = context.WithTimeout(ctx, m.timeout)
		}
		used, err := m.measure(vctx, dir)
		cancel()
		if errors.Is(err, volume.ErrTooDeep) {
			// What could be walked is counted; the rest is said.
			m.logf("sheerglass-agent: volume %s: %v", v.Name, err)
			err = nil
		}
		switch {
		case err == nil:
			m.mu.Lock()
			if m.used == nil {
				m.used = map[string]int64{}
			}
			m.used[v.Name] = used // reported at once, before the pass ends
			m.mu.Unlock()
		case ctx.Err() != nil:
			return
		case errors.Is(err, context.DeadlineExceeded):
			m.logf("sheerglass-agent: measuring volume %s took over %s; keeping its last value", v.Name, m.timeout)
		default:
			m.logf("sheerglass-agent: %v", err)
		}
	}
	m.mu.Lock()
	keep := map[string]bool{}
	for _, v := range m.vols {
		keep[v.Name] = true
	}
	for name := range m.used {
		if !keep[name] {
			delete(m.used, name) // no longer assigned
		}
	}
	m.passes++
	b, _ := json.Marshal(m.used)
	m.mu.Unlock()
	if m.stateDir != "" {
		if err := WriteFileAtomic(filepath.Join(m.stateDir, VolumeUsageFile), b); err != nil {
			m.logf("sheerglass-agent: save volume usage: %v", err)
		}
	}
}

// load reads the last measurements a previous run saved.
func (m *volumeMeter) load() {
	if m.stateDir == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(m.stateDir, VolumeUsageFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			m.logf("sheerglass-agent: read %s: %v", VolumeUsageFile, err)
		}
		return
	}
	var used map[string]int64
	if err := json.Unmarshal(b, &used); err != nil {
		m.logf("sheerglass-agent: %s unreadable, measuring afresh: %v", VolumeUsageFile, err)
		return
	}
	m.mu.Lock()
	m.used = used
	m.mu.Unlock()
}

// measureVolume is volume.Usage, unless a test replaced it.
func (a *Agent) measureVolume(ctx context.Context, dir string) (int64, error) {
	if a.measureHook != nil {
		return a.measureHook(ctx, dir)
	}
	return volume.Usage(ctx, dir)
}
