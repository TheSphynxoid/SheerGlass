package docker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/moby/moby/api/types/jsonstream"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// A pull has two deadlines: one of progress and one in all. A registry that
// starts a pull and never ends it would otherwise hold the apply, and with
// it every organisation's deploys, runs and backups on the node, until the
// agent restarted. A pull that has made no progress for PullStall, or has
// taken PullMax, is given up: it fails its own app's change alone
// (heldApps), with SheerGlass's own reason, and the apply goes on.
//
// Progress is what Docker says of the pull: a layer that moves on to
// another step (downloaded, verified, extracted, complete), or
// pullProgressBytes more of its layers downloaded or extracted since the
// last progress. A registry that sends a byte now and then makes none.

// Pull deadlines (Driver.PullStall, Driver.PullMax when 0).
const (
	DefaultPullStall = 5 * time.Minute
	DefaultPullMax   = time.Hour
	// pullProgressBytes is the least that counts as progress.
	pullProgressBytes = 256 << 10
	// pullCheckEvery is how often a pull's deadlines are checked.
	pullCheckEvery = 15 * time.Second
)

// errPullStalled and errPullTooLong are why a pull was given up: words of
// SheerGlass's own, which the control plane knows.
var (
	errPullStalled = errors.New("the pull made no progress")
	errPullTooLong = errors.New("the pull took too long")
	// errNoAnswer is a registry's access check given up.
	errNoAnswer = errors.New("the registry did not answer")
)

// pullDeadlines is the driver's pull deadlines and the clock they are kept
// by.
func (d *Driver) pullDeadlines() (stall, total time.Duration, clk clock.Clock) {
	stall, total, clk = d.PullStall, d.PullMax, d.Clock
	if stall <= 0 {
		stall = DefaultPullStall
	}
	if total <= 0 {
		total = DefaultPullMax
	}
	if clk == nil {
		clk = clock.Real
	}
	return stall, total, clk
}

// pull pulls ref with the X-Registry-Auth value auth ("" is anonymous),
// within its deadlines: given up, it is errPullStalled or errPullTooLong,
// for so long, never the engine's words.
func (d *Driver) pull(ctx context.Context, ref, auth string) error {
	stall, total, clk := d.pullDeadlines()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	w := &pullWatch{clk: clk, last: clk.Now(), seen: map[string]int64{}, step: map[string]string{}}
	start := w.last
	// The pulls of one apply share one bound (pullsWithin), and a pull
	// tried again after it was given up has a shorter one.
	end := start.Add(total)
	if b, ok := ctx.Value(pullEndKey{}).(time.Time); ok && b.Before(end) {
		end = b
	}
	total = max(end.Sub(start), 0).Round(time.Second)
	if total <= 0 {
		return fmt.Errorf("%w in %s", errPullTooLong, total)
	}
	watched := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			t := clk.NewTimer(pullCheckEvery)
			select {
			case <-stop:
				t.Stop()
				return
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C():
			}
			now := clk.Now()
			switch {
			case !now.Before(end):
				cancel(fmt.Errorf("%w in %s", errPullTooLong, total))
				return
			case now.Sub(w.lastProgress()) >= stall:
				cancel(fmt.Errorf("%w for %s", errPullStalled, stall))
				return
			}
		}
	}()
	defer func() { close(stop); <-watched }()
	given := func(err error) error {
		if cause := context.Cause(ctx); givenUp(cause) {
			return cause
		}
		return err
	}
	resp, err := d.cli.ImagePull(ctx, ref, client.ImagePullOptions{RegistryAuth: auth})
	if err != nil {
		return given(err)
	}
	for m, err := range resp.JSONMessages(ctx) {
		if err != nil {
			return given(err)
		}
		if m.Error != nil {
			return given(m.Error)
		}
		w.saw(m)
	}
	// The stream ended: the pull is done, whatever the watch did since.
	return nil
}

// pullEndKey is the context key of the time by which a pull must be done:
// the end of the bound of an apply's pulls, or of a pull tried again.
type pullEndKey struct{}

// pullsBy bounds the pulls made with the returned context: none goes on
// past end, whatever its own deadlines.
func pullsBy(ctx context.Context, end time.Time) context.Context {
	if b, ok := ctx.Value(pullEndKey{}).(time.Time); ok && b.Before(end) {
		end = b
	}
	return context.WithValue(ctx, pullEndKey{}, end)
}

// givenUp reports whether err is a pull given up for its deadlines.
func givenUp(err error) bool {
	return errors.Is(err, errPullStalled) || errors.Is(err, errPullTooLong) || errors.Is(err, errNoAnswer)
}

// pullWatch follows a pull's progress.
type pullWatch struct {
	clk  clock.Clock
	mu   sync.Mutex
	last time.Time
	// seen is, by layer and step, the bytes Docker said were done; step
	// each layer's last step.
	seen    map[string]int64
	step    map[string]string
	pending int64 // bytes since the last progress
}

// saw notes one of Docker's messages of the pull.
func (w *pullWatch) saw(m jsonstream.Message) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if m.ID == "" {
		return
	}
	if prev, ok := w.step[m.ID]; !ok || prev != m.Status {
		w.step[m.ID] = m.Status
		if ok {
			w.progress()
			return
		}
	}
	if m.Progress == nil {
		return
	}
	k := m.ID + "\x00" + m.Status
	if d := m.Progress.Current - w.seen[k]; d > 0 {
		w.seen[k] = m.Progress.Current
		w.pending += d
		if w.pending >= pullProgressBytes {
			w.progress()
		}
	}
}

// progress marks progress now; the caller holds w.mu.
func (w *pullWatch) progress() {
	w.last, w.pending = w.clk.Now(), 0
}

// lastProgress is when the pull last made progress.
func (w *pullWatch) lastProgress() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}

// within runs f with a context that ends after limit by the driver's
// clock, or with ctx: for an engine call that asks a registry. Cut by
// limit, it is errNoAnswer, for so long: given up, as a pull is.
func (d *Driver) within(ctx context.Context, limit time.Duration, f func(ctx context.Context) error) error {
	_, _, clk := d.pullDeadlines()
	limit = max(limit, 0).Round(time.Second)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	cut := fmt.Errorf("%w in %s", errNoAnswer, limit)
	if limit <= 0 {
		return cut
	}
	t := clk.NewTimer(limit)
	defer t.Stop()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-t.C():
			cancel(cut)
		case <-done:
		}
	}()
	err := f(ctx)
	if err != nil && errors.Is(context.Cause(ctx), errNoAnswer) {
		return cut
	}
	return err
}

// untilEnd is limit, or less: what is left of ctx's bound of pulls
// (pullsBy) at now.
func untilEnd(ctx context.Context, limit time.Duration, now time.Time) time.Duration {
	if end, ok := ctx.Value(pullEndKey{}).(time.Time); ok {
		return min(limit, end.Sub(now))
	}
	return limit
}
