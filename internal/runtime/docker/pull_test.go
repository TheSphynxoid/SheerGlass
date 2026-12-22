package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// drip answers a pull: the layer's first message, then, for each value
// received on more, that many more bytes of it, until more is closed (the
// pull ends) or the pull is given up.
func drip(more <-chan int, sent chan<- struct{}) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		// Downloading from the first: only bytes make progress.
		w.Write([]byte(`{"status":"Downloading","id":"l1"}` + "\n"))
		fl.Flush()
		done := 0
		for {
			select {
			case n, ok := <-more:
				if !ok {
					w.Write([]byte(`{"status":"Pull complete","id":"l1"}` + "\n"))
					return
				}
				done += n
				fmt.Fprintf(w, `{"status":"Downloading","id":"l1","progressDetail":{"current":%d,"total":99999999}}`+"\n", done)
				fl.Flush()
				sent <- struct{}{}
			case <-r.Context().Done():
				return
			}
		}
	}
}

// pullWith starts d's pull of an image from a registry that answers with
// drip; the pull's outcome arrives on the returned channel.
func pullWith(t *testing.T, more chan int) (*Driver, *clock.Fake, chan struct{}, <-chan error) {
	t.Helper()
	sent := make(chan struct{})
	f := &fakeEngine{pull: drip(more, sent)}
	d := newDriver(f.client(t), t.TempDir())
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	d.Clock = clk
	out := make(chan error, 1)
	go func() { out <- d.pull(context.Background(), "registry.lan/x:1", "") }()
	return d, clk, sent, out
}

// pullStep waits until the pull waits on clk or has ended: ended, it returns
// its outcome; else it sends feed (when not nil) and moves clk on by
// pullCheckEvery.
func pullStep(t *testing.T, clk *clock.Fake, out <-chan error, feed func()) (error, bool) {
	t.Helper()
	testwait.For(t, "the pull waits or ends", func() bool { return clk.Waiting() > 0 || len(out) > 0 })
	if len(out) > 0 {
		return <-out, true
	}
	if feed != nil {
		feed()
	}
	clk.Advance(pullCheckEvery)
	return nil, false
}

// A registry that starts a pull and then sends next to nothing has the
// pull given up once it made no progress for PullStall: in SheerGlass's
// own words, never the engine's.
func TestPullWithoutProgressIsGivenUp(t *testing.T) {
	more := make(chan int)
	_, clk, sent, out := pullWith(t, more)
	feed := func() { more <- 1; <-sent } // a byte now and then: no progress
	for i := 0; ; i++ {
		err, ended := pullStep(t, clk, out, feed)
		if !ended {
			continue
		}
		if got := time.Duration(i) * pullCheckEvery; got != DefaultPullStall {
			t.Errorf("given up after %s, want %s", got, DefaultPullStall)
		}
		if !errors.Is(err, errPullStalled) || err.Error() != "the pull made no progress for 5m0s" {
			t.Errorf("err = %v, want the pull given up for want of progress", err)
		}
		return
	}
}

// A pull that goes on is never given up for want of progress, only once
// it has taken PullMax; one that ends is fine.
func TestPullThatGoesOnHasItsTime(t *testing.T) {
	more := make(chan int)
	_, clk, sent, out := pullWith(t, more)
	feed := func() { more <- 1 << 20; <-sent }
	for i := 0; ; i++ {
		err, ended := pullStep(t, clk, out, feed)
		if !ended {
			continue
		}
		if got := time.Duration(i) * pullCheckEvery; got != DefaultPullMax {
			t.Errorf("given up after %s, want %s", got, DefaultPullMax)
		}
		if !errors.Is(err, errPullTooLong) || err.Error() != "the pull took too long in 1h0m0s" {
			t.Errorf("err = %v, want the pull given up for its length", err)
		}
		break
	}

	more = make(chan int)
	_, clk, sent, out = pullWith(t, more)
	more <- 1 << 20
	<-sent
	close(more)
	if err := <-out; err != nil {
		t.Errorf("a pull that ends: %v", err)
	}
}

// A registry that never answers at all has the pull given up too.
func TestPullThatNeverStartsIsGivenUp(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	f := &fakeEngine{pull: func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}}
	d := newDriver(f.client(t), t.TempDir())
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	d.Clock = clk
	out := make(chan error, 1)
	go func() { out <- d.pull(context.Background(), "registry.lan/x:1", "") }()
	for i := 0; ; i++ {
		err, ended := pullStep(t, clk, out, nil)
		if !ended {
			continue
		}
		if got := time.Duration(i) * pullCheckEvery; got != DefaultPullStall || !errors.Is(err, errPullStalled) {
			t.Errorf("after %s: err = %v", got, err)
		}
		return
	}
}
