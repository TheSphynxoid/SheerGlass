package agent

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// While an apply runs, however long its pulls take, the node goes on
// polling, once a minute, for nothing: a server of any version notes it as
// alive and answers no assignment. It stops when the apply ends, before
// its report.
func TestApplyShowsTheNodeAlive(t *testing.T) {
	fs := newFakeServer(t)
	fs.always, fs.respectAfter = asg(7, "web"), true // a real server's answer to a lower after
	release, applying := make(chan struct{}), make(chan struct{})
	rt := &fakeRuntime{onApply: func(*model.Assignment) { close(applying); <-release }}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.Version = "v0.18.0"
	fake := clock.NewFake(watchStart)
	a.aliveClock = fake
	ended := make(chan struct{})
	go func() { a.apply(context.Background(), asg(3, "web")); close(ended) }()
	<-applying
	fake.BlockUntil(1)
	if n := fs.polls(); n != 0 {
		t.Fatalf("%d polls as the apply began, want none: a short apply needs none", n)
	}
	const beats = 20
	for i := range beats {
		fake.BlockUntil(1)
		fake.Advance(aliveEvery)
		testwait.For(t, "a poll during the apply", func() bool { return fs.polls() == i+1 })
	}
	fs.mu.Lock()
	for i, after := range fs.afters {
		if after != math.MaxInt64 {
			t.Errorf("poll %d asked for what is after %d: an assignment it would lose", i, after)
		}
	}
	for _, want := range []string{"seal=1", "rolling=1", "rename=1", "verify=1", "alive=applying", "version=v0.18.0"} {
		if !strings.Contains(fs.queries[0], want) {
			t.Errorf("the poll %q lacks %s: the server would take the node for an older agent", fs.queries[0], want)
		}
	}
	if strings.Contains(fs.queries[0], "rotate") {
		t.Errorf("the poll asks for a key challenge it does not read: %q", fs.queries[0])
	}
	fs.mu.Unlock()
	if n := fs.reportCount(); n != 0 {
		t.Errorf("%d reports during the apply", n)
	}
	close(release)
	<-ended
	if fs.reportCount() != 1 || fs.polls() != beats || fake.Waiting() != 0 {
		t.Errorf("%d reports, %d polls and %d timers after the apply, want 1, %d and none", fs.reportCount(), fs.polls(), fake.Waiting(), beats)
	}
}

// After aliveFor the signs of life end though the apply has not: a wedged
// engine is still told of.
func TestSignsOfLifeAreBounded(t *testing.T) {
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	fake := clock.NewFake(watchStart)
	a.aliveClock = fake
	ended := make(chan struct{})
	go func() { a.keepAlive(context.Background()); close(ended) }()
	fake.BlockUntil(1)
	fake.Advance(aliveFor - time.Second)
	testwait.For(t, "the last poll", func() bool { return fs.polls() == 1 })
	fake.BlockUntil(1)
	fake.Advance(aliveEvery)
	select {
	case <-ended:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the node is shown alive without end")
	}
	if n := fs.polls(); n != 1 {
		t.Errorf("%d polls, want none after %v", n, aliveFor)
	}
}

// The end of an apply ends a sign of life in flight at once: the loop does
// not wait for the server's answer.
func TestApplyEndsWithASignOfLifeInFlight(t *testing.T) {
	fs := newFakeServer(t)
	fs.hangPoll = true
	release, applying := make(chan struct{}), make(chan struct{})
	rt := &fakeRuntime{onApply: func(*model.Assignment) { close(applying); <-release }}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	fake := clock.NewFake(watchStart)
	a.aliveClock = fake
	ended := make(chan struct{})
	go func() { a.apply(context.Background(), asg(3, "web")); close(ended) }()
	<-applying
	fake.BlockUntil(1)
	fake.Advance(aliveEvery)
	testwait.For(t, "the poll", func() bool { return fs.polls() == 1 })
	close(release)
	select {
	case <-ended:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the apply waits for the poll's answer")
	}
	if fs.reportCount() != 1 || fake.Waiting() != 0 {
		t.Errorf("%d reports, %d timers left", fs.reportCount(), fake.Waiting())
	}
}
