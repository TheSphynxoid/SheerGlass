package agent

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// exclusiveFree reports whether cleanup could take the work lock now; it
// lets go of it at once.
func exclusiveFree(l *workLock) bool {
	release, ok := l.tryExclusive()
	release()
	return ok
}

// Two shared holds are held at once: the second never waits for the first.
func TestSharedHoldsRunTogether(t *testing.T) {
	var l workLock
	first := l.shared()
	defer first()
	got := make(chan func(), 1) // never blocks its sender, also when the test failed
	go func() { got <- l.shared() }()
	select {
	case second := <-got:
		second()
	case <-time.After(testwait.Ceiling):
		t.Fatal("a second shared hold waited for the first")
	}
}

// tryExclusive fails while any shared hold is held, never waits, and
// succeeds once every hold is released. Releases are idempotent.
func TestExclusiveRefusedWhileShared(t *testing.T) {
	var l workLock
	a, b := l.shared(), l.shared()
	if exclusiveFree(&l) {
		t.Fatal("tryExclusive succeeded under two shared holds")
	}
	a()
	a() // idempotent: must not release b's hold
	if exclusiveFree(&l) {
		t.Fatal("tryExclusive succeeded under one shared hold (a double release freed another's)")
	}
	b()
	release, ok := l.tryExclusive()
	if !ok {
		t.Fatal("tryExclusive failed with no hold")
	}
	if again, ok := l.tryExclusive(); ok {
		again()
		t.Fatal("a second exclusive hold was given")
	}
	release()
	release() // idempotent
	if !exclusiveFree(&l) {
		t.Fatal("tryExclusive failed after the exclusive hold was released")
	}
}

// While cleanup keeps trying for the lock, new shared holds are taken
// without waiting: the try never marks a writer pending.
func TestExclusiveNeverDelaysShared(t *testing.T) {
	var l workLock
	busy := l.shared() // work in progress: every try fails
	stop := make(chan struct{})
	var tries atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if release, ok := l.tryExclusive(); ok {
				release()
			}
			tries.Add(1)
		}
	}()
	defer func() { close(stop); wg.Wait() }()
	testwait.For(t, "the try loop to start", func() bool { return tries.Load() > 0 })

	const n = 200
	var taken atomic.Int64
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release := l.shared()
			taken.Add(1)
			release()
		}()
	}
	testwait.For(t, "every shared hold to be taken during the try loop", func() bool { return taken.Load() == n })
	busy()
	// With no work, the loop gets it.
	before := tries.Load()
	testwait.For(t, "the try loop to go on", func() bool { return tries.Load() > before })
}

// A panic between taking and releasing a hold, with the release deferred,
// leaves the lock free.
func TestSharedReleasedOnPanic(t *testing.T) {
	var l workLock
	func() {
		defer func() { _ = recover() }()
		release := l.shared()
		defer release()
		panic("boom")
	}()
	if !exclusiveFree(&l) {
		t.Fatal("a panic left the shared hold held")
	}
}

// An apply holds the work lock shared while the runtime applies, and lets
// go of it once the runtime returns.
func TestApplyHoldsShared(t *testing.T) {
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	entered := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	rt := &fakeRuntime{}
	rt.onApply = func(*model.Assignment) {
		once.Do(func() { close(entered) })
		<-unblock
	}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	stop := startAgent(t, a)
	var unblockOnce sync.Once
	letGo := func() { unblockOnce.Do(func() { close(unblock) }) }
	t.Cleanup(letGo) // runs before startAgent's stop: a failure never hangs
	select {
	case <-entered:
	case <-time.After(testwait.Ceiling):
		t.Fatal("the apply never started")
	}
	if exclusiveFree(&a.work) {
		t.Fatal("cleanup could take the work lock during an apply")
	}
	letGo()
	stop()
	if !exclusiveFree(&a.work) {
		t.Fatal("the work lock is still held after the agent stopped")
	}
	if len(rt.appliedGens()) == 0 {
		t.Fatal("nothing was applied")
	}
}

// holdRunRuntime records, at a run's start (its image pull) and at its
// removal, whether cleanup could have taken the work lock.
type holdRunRuntime struct {
	*runRuntime
	a                     atomic.Pointer[Agent]
	startFree, removeFree atomic.Int64 // times the lock was free
	starts, removes       atomic.Int64
}

func (h *holdRunRuntime) StartRun(ctx context.Context, s runtime.RunSpec) error {
	h.starts.Add(1)
	if exclusiveFree(&h.a.Load().work) {
		h.startFree.Add(1)
	}
	return h.runRuntime.StartRun(ctx, s)
}

func (h *holdRunRuntime) RemoveRun(ctx context.Context, id string) error {
	h.removes.Add(1)
	if exclusiveFree(&h.a.Load().work) {
		h.removeFree.Add(1)
	}
	return h.runRuntime.RemoveRun(ctx, id)
}

// A run holds the work lock from before its pull until its container is
// removed, whether it was started or adopted, and lets go once it ends.
func TestRunHoldsShared(t *testing.T) {
	t.Run("new", func(t *testing.T) {
		s := newRunServer(t)
		rt := &holdRunRuntime{runRuntime: newRunRuntime()}
		s.add(nodeRun("rn-01", "print", "ok\n", "0"))
		a, _ := newRunAgent(t, s, rt)
		rt.a.Store(a)
		stop := startAgent(t, a)
		testwait.For(t, "the run to finish and be removed", both(finished(s, "rn-01"), removed(rt.runRuntime, "rn-01")))
		testwait.For(t, "the run's hold to be released", func() bool { return exclusiveFree(&a.work) })
		stop()
		if rt.starts.Load() == 0 || rt.startFree.Load() != 0 {
			t.Errorf("starts %d, %d of them with the work lock free; want every start held", rt.starts.Load(), rt.startFree.Load())
		}
		if rt.removes.Load() == 0 || rt.removeFree.Load() != 0 {
			t.Errorf("removes %d, %d of them with the work lock free; want every removal held", rt.removes.Load(), rt.removeFree.Load())
		}
	})
	t.Run("adopted", func(t *testing.T) {
		s := newRunServer(t)
		rt := &holdRunRuntime{runRuntime: newRunRuntime()}
		rt.adopt(&fakeRun{id: "rn-02", exit: 0, startedAt: time.Now(), deadline: time.Now().Add(time.Hour)})
		a, _ := newRunAgent(t, s, rt)
		rt.a.Store(a)
		stop := startAgent(t, a)
		testwait.For(t, "the adopted run to be removed", removed(rt.runRuntime, "rn-02"))
		testwait.For(t, "the run's hold to be released", func() bool { return exclusiveFree(&a.work) })
		stop()
		if rt.removes.Load() == 0 || rt.removeFree.Load() != 0 {
			t.Errorf("removes %d, %d of them with the work lock free; want every removal held", rt.removes.Load(), rt.removeFree.Load())
		}
	})
}

// The work lock is safe because nothing calls Lock on it: a pending writer
// would make work wait for other work (workLock's comment). Its mutex is
// used only in worklock.go, and there only through these methods.
func TestWorkLockNeverLocks(t *testing.T) {
	allowed := map[string]bool{"RLock": true, "RUnlock": true, "TryLock": true, "Unlock": true}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]int{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			inner, ok := sel.X.(*ast.SelectorExpr)
			switch {
			case !ok:
			case inner.Sel.Name == "work" && sel.Sel.Name != "shared" && sel.Sel.Name != "tryExclusive" && sel.Sel.Name != "awaited":
				t.Errorf("%s: the work lock's %s is used; only shared, tryExclusive and awaited may be", fset.Position(n.Pos()), sel.Sel.Name)
			case inner.Sel.Name == "mu" && name == "worklock.go":
				calls[sel.Sel.Name]++
				if !allowed[sel.Sel.Name] {
					t.Errorf("%s: the work lock calls %s", fset.Position(n.Pos()), sel.Sel.Name)
				}
			}
			return true
		})
	}
	if calls["TryLock"] != 1 || calls["RLock"] != 1 {
		t.Errorf("worklock.go's mutex calls = %v; this test no longer sees them", calls)
	}
}
