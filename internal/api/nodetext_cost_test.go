package api

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"strings"
	"testing"
	"time"
)

// allocated is the fewest bytes f allocates in five calls, or the first
// count when it is over limit. The count is the process's: what another
// test's goroutines allocate meanwhile (a server that is still closing) is
// counted too, so the fewest is taken.
func allocated(limit uint64, f func()) uint64 {
	least := uint64(math.MaxUint64)
	for range 5 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
		if least > limit {
			break
		}
	}
	return least
}

// linear fails t unless reading text of size n (text(n)) costs at most six
// times what one of size n/4 does: four for a linear reading, eight and more
// for one that copies the text once per part of it. What is measured is
// memory, which the race detector makes larger (its pools keep nothing) but
// no less linear.
func linear(t *testing.T, what string, n int, text func(n int) string, read func(string)) {
	t.Helper()
	small, large := text(n/4), text(n)
	a := allocated(math.MaxUint64, func() { read(small) })
	limit := 6*a + 1<<20
	if b := allocated(limit, func() { read(large) }); b > limit {
		t.Errorf("%s: %d bytes allocated for %d bytes of text, %d for %d: want at most %d", what, a, len(small), b, len(large), limit)
	}
}

// repeat is unit as often as fits in n bytes; unit may use its index.
func repeat(n int, unit func(i int) string) string {
	var b strings.Builder
	for i := 0; ; i++ {
		u := unit(i)
		if b.Len()+len(u) > n {
			return b.String()
		}
		b.WriteString(u)
	}
}

// A container's error that nests the not-applied mark is read in time and
// memory linear in its size, and says what one mark says.
func TestNestedNotAppliedIsLinear(t *testing.T) {
	s := subject{name: "sg-a"}
	once := takeContainerError(fromOutside(NotAppliedPrefix+"x"), s, nil)
	nested := func(n int) string { return strings.Repeat(NotAppliedPrefix, n/len(NotAppliedPrefix)) + "x" }
	const marks = 250_000
	linear(t, "nested marks", marks*len(NotAppliedPrefix), nested, func(text string) {
		if got := takeContainerError(fromOutside(text), s, nil); got != once {
			t.Fatalf("%d bytes of marks: %q, want %q as for one", len(text), got, once)
		}
	})
}

// No text a node sends costs more than linear time where it is read: a
// message that names one image after another, or that repeats any form a
// reason reads, is classified with a bounded number of passes over it.
func TestRepeatedFormsAreLinear(t *testing.T) {
	k := nodeKnows{containers: map[string]subject{"sg-a": {name: "sg-a"}}, names: []string{"sg-a", "sg-b"}}
	same := func(unit string) func(int) string {
		return func(n int) string { return repeat(n, func(int) string { return unit }) }
	}
	for name, text := range map[string]func(int) string{
		"one word":       same("pull image a "),
		"distinct words": func(n int) string { return repeat(n, func(i int) string { return fmt.Sprintf("pull image w%d ", i) }) },
		"distinct refs":  func(n int) string { return repeat(n, func(i int) string { return fmt.Sprintf("pull image r%d.io/x ", i) }) },
		"ports":          func(n int) string { return "port " + same("0.0.0.0:80 in use; port ")(n-5) },
		"bound ports":    same("bind for 0.0.0.0:80 "),
		"quotes":         same(`"a" `),
		"names":          same("sg-a sg-b "),
		"kept tail":      func(n int) string { return same("; removed it, ")(n-23) + "the running one is kept" },
	} {
		for what, read := range map[string]func(string){
			"container": func(s string) { takeContainerError(fromOutside(s), subject{name: "sg-a"}, k.names) },
			"event":     func(s string) { k.takeEvent(eventIn{Event: Event{Kind: eventApplyFailed}, Message: fromOutside(s)}) },
			"run":       func(s string) { takeRunError(fromOutside(s), "registry") },
		} {
			linear(t, name+" as a "+what+"'s error", maxReasonText, text, read)
		}
	}
}

// A hostile node's report does not hold the control plane: another
// organisation's write while it is taken succeeds, in its usual time.
func TestHostileReportStallsNoWrite(t *testing.T) {
	ctx := context.Background()
	var many strings.Builder
	for i := 0; many.Len() < maxReasonText-32; i++ {
		fmt.Fprintf(&many, "pull image w%d ", i)
	}
	cases := map[string]func() Report{
		"nested marks": func() Report {
			return Report{Containers: []ContainerState{{Name: "sg-x", State: StateRunning,
				Error: strings.Repeat(NotAppliedPrefix, 250_000) + "x"}}}
		},
		"many images named": func() Report {
			var rep Report
			for i := 0; i < (MaxBody-1<<16)/many.Len(); i++ {
				rep.Containers = append(rep.Containers, ContainerState{Name: fmt.Sprintf("sg-x%d", i), State: StateRunning, Error: many.String()})
			}
			return rep
		},
		"many containers": func() Report {
			var rep Report
			for len(rep.Containers) < 60_000 {
				rep.Containers = append(rep.Containers, ContainerState{Name: fmt.Sprintf("sg-x%d", len(rep.Containers)), State: StateRunning})
			}
			return rep
		},
		"long events": func() Report {
			var rep Report
			for i := 0; i < 2*maxReportEvents; i++ {
				kind := []string{eventKindRuntime, eventApplyFailed}[i%2]
				rep.Events = append(rep.Events, Event{Kind: kind, Message: fmt.Sprintf("container sg-a could not leave network sg-n: %d %s", i, many.String())})
			}
			return rep
		},
		"many events": func() Report {
			var rep Report
			for len(rep.Events) < 60_000 {
				rep.Events = append(rep.Events, Event{Kind: eventApplyFailed, Message: "x"})
			}
			return rep
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			f, acme := twoOrgs(t, false)
			svc := f.srv.Service()
			acmeOwner := OwnerActor(acme.ID, SourceCLI)
			if _, err := svc.setSecret(ctx, acmeOwner, "crm", "KEY", "v0", true); err != nil {
				t.Fatal(err)
			}
			rep := build()
			done := make(chan error, 1)
			go func() { done <- f.node.Report(ctx, f.nodeID, rep) }()
			for i := 1; ; i++ {
				start := time.Now()
				if _, err := svc.SetSecret(ctx, acmeOwner, "crm", "KEY", fmt.Sprintf("v%d", i)); err != nil {
					t.Fatalf("acme's secret set while the report is taken: %v", err)
				}
				// The usual time is milliseconds; the store's busy wait is 5 s.
				if d := time.Since(start); d > 3*time.Second {
					t.Errorf("acme's secret set took %v while the report was taken", d)
				}
				select {
				case err := <-done:
					if err != nil {
						t.Logf("the report: %v", err)
					}
					return
				default:
				}
			}
		})
	}
}

// A report's texts are read once each, within its budget: an error that
// every container shares has its reason however many there are, and past
// the budget a text has none.
func TestReportTextBudget(t *testing.T) {
	const shared = "start: Error response from daemon: Bind for 0.0.0.0:8080 failed: port is already allocated"
	want := takeContainerError(fromOutside(shared), subject{name: "sg-a"}, nil)
	if want == reasonUnknown {
		t.Fatalf("%q has no reason", shared)
	}
	b := newTextBudget()
	for i := range 5000 {
		if got := readContainerError(fromOutside(shared), subject{name: fmt.Sprintf("sg-%d", i)}, about{budget: b}); got != want {
			t.Fatalf("container %d of 5000: %q, want %q", i, got, want)
		}
	}
	for i := range reportTextBudget / 1000 {
		readContainerError(fromOutside(fmt.Sprintf("%04d %s", i, strings.Repeat("x", 1000))), subject{}, about{budget: b})
	}
	if got := readContainerError(fromOutside(shared+strings.Repeat(" again", 200)), subject{name: "sg-a"}, about{budget: b}); got != reasonUnknown {
		t.Errorf("past the budget: %q, want %q", got, reasonUnknown)
	}
	if got := readContainerError(fromOutside(shared), subject{name: "sg-a"}, about{budget: b}); got != want {
		t.Errorf("a text read before the budget ran out: %q, want %q", got, want)
	}
}
