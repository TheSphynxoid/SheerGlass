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

// allocated is the fewest bytes f allocates in five calls. The count is the
// process's: what another test's goroutines allocate meanwhile (a server
// that is still closing) is counted too, so the fewest is taken.
func allocated(f func()) uint64 {
	least := uint64(math.MaxUint64)
	for range 5 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	return least
}

// linearBudget is what reading text of n bytes may allocate: some copies of
// it and the sentences' own, never a copy per part of it (which is a hundred
// times more for the texts here).
func linearBudget(n int) uint64 { return uint64(16*n + 1<<20) }

// A container's error that nests the not-applied mark is read in time and
// memory linear in its size, and says what one mark says.
func TestNestedNotAppliedIsLinear(t *testing.T) {
	s := subject{name: "sg-a"}
	once := takeContainerError(fromOutside(NotAppliedPrefix+"x"), s, nil)
	for _, n := range []int{20_000, 250_000} {
		text := strings.Repeat(NotAppliedPrefix, n) + "x"
		var got string
		if b := allocated(func() { got = takeContainerError(fromOutside(text), s, nil) }); b > linearBudget(len(text)) {
			t.Fatalf("%d marks (%d bytes): %d bytes allocated, want at most %d", n, len(text), b, linearBudget(len(text)))
		}
		if got != once {
			t.Errorf("%d marks: %q, want %q as for one", n, got, once)
		}
	}
}

// No text a node sends costs more than linear time where it is read: a
// message that names one image after another, or that repeats any form a
// reason reads, is classified with a bounded number of passes over it.
func TestRepeatedFormsAreLinear(t *testing.T) {
	k := nodeKnows{containers: map[string]subject{"sg-a": {name: "sg-a"}}, names: []string{"sg-a", "sg-b"}}
	var distinct strings.Builder
	for i := 0; distinct.Len() < maxReasonText-32; i++ {
		fmt.Fprintf(&distinct, "pull image w%d ", i)
	}
	var dotted strings.Builder
	for i := 0; dotted.Len() < maxReasonText-32; i++ {
		fmt.Fprintf(&dotted, "pull image r%d.io/x ", i)
	}
	for name, text := range map[string]string{
		"one word":       strings.Repeat("pull image a ", maxReasonText/13),
		"distinct words": distinct.String(),
		"distinct refs":  dotted.String(),
		"ports":          "port " + strings.Repeat("0.0.0.0:80 in use; port ", maxReasonText/24),
		"bound ports":    strings.Repeat("bind for 0.0.0.0:80 ", maxReasonText/20),
		"quotes":         strings.Repeat(`"a" `, maxReasonText/4),
		"names":          strings.Repeat("sg-a sg-b ", maxReasonText/10),
		"kept tail":      strings.Repeat("; removed it, ", maxReasonText/14) + "the running one is kept",
	} {
		for what, take := range map[string]func(){
			"container": func() { takeContainerError(fromOutside(text), subject{name: "sg-a"}, k.names) },
			"event":     func() { k.takeEvent(eventIn{Event: Event{Kind: eventApplyFailed}, Message: fromOutside(text)}) },
			"run":       func() { takeRunError(fromOutside(text), "registry") },
		} {
			if b := allocated(take); b > linearBudget(len(text)) {
				t.Errorf("%s as a %s's error (%d bytes): %d bytes allocated, want at most %d", name, what, len(text), b, linearBudget(len(text)))
			}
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
