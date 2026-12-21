package api

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"runtime"
	"strings"
	"sync"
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

	// Under the length guard, the marks are stripped and the text after
	// them read: a thousand say what one does.
	const known = "start: Error response from daemon: Bind for 0.0.0.0:8080 failed: port is already allocated"
	one := takeContainerError(fromOutside(NotAppliedPrefix+known), s, nil)
	if !strings.HasPrefix(one, notAppliedYet) || strings.Contains(one, reasonUnknown) {
		t.Fatalf("one mark before %q: %q, want its reason", known, one)
	}
	thousand := strings.Repeat(NotAppliedPrefix, 1000) + known
	if len(thousand) > maxNodeText {
		t.Fatalf("%d bytes: over the length guard", len(thousand))
	}
	if got := takeContainerError(fromOutside(thousand), s, nil); got != one {
		t.Errorf("a thousand marks: %q, want %q as for one", got, one)
	}
}

// No text a node sends costs more than linear time where it is read: a
// message that names one image after another, or that repeats any form a
// reason reads, is classified with a bounded number of passes over it.
func TestRepeatedFormsAreLinear(t *testing.T) {
	k := nodeKnows{containers: map[string]subject{"sg-a": {name: "sg-a"}}, names: []string{"sg-a", "sg-b"}}
	same := func(unit string) func(int) string {
		return func(n int) string { return repeat(n, func(int) string { return unit }) }
	}
	numbered := func(form string) func(int) string {
		return func(n int) string { return repeat(n, func(i int) string { return fmt.Sprintf(form, i) }) }
	}
	for name, text := range map[string]func(int) string{
		"one word":       same("pull image a "),
		"distinct words": numbered("pull image w%d "),
		"distinct refs":  numbered("pull image r%d.io/x "),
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
	t.Run("generation raised meanwhile", hostileReportWordedAgainOutside)
}

// A report's texts are read within its budget, every reading charged: an
// error that a thousand containers share has its reason in each, and past
// the budget no text is read, not even one read before.
func TestReportTextBudget(t *testing.T) {
	const shared = "start: Error response from daemon: Bind for 0.0.0.0:8080 failed: port is already allocated"
	want := takeContainerError(fromOutside(shared), subject{name: "sg-a"}, nil)
	if want == reasonUnknown {
		t.Fatalf("%q has no reason", shared)
	}
	b := newTextBudget()
	for i := range 1000 {
		if got := readContainerError(fromOutside(shared), subject{name: fmt.Sprintf("sg-%d", i)}, about{budget: b}); got != want {
			t.Fatalf("container %d of 1000: %q, want %q", i, got, want)
		}
	}
	for i := range reportTextBudget / 1000 {
		readContainerError(fromOutside(fmt.Sprintf("%04d %s", i, strings.Repeat("x", 1000))), subject{}, about{budget: b})
	}
	if b.unread == 0 {
		t.Fatal("the budget was not spent")
	}
	if got := readContainerError(fromOutside(shared), subject{name: "sg-a"}, about{budget: b}); got != reasonUnread {
		t.Errorf("past the budget: %q, want %q", got, reasonUnread)
	}
	if got := readContainerError(fromOutside(NotAppliedPrefix+shared), subject{name: "sg-a"}, about{budget: b}); got != notAppliedYet+reasonUnread {
		t.Errorf("past the budget, not applied: %q, want %q", got, notAppliedYet+reasonUnread)
	}
}

// No text of a node's report is worded inside the report's transaction, nor
// read there at all: handleReport's transaction calls no function that reads
// an outsideText.
func TestNoWordingInTheReportTransaction(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "nodes.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	readers := map[string]bool{"takeReport": true, "takeReportOf": true, "takeEvent": true, "readContainerError": true,
		"takeContainerError": true, "classify": true, "applyFailed": true, "plainReport": true, "raw": true}
	found := false
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "handleReport" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Tx" {
				return true
			}
			for _, arg := range call.Args {
				lit, ok := arg.(*ast.FuncLit)
				if !ok {
					continue
				}
				found = true
				ast.Inspect(lit.Body, func(n ast.Node) bool {
					c, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					name := ""
					switch fun := c.Fun.(type) {
					case *ast.Ident:
						name = fun.Name
					case *ast.SelectorExpr:
						name = fun.Sel.Name
					}
					if readers[name] {
						t.Errorf("%s: the report's transaction calls %s, which reads the node's text", fset.Position(c.Pos()), name)
					}
					return true
				})
			}
			return true
		})
	}
	if !found {
		t.Fatal("handleReport has no transaction")
	}
}

// wordingRecorder sets reportWordingHook for the test: hook runs for each
// report worded, and the hook is removed at the end.
func wordingRecorder(t *testing.T, hook func(gen int64)) {
	t.Helper()
	reportWordingHook = hook
	t.Cleanup(func() { reportWordingHook = nil })
}

// raiseGeneration sends a report of f's node that raises its generation by
// one, as a node does that a restored control plane is behind.
func raiseGeneration(t *testing.T, f *fixture) {
	t.Helper()
	g, err := f.st.AssignmentGeneration(context.Background(), f.nodeID)
	if err != nil {
		t.Error(err)
		return
	}
	if err := f.node.Report(context.Background(), f.nodeID, Report{Generation: g + 1, Seen: g + 1}); err != nil {
		t.Error(err)
	}
}

// A hostile report whose node's generation changes while it is worded (a
// report that raises it, sent beside) is worded again outside the
// transaction, never inside it: meanwhile another organisation's write goes
// through at once. A case of TestHostileReportStallsNoWrite.
func hostileReportWordedAgainOutside(t *testing.T) {
	ctx := context.Background()
	f, acme := twoOrgs(t, false)
	svc := f.srv.Service()
	acmeOwner := OwnerActor(acme.ID, SourceCLI)
	if _, err := svc.setSecret(ctx, acmeOwner, "crm", "KEY", "v0", true); err != nil {
		t.Fatal(err)
	}
	var many strings.Builder
	for i := 0; many.Len() < maxReasonText-32; i++ {
		fmt.Fprintf(&many, "pull image w%d ", i)
	}
	var hostile Report
	for i := 0; i < (MaxBody-1<<16)/many.Len(); i++ {
		hostile.Containers = append(hostile.Containers, ContainerState{Name: fmt.Sprintf("sg-x%d", i), State: StateRunning, Error: many.String()})
	}
	var mu sync.Mutex
	hostileWordings, raised := 0, false
	wordingRecorder(t, func(gen int64) {
		mu.Lock()
		if gen != 0 { // the report that raises the generation
			mu.Unlock()
			return
		}
		hostileWordings++
		first := !raised
		raised = true
		mu.Unlock()
		if first {
			// Beside the hostile report, between its words and its
			// transaction: a report that raises the node's generation.
			raiseGeneration(t, f)
			return
		}
		// Worded again: no transaction may be open meanwhile.
		wctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if _, err := svc.SetSecret(wctx, acmeOwner, "crm", "KEY", "while worded again"); err != nil {
			t.Errorf("acme's secret set while the report was worded again: %v", err)
		}
	})
	if err := f.node.Report(ctx, f.nodeID, hostile); err != nil {
		t.Fatalf("the hostile report: %v", err)
	}
	if hostileWordings < 2 {
		t.Errorf("the report was worded %d times; its generation changed meanwhile, so twice", hostileWordings)
	}
}

// A report whose node's assignment changes every time it is worded is
// refused after a few tries, with SheerGlass's reason; the next one goes
// through.
func TestReportRefusedWhileItsAssignmentKeepsChanging(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	var mu sync.Mutex
	wordings, on := 0, true
	wordingRecorder(t, func(gen int64) {
		mu.Lock()
		if gen != 0 || !on {
			mu.Unlock()
			return
		}
		wordings++
		mu.Unlock()
		raiseGeneration(t, f)
	})
	err := f.node.Report(ctx, f.nodeID, Report{Containers: []ContainerState{{Name: "sg-x", State: StateRunning, Error: "x"}}})
	if err == nil || !strings.Contains(err.Error(), "changed while its report was read") {
		t.Fatalf("report = %v, want the refusal", err)
	}
	if wordings != maxReportWordings {
		t.Errorf("worded %d times, want %d", wordings, maxReportWordings)
	}
	mu.Lock()
	on = false
	mu.Unlock()
	if err := f.node.Report(ctx, f.nodeID, Report{}); err != nil {
		t.Fatalf("the next report: %v", err)
	}
}

// Past a report's budget, a text is not read at all, whatever pass would
// read it, and its reason says the report was too large to read whole. The
// log says so once per node and hour, with none of the node's text.
func TestTooLargeToReadWhole(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	logs := captureLog(t)
	const marker = "MARKER-of-the-node"
	in := reportIn{}
	for i := 0; i < 2*reportTextBudget/1000; i++ {
		in.Containers = append(in.Containers, containerStateIn{ContainerState: ContainerState{Name: fmt.Sprintf("sg-x%d", i)},
			Error: fromOutside(fmt.Sprintf("%04d %s %s", i, marker, strings.Repeat("x", 1000)))})
	}
	svc := f.srv.Service()
	rep, _ := svc.takeReportOf(ctx, f.st, f.nodeID, in)
	if got := rep.Containers[len(rep.Containers)-1].Error; got != reasonUnread {
		t.Errorf("the last container's reason is %q, want %q", got, reasonUnread)
	}
	svc.takeReportOf(ctx, f.st, f.nodeID, in)
	if n := strings.Count(logs.String(), "too large to read whole"); n != 1 {
		t.Errorf("logged %d times, want once:\n%s", n, logs)
	}
	if strings.Contains(logs.String(), marker) {
		t.Error("the log carries the node's text")
	}

	// Once spent, no pass reads a text: not the prefixes, the steps, the
	// kept tail, the ports, nor the event forms.
	k := nodeKnows{budget: newTextBudget(), names: []string{"sg-a"}}
	k.budget.left = 0
	long := strings.Repeat("bind for 0.0.0.0:80 ", maxReasonText/20)
	container := fromOutside("container sg-a: " + long)
	runtimeEvent := eventIn{Event: Event{Kind: eventKindRuntime}, Message: fromOutside("files directories were not swept: " + long)}
	failureEvent := eventIn{Event: Event{Kind: eventApplyFailed}, Message: fromOutside("generation 3: " + long)}
	for what, read := range map[string]func() string{
		"container":     func() string { return readContainerError(container, subject{name: "sg-a"}, about{budget: k.budget}) },
		"runtime event": func() string { return k.takeEvent(runtimeEvent) },
		"failure event": func() string { return k.takeEvent(failureEvent) },
	} {
		var got string
		if b := allocated(math.MaxUint64, func() { got = read() }); b > 4<<10 {
			t.Errorf("%s past the budget: %d bytes allocated, as if it was read", what, b)
		}
		if got != reasonUnread {
			t.Errorf("%s past the budget: %q, want %q", what, got, reasonUnread)
		}
	}
}
