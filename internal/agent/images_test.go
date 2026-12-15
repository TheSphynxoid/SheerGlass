package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

var imageT0 = time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)

func webUse(id, deployment string) runtime.ImageUse {
	return runtime.ImageUse{Ref: "example.net/shop:" + deployment, ID: id, Digests: []string{"example.net/shop@sha256:" + id},
		Org: "o-acme", App: "shop", Service: "web", Deployment: deployment}
}

func recordOf(t *testing.T, b *imageBook, id string) imageRecord {
	t.Helper()
	for _, r := range b.records() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no record of %s in %+v", id, b.records())
	return imageRecord{}
}

// One image used by 12 deployments of one service keeps the newest 10
// uses of that service, and every use of another; LastUsed moves forward.
func TestImageBookKeepsUsesPerService(t *testing.T) {
	b, err := loadImageBook(filepath.Join(t.TempDir(), ImagesFile))
	if err != nil {
		t.Fatal(err)
	}
	worker := runtime.ImageUse{ID: "sha256:one", Ref: "example.net/shop:1", Org: "o-acme", App: "shop", Service: "worker", Deployment: "dp-0"}
	b.note(worker, imageT0)
	var at time.Time
	for i := 1; i <= 12; i++ {
		at = imageT0.Add(time.Duration(i) * 2 * time.Hour)
		u := webUse("sha256:one", fmt.Sprintf("dp-%d", i))
		u.Ref = "example.net/shop:1"
		b.note(u, at)
		if got := recordOf(t, b, "sha256:one").LastUsed; !got.Equal(at) {
			t.Fatalf("after use %d LastUsed = %v, want %v", i, got, at)
		}
	}
	r := recordOf(t, b, "sha256:one")
	var web []string
	workers := 0
	for _, u := range r.Uses {
		switch u.Service {
		case "web":
			web = append(web, u.Deployment)
		case "worker":
			workers++
		}
	}
	want := []string{"dp-3", "dp-4", "dp-5", "dp-6", "dp-7", "dp-8", "dp-9", "dp-10", "dp-11", "dp-12"}
	if !slices.Equal(web, want) {
		t.Errorf("web uses %v, want the newest 10 %v", web, want)
	}
	if workers != 1 {
		t.Errorf("worker uses %d, want 1 (another service's are kept)", workers)
	}
	// A use within the hour changes nothing; LastUsed never moves back.
	b.note(webUse("sha256:one", "dp-12"), at.Add(10*time.Minute))
	b.note(webUse("sha256:one", "dp-12"), at.Add(-time.Hour))
	if got := recordOf(t, b, "sha256:one").LastUsed; !got.Equal(at) {
		t.Errorf("LastUsed = %v, want %v", got, at)
	}
	if b.note(runtime.ImageUse{Ref: "x:1"}, at); len(b.records()) != 1 {
		t.Errorf("a use without an ID was recorded: %+v", b.records())
	}
}

// A saved record loads equal, and the file holds no registry credential.
func TestImageBookSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), ImagesFile)
	b, _ := loadImageBook(path)
	b.note(webUse("sha256:one", "dp-1"), imageT0)
	pulled := webUse("sha256:two", "dp-2")
	pulled.Pulled = true
	b.note(pulled, imageT0.Add(time.Hour))
	b.note(runtime.ImageUse{Ref: "example.net/tools:1", ID: "sha256:three", Org: "o-acme", App: "shop", Service: "run:run"}, imageT0.Add(2*time.Hour))
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	again, err := loadImageBook(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := again.records(), b.records(); !reflect.DeepEqual(got, want) {
		t.Errorf("loaded %+v\nsaved  %+v", got, want)
	}
	if st, err := os.Stat(path); err != nil || (!isWindows && st.Mode().Perm() != 0o600) {
		t.Errorf("stat %v, %v; want mode 0600", st, err)
	}
	data, _ := os.ReadFile(path)
	for _, bad := range []string{"password", "auth", "token"} {
		if strings.Contains(strings.ToLower(string(data)), bad) {
			t.Errorf("the record mentions %q: %s", bad, data)
		}
	}
}

// A corrupt record is set aside and the record starts empty (never
// fatal); a temp file a crash left behind is ignored; the next save
// writes a good file.
func TestImageBookCorruptStartsEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ImagesFile)
	for name, content := range map[string]string{
		"not json":      `{"version":1,"images":[{"id":"sha256:o`,
		"other version": `{"version":99,"images":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			os.WriteFile(path, []byte(content), 0o600)
			os.WriteFile(filepath.Join(dir, "."+ImagesFile+".tmp-123"), []byte("half"), 0o600)
			b, err := loadImageBook(path)
			if b == nil || err == nil || !strings.Contains(err.Error(), "corrupt") || strings.Contains(err.Error(), "sha256:o") {
				t.Fatalf("load = %v, %v; want an empty record and an error naming no content", b, err)
			}
			if len(b.records()) != 0 {
				t.Errorf("records %+v, want none", b.records())
			}
			if got, _ := os.ReadFile(path + ".corrupt"); string(got) != content {
				t.Errorf("set aside %q, want %q", got, content)
			}
			b.note(webUse("sha256:one", "dp-1"), imageT0)
			if err := b.save(); err != nil {
				t.Fatal(err)
			}
			if again, err := loadImageBook(path); err != nil || len(again.records()) != 1 {
				t.Errorf("reload = %+v, %v", again, err)
			}
		})
	}
}

// A tag that moved to another image leaves the image it named before.
func TestImageBookRefMovesWithTheTag(t *testing.T) {
	b, _ := loadImageBook("")
	u := webUse("sha256:old", "dp-1")
	u.Ref = "example.net/shop:latest"
	b.note(u, imageT0)
	u = webUse("sha256:new", "dp-2")
	u.Ref = "example.net/shop:latest"
	b.note(u, imageT0.Add(time.Hour))
	if r := recordOf(t, b, "sha256:old"); len(r.Refs) != 0 || len(r.Uses) != 1 {
		t.Errorf("old image = %+v, want no refs and its use kept", r)
	}
	if r := recordOf(t, b, "sha256:new"); !slices.Equal(r.Refs, []string{"example.net/shop:latest"}) {
		t.Errorf("new image refs = %v", r.Refs)
	}
}

// Notes and saves from many goroutines (applies and runs) lose nothing,
// and the file left is the newest record.
func TestImageBookConcurrentNotes(t *testing.T) {
	path := filepath.Join(t.TempDir(), ImagesFile)
	b, _ := loadImageBook(path)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			b.note(webUse(fmt.Sprintf("sha256:%02d", i), "dp-1"), imageT0)
			if err := b.save(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	again, err := loadImageBook(path)
	if err != nil || len(again.records()) != 16 {
		t.Fatalf("reload has %d records, %v; want 16", len(again.records()), err)
	}
}

// A save that cannot write keeps the change for the next one.
func TestImageBookFailedSaveRetries(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "state")
	os.WriteFile(blocker, []byte("a file, not a directory"), 0o600)
	b, _ := loadImageBook(filepath.Join(blocker, ImagesFile))
	b.note(webUse("sha256:one", "dp-1"), imageT0)
	if err := b.save(); err == nil {
		t.Fatal("saved under a file")
	}
	b.path = filepath.Join(dir, ImagesFile)
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	if again, _ := loadImageBook(b.path); len(again.records()) != 1 {
		t.Errorf("the retried save lost the change: %+v", again.records())
	}
}

// imagedRuntime is fakeRuntime whose Apply reports one image per
// container: its ID is "sha256:" + the container's service label.
type imagedRuntime struct{ *fakeRuntime }

func (f imagedRuntime) Apply(ctx context.Context, a *model.Assignment) (runtime.Report, error) {
	rep, err := f.fakeRuntime.Apply(ctx, a)
	for _, c := range a.Containers {
		svc := c.Labels["sheerglass.service"]
		rep.Images = append(rep.Images, runtime.ImageUse{Ref: c.Image, ID: "sha256:" + svc, Pulled: true,
			Org: c.Labels["sheerglass.org"], App: c.Labels["sheerglass.app"], Service: svc, Deployment: c.Labels["sheerglass.deployment"]})
	}
	return rep, err
}

func twoServices(gen int64, deployment string) *model.Assignment {
	a := &model.Assignment{Generation: gen, NodeID: "n-1"}
	for _, svc := range []string{"web", "worker"} {
		a.Containers = append(a.Containers, model.Container{Name: "sg-shop-" + svc, Image: "example.net/shop-" + svc + ":1",
			Labels: map[string]string{"sheerglass.org": "o-acme", "sheerglass.app": "shop", "sheerglass.service": svc, "sheerglass.deployment": deployment}})
	}
	return a
}

// After an apply of two services the record holds both images with their
// deployment, in the state dir; a failed apply still records what it had.
func TestApplyRecordsImages(t *testing.T) {
	fs := newFakeServer(t)
	rt := imagedRuntime{&fakeRuntime{}}
	dir := t.TempDir()
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	a.imageClock = clock.NewFake(imageT0)
	a.mu.Lock()
	a.apply(context.Background(), twoServices(1, "dp-1"))
	rt.applyErr = errors.New("engine trouble")
	a.apply(context.Background(), twoServices(2, "dp-2"))
	a.mu.Unlock()

	b, err := loadImageBook(filepath.Join(dir, ImagesFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range []string{"web", "worker"} {
		r := recordOf(t, b, "sha256:"+svc)
		if !r.Pulled || !slices.Equal(r.Refs, []string{"example.net/shop-" + svc + ":1"}) || !r.LastUsed.Equal(imageT0) {
			t.Errorf("%s = %+v", svc, r)
		}
		var deps []string
		for _, u := range r.Uses {
			if u.Org != "o-acme" || u.App != "shop" || u.Service != svc {
				t.Errorf("%s use %+v", svc, u)
			}
			deps = append(deps, u.Deployment)
		}
		if !slices.Equal(deps, []string{"dp-1", "dp-2"}) {
			t.Errorf("%s deployments %v, want dp-1 and dp-2", svc, deps)
		}
	}
}

// A record that cannot be written never fails the apply: it is logged and
// the apply reports as it would.
func TestApplyNeverFailsOnTheRecord(t *testing.T) {
	fs := newFakeServer(t)
	dir := t.TempDir()
	// The record's path is a directory: every write fails.
	if err := os.MkdirAll(filepath.Join(dir, ImagesFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	rt := imagedRuntime{&fakeRuntime{}}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	var mu sync.Mutex
	var lines []string
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(f, args...))
	}
	a.mu.Lock()
	a.apply(context.Background(), twoServices(1, "dp-1"))
	a.mu.Unlock()
	for _, e := range fs.events() {
		if e.Kind == EventApplyFailed {
			t.Errorf("the apply failed: %+v", e)
		}
	}
	if reps := fs.rawReports(); len(reps) != 1 || !strings.Contains(reps[0], "sg-shop-web") {
		t.Errorf("reports %q, want the apply's", reps)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, "image record") }) {
		t.Errorf("log %q, want the record's failure", lines)
	}
}

// imagedRunRuntime is runRuntime whose StartRun reports its image.
type imagedRunRuntime struct{ *runRuntime }

func (f imagedRunRuntime) StartRun(ctx context.Context, s runtime.RunSpec) error {
	if s.OnImage != nil {
		s.OnImage(runtime.ImageUse{Ref: s.Container.Image, ID: "sha256:runimg", Org: s.Container.Labels["sheerglass.org"],
			App: s.Container.Labels["sheerglass.app"], Service: "run:run"})
	}
	return f.runRuntime.StartRun(ctx, s)
}

// A run's image is recorded as a use of service "run:run".
func TestRunRecordsItsImage(t *testing.T) {
	s := newRunServer(t)
	rt := imagedRunRuntime{newRunRuntime()}
	s.add(nodeRun("rn-01", "print", "ok\n", "0"))
	a, _ := newRunAgent(t, s, rt)
	runFor(t, a, both(finished(s, "rn-01"), removed(rt.runRuntime, "rn-01")))
	b, err := loadImageBook(filepath.Join(a.StateDir, ImagesFile))
	if err != nil {
		t.Fatal(err)
	}
	r := recordOf(t, b, "sha256:runimg")
	if len(r.Uses) != 1 || r.Uses[0].Service != "run:run" || r.Uses[0].App != "shop" || !slices.Equal(r.Refs, []string{"shop@sha256:1"}) {
		t.Errorf("run image = %+v", r)
	}
}
