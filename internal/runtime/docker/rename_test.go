package docker

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// The live rename: an assignment whose container carries PriorName has the
// running container of that name renamed to its Name, with ContainerRename
// only. These tests run Apply against the fake engine, which records every
// call.

const renamePrefix = "k3f9q2"

var renameStarted = "2026-12-01T10:00:00.123456789Z"

// galerieLabels are the labels of galerie's container of service (or,
// with resource set, of resource) svc.
func galerieLabels(svc string, resource bool) map[string]string {
	l := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "galerie"}
	if resource {
		l[resolve.LabelResource] = svc
	} else {
		l[resolve.LabelService] = svc
	}
	return l
}

// galerieRunning is galerie's three containers as Docker lists them,
// running under their legacy names: web and worker built by U1 (build
// version 1, the deploy hash), db built before U1 (no build version, the
// legacy hash).
func galerieRunning() []container.Summary {
	var out []container.Summary
	for _, svc := range []string{"web", "worker", "db"} {
		l := galerieLabels(svc, svc == "db")
		if svc == "db" {
			l[resolve.LabelConfigHash] = "legacy-db"
		} else {
			l[resolve.LabelConfigHash] = "h-" + svc
			l[resolve.LabelBuildVersion] = "1"
		}
		s := summary("sg-galerie-"+svc, l, container.StateRunning)
		s.ImageID = "sha256:abc"
		out = append(out, s)
	}
	return out
}

// renameAssignment is galerie's assignment naming every container with the
// organisation's prefix, each carrying its legacy name as PriorName.
func renameAssignment() *model.Assignment {
	var cs []model.Container
	for _, svc := range []string{"web", "worker", "db"} {
		c := model.Container{
			Name: "sg-" + renamePrefix + "-galerie-" + svc, PriorName: "sg-galerie-" + svc,
			Image: "galerie:1", Labels: galerieLabels(svc, svc == "db"), BuildVersion: 1,
			ConfigHash: "h-" + svc,
		}
		if svc == "db" {
			c.ConfigHash, c.PriorHash = "deploy-db", "legacy-db"
		}
		c.Labels[resolve.LabelConfigHash] = c.ConfigHash
		cs = append(cs, c)
	}
	return &model.Assignment{Containers: cs}
}

func renameEngine(t *testing.T, cs []container.Summary) (*Driver, *fakeEngine) {
	t.Helper()
	f := &fakeEngine{images: true, live: true, containers: cs, startedAt: map[string]string{}}
	for _, c := range cs {
		f.startedAt[c.ID] = renameStarted
	}
	d := newDriver(f.client(t), t.TempDir())
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	return d, f
}

// onlyRenames fails unless every change the engine saw is a rename, and
// returns their paths.
func onlyRenames(t *testing.T, f *fakeEngine) []string {
	t.Helper()
	var out []string
	for _, c := range f.changed() {
		if !strings.HasPrefix(c, "POST /containers/") || !strings.HasSuffix(c, "/rename") {
			t.Errorf("change %q: a rename may only rename", c)
			continue
		}
		out = append(out, c)
	}
	return out
}

// running is the engine's container named name, which must run.
func running(t *testing.T, f *fakeEngine, name string) container.Summary {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.containers {
		if containerName(c) == name {
			if c.State != container.StateRunning {
				t.Errorf("%s is %s, want running", name, c.State)
			}
			return c
		}
	}
	t.Fatalf("no container %s", name)
	return container.Summary{}
}

func hasRenameEvent(events []string, want string) bool {
	return slices.ContainsFunc(events, func(e string) bool { return strings.Contains(e, want) })
}

func TestRenameNeverRecreates(t *testing.T) {
	d, f := renameEngine(t, galerieRunning())
	rep, err := d.Apply(context.Background(), renameAssignment())
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	want := []string{
		"POST /containers/id-sg-galerie-web/rename",
		"POST /containers/id-sg-galerie-worker/rename",
		"POST /containers/id-sg-galerie-db/rename",
	}
	if got := onlyRenames(t, f); !slices.Equal(got, want) {
		t.Errorf("renames %v, want %v", got, want)
	}
	for _, svc := range []string{"web", "worker", "db"} {
		name := "sg-" + renamePrefix + "-galerie-" + svc
		if c := running(t, f, name); c.ID != "id-sg-galerie-"+svc {
			t.Errorf("%s has id %s: not the container that ran", name, c.ID)
		}
		if !hasRenameEvent(rep.Events, "renamed container sg-galerie-"+svc+" to "+name) {
			t.Errorf("events %q lack %s's rename", rep.Events, svc)
		}
	}
	if len(rep.Containers) != 3 {
		t.Fatalf("report %+v", rep.Containers)
	}
	start, _ := time.Parse(time.RFC3339Nano, renameStarted)
	for _, o := range rep.Containers {
		if !strings.HasPrefix(o.Name, "sg-"+renamePrefix+"-") || !o.StartedAt.Equal(start) {
			t.Errorf("reported %s started %v; want the new name, started %v", o.Name, o.StartedAt, start)
		}
	}

	// Applied again, nothing changes.
	before := len(f.changed())
	if _, err := d.Apply(context.Background(), renameAssignment()); err != nil {
		t.Fatal(err)
	}
	if c := f.changed(); len(c) != before {
		t.Errorf("second apply changed %v", c[before:])
	}
}

func TestRenameFailureKeepsOldName(t *testing.T) {
	d, f := renameEngine(t, galerieRunning())
	f.renameFail = map[string]int{"sg-" + renamePrefix + "-galerie-worker": 500}
	rep, err := d.Apply(context.Background(), renameAssignment())
	if err != nil {
		t.Fatalf("a failed rename failed the apply: %v", err)
	}
	if got := onlyRenames(t, f); len(got) != 3 {
		t.Errorf("renames %v, want three tried", got)
	}
	running(t, f, "sg-"+renamePrefix+"-galerie-web")
	running(t, f, "sg-"+renamePrefix+"-galerie-db")
	if c := running(t, f, "sg-galerie-worker"); c.ID != "id-sg-galerie-worker" {
		t.Errorf("worker has id %s", c.ID)
	}
	if !hasRenameEvent(rep.Events, "container sg-galerie-worker kept its name: rename to sg-"+renamePrefix+"-galerie-worker failed") {
		t.Errorf("events %q lack the worker's failed rename", rep.Events)
	}
	if !slices.ContainsFunc(rep.Containers, func(o runtime.Observed) bool { return o.Name == "sg-galerie-worker" }) {
		t.Errorf("report %+v lacks the worker under its old name", rep.Containers)
	}

	// The engine healthy again, the same assignment renames the worker.
	f.mu.Lock()
	f.renameFail, f.changes = nil, nil
	f.mu.Unlock()
	rep, err = d.Apply(context.Background(), renameAssignment())
	if err != nil {
		t.Fatal(err)
	}
	if got := onlyRenames(t, f); !slices.Equal(got, []string{"POST /containers/id-sg-galerie-worker/rename"}) {
		t.Errorf("renames %v, want the worker's only", got)
	}
	if c := running(t, f, "sg-"+renamePrefix+"-galerie-worker"); c.ID != "id-sg-galerie-worker" {
		t.Errorf("worker has id %s", c.ID)
	}
}

// A dependency whose rename failed is waited for under the name it kept.
func TestRenameFailureKeepsDependentsGoing(t *testing.T) {
	cs := galerieRunning()
	cs[0].State = container.StateExited // web is stopped: it is started after worker is ready
	d, f := renameEngine(t, cs)
	f.renameFail = map[string]int{"sg-" + renamePrefix + "-galerie-worker": 500}
	a := renameAssignment()
	a.Containers[0].DependsOn = []string{a.Containers[1].Name}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	running(t, f, "sg-"+renamePrefix+"-galerie-web")
	running(t, f, "sg-galerie-worker")
	for _, c := range f.changed() {
		if strings.HasPrefix(c, "DELETE") || strings.HasSuffix(c, "/stop") || strings.HasSuffix(c, "/create") {
			t.Errorf("change %q", c)
		}
	}
}

func TestRenameBlockedByUnmanagedName(t *testing.T) {
	cs := append(galerieRunning(), summary("sg-"+renamePrefix+"-galerie-web", nil, container.StateRunning))
	d, f := renameEngine(t, cs)
	rep, err := d.Apply(context.Background(), renameAssignment())
	if err != nil {
		t.Fatalf("the unmanaged holder refused the apply: %v", err)
	}
	want := []string{"POST /containers/id-sg-galerie-worker/rename", "POST /containers/id-sg-galerie-db/rename"}
	if got := onlyRenames(t, f); !slices.Equal(got, want) {
		t.Errorf("renames %v, want %v (web's not tried)", got, want)
	}
	running(t, f, "sg-galerie-web")
	if !hasRenameEvent(rep.Events, "container sg-galerie-web kept its name: rename to sg-"+renamePrefix+"-galerie-web failed: a container SheerGlass does not manage holds that name") {
		t.Errorf("events %q", rep.Events)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "id-sg-"+renamePrefix+"-galerie-web") {
			t.Errorf("the unmanaged container was touched: %s", c)
		}
	}

	// With nothing to rename from, the unmanaged holder refuses the apply,
	// as before.
	d, f = renameEngine(t, []container.Summary{summary("sg-"+renamePrefix+"-galerie-web", nil, container.StateRunning)})
	a := renameAssignment()
	a.Containers = a.Containers[:1]
	if _, err := d.Apply(context.Background(), a); err == nil || !strings.Contains(err.Error(), "not managed by SheerGlass") {
		t.Errorf("err = %v, want the unmanaged name refused", err)
	}
	if c := f.changed(); len(c) != 0 {
		t.Errorf("changes %v", c)
	}
}

// A container that mounts a volume is never renamed, whatever the server
// sends (ruling F-1): it keeps its old name and runs, nothing is created
// under the new name (a twin on its data), nothing is removed, and the
// report shows it under its old name, so the server records no rename.
// The others of the batch are renamed.
func TestRenameRefusedForAContainerWithVolumes(t *testing.T) {
	d, f := renameEngine(t, galerieRunning())
	a := renameAssignment()
	a.Containers[2].Mounts = []model.Mount{{Volume: "sg-galerie-db-data", ContainerPath: "/var/lib/postgresql/data"}}
	a.Volumes = []model.VolumeSpec{{Name: "sg-galerie-db-data", Path: "default/galerie/db"}}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	want := []string{"POST /containers/id-sg-galerie-web/rename", "POST /containers/id-sg-galerie-worker/rename"}
	if got := onlyRenames(t, f); !slices.Equal(got, want) {
		t.Errorf("renames %v, want %v (db's never asked)", got, want)
	}
	if c := running(t, f, "sg-galerie-db"); c.ID != "id-sg-galerie-db" {
		t.Errorf("db has id %s: not the container that ran", c.ID)
	}
	f.mu.Lock()
	for _, c := range f.containers {
		if containerName(c) == "sg-"+renamePrefix+"-galerie-db" {
			t.Errorf("a container %s was created beside the one holding the volume", containerName(c))
		}
	}
	f.mu.Unlock()
	if !hasRenameEvent(rep.Events, "container sg-galerie-db kept its name: rename to sg-"+renamePrefix+"-galerie-db failed: it mounts a volume") {
		t.Errorf("events %q lack db's refusal", rep.Events)
	}
	if !slices.ContainsFunc(rep.Containers, func(o runtime.Observed) bool { return o.Name == "sg-galerie-db" }) ||
		slices.ContainsFunc(rep.Containers, func(o runtime.Observed) bool { return o.Name == "sg-"+renamePrefix+"-galerie-db" }) {
		t.Errorf("report %+v: want db under its old name only", rep.Containers)
	}

	// Applied again, the same: nothing created, removed or renamed.
	before := len(f.changed())
	if _, err := d.Apply(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if c := f.changed(); len(c) != before {
		t.Errorf("second apply changed %v", c[before:])
	}
}

// A managed container under the PriorName that is another service's is
// not renamed, and nothing is created in its place.
func TestRenameRefusesAnotherServicesContainer(t *testing.T) {
	cs := galerieRunning()
	cs[0].Labels = galerieLabels("api", false)
	cs[0].Labels[resolve.LabelConfigHash] = "h-web"
	d, f := renameEngine(t, cs)
	rep, err := d.Apply(context.Background(), renameAssignment())
	if err != nil {
		t.Fatal(err)
	}
	if got := onlyRenames(t, f); len(got) != 2 {
		t.Errorf("renames %v, want worker's and db's", got)
	}
	running(t, f, "sg-galerie-web")
	if !hasRenameEvent(rep.Events, "container sg-galerie-web kept its name") {
		t.Errorf("events %q", rep.Events)
	}
}

func TestRenameThenRollWhenChanged(t *testing.T) {
	cs := galerieRunning()[:1]
	cs[0].ImageID = "sha256:old"
	d, f := renameEngine(t, cs)
	a := renameAssignment()
	a.Containers = a.Containers[:1]
	a.Containers[0].Health = &model.Health{Cmd: []string{"CMD", "true"}}
	rep, err := d.Apply(context.Background(), a)
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	name := "sg-" + renamePrefix + "-galerie-web"
	ch := f.changed()
	if len(ch) == 0 || ch[0] != "POST /containers/id-sg-galerie-web/rename" {
		t.Fatalf("changes %v, want the rename first", ch)
	}
	i := slices.Index(rep.Events, "renamed container sg-galerie-web to "+name)
	j := slices.IndexFunc(rep.Events, func(e string) bool { return strings.HasPrefix(e, "rolled container "+name+" start-first") })
	if i < 0 || j < i {
		t.Fatalf("events %q: want the rename, then the start-first roll", rep.Events)
	}
	if c := running(t, f, name); c.ID == "id-sg-galerie-web" {
		t.Error("the old container still holds the name")
	}
	var created []string
	for _, o := range f.created {
		created = append(created, o.Name)
	}
	if len(created) != 1 || !strings.HasPrefix(created[0], name+"-next-") {
		t.Errorf("created %v, want one %s-next-…", created, name)
	}
}

func TestRunningReportsStartedAt(t *testing.T) {
	cs := galerieRunning()[:2]
	cs[1].State = container.StateExited
	_, f := renameEngine(t, cs)
	d := newDriver(f.client(t), t.TempDir())
	obs, err := d.Running(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	start, _ := time.Parse(time.RFC3339Nano, renameStarted)
	got := map[string]time.Time{}
	for _, o := range obs {
		got[o.Name] = o.StartedAt
	}
	if !got["sg-galerie-web"].Equal(start) {
		t.Errorf("running web started %v, want %v", got["sg-galerie-web"], start)
	}
	if w, ok := got["sg-galerie-worker"]; !ok || !w.IsZero() {
		t.Errorf("stopped worker started %v (listed %v), want zero", w, ok)
	}
}

func TestRunNameFromServer(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct{ id, given, want string }{
		{"rn-ab12", "sg-k3f9q2-galerie_run_ab12", "sg-k3f9q2-galerie_run_ab12"},
		{"rn-ab12", "sg-galerie_run_ab12", "sg-galerie_run_ab12"},
		{"rn-ab12", "sg-galerie-web", "sg-galerie_run_ab12"},               // a service's name
		{"rn-ab12", "sg-k3f9q2-galerie_run_ab13", "sg-galerie_run_ab12"},   // another run's
		{"rn-ab12", "sg-k3f9q2-shop_run_ab12", "sg-galerie_run_ab12"},      // another app's
		{"rn-ab12", "sg-k3f9-galerie_run_ab12", "sg-galerie_run_ab12"},     // not a prefix
		{"rn-ab12", "sg-k3f9q2/x-galerie_run_ab12", "sg-galerie_run_ab12"}, // not a prefix
		{"rn-ab12", "", "sg-galerie_run_ab12"},
	} {
		spec := runSpec(root)
		spec.ID = tc.id
		spec.Container.Name = tc.given
		spec.Container.Labels[resolve.LabelApp] = "galerie"
		opts, _, err := runCreateOptions(spec, root, nil)
		if err != nil {
			t.Fatalf("%q: %v", tc.given, err)
		}
		if opts.Name != tc.want {
			t.Errorf("given %q: run container %q, want %q", tc.given, opts.Name, tc.want)
		}
	}
}
