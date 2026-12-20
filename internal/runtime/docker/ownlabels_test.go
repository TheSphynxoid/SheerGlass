package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// inherited are labels an image may carry, which Docker merges into a
// service's container: a run's, with a deadline long past.
var inherited = map[string]string{resolve.LabelRun: "rn-0000000000000001", resolve.LabelRunDeadline: "1"}

func serviceLabels(extra map[string]string) map[string]string {
	l := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "o1", resolve.LabelApp: "shop",
		resolve.LabelService: "web", resolve.LabelDeployment: "d1", resolve.LabelConfigHash: "h1"}
	for k, v := range extra {
		l[k] = v
	}
	return l
}

// A container is a run only by the name SheerGlass gives a run: a service's
// container that carries a run's labels from its image is no run.
func TestImageRunLabelsMakeNoRun(t *testing.T) {
	for name, tc := range map[string]struct {
		name   string
		labels map[string]string
		run    bool
	}{
		"a service with an image's run labels":     {"sg-abcdef-shop-web", serviceLabels(inherited), false},
		"a legacy service with them":               {"sg-shop-web", serviceLabels(inherited), false},
		"a run":                                    {"sg-abcdef-shop_run_0a1b", map[string]string{resolve.LabelApp: "shop", resolve.LabelRun: "rn-0a1b"}, true},
		"a legacy run":                             {"sg-shop_run_0a1b", map[string]string{resolve.LabelApp: "shop", resolve.LabelRun: "rn-0a1b"}, true},
		"a run's name with another run's id":       {"sg-shop_run_0a1c", map[string]string{resolve.LabelApp: "shop", resolve.LabelRun: "rn-0a1b"}, false},
		"a run's name of another app":              {"sg-shop_run_0a1b", map[string]string{resolve.LabelApp: "blog", resolve.LabelRun: "rn-0a1b"}, false},
		"an empty run label":                       {"sg-shop_run_0a1b", map[string]string{resolve.LabelApp: "shop", resolve.LabelRun: ""}, false},
		"a run label that is no run id":            {"sg-shop_run_0a1b", map[string]string{resolve.LabelApp: "shop", resolve.LabelRun: "0a1b"}, false},
		"a roll's next with an image's run labels": {"sg-abcdef-shop-web-next-0011aabb", serviceLabels(inherited), false},
	} {
		if got := isRun(tc.name, tc.labels); got != tc.run {
			t.Errorf("%s: isRun = %v, want %v", name, got, tc.run)
		}
	}
	web := summary("sg-abcdef-shop-web", serviceLabels(inherited), container.StateRunning)
	if got := stale([]container.Summary{web}, []model.Container{{Name: "sg-abcdef-shop-web"}}, nil, nil); len(got) != 0 {
		t.Errorf("the wanted service is stale: %v", got)
	}
	if got := stale([]container.Summary{web}, nil, nil, nil); len(got) != 1 {
		t.Errorf("a service no longer wanted is kept as a run: %v", got)
	}
}

// What a listing reads of a container: no empty sheerglass.* label, and the
// run labels only on a run.
func TestCleanLabels(t *testing.T) {
	got := cleanLabels("sg-abcdef-shop-web", serviceLabels(map[string]string{resolve.LabelRun: "rn-0000000000000001",
		resolve.LabelRunDeadline: "1", resolve.LabelResource: "", resolve.LabelNextOf: "", "other": ""}))
	for _, k := range []string{resolve.LabelRun, resolve.LabelRunDeadline, resolve.LabelResource, resolve.LabelNextOf} {
		if _, ok := got[k]; ok {
			t.Errorf("%s is read on the service: %v", k, got)
		}
	}
	if v, ok := got["other"]; !ok || v != "" {
		t.Errorf("a label not SheerGlass's was changed: %v", got)
	}
	if got[resolve.LabelService] != "web" || got[resolve.LabelConfigHash] != "h1" {
		t.Errorf("SheerGlass's own labels were dropped: %v", got)
	}
	run := cleanLabels("sg-shop_run_0a1b", map[string]string{resolve.LabelApp: "shop", resolve.LabelRun: "rn-0a1b", resolve.LabelRunDeadline: "9"})
	if run[resolve.LabelRun] != "rn-0a1b" || run[resolve.LabelRunDeadline] != "9" {
		t.Errorf("a run lost its labels: %v", run)
	}
}

// Every container the driver creates carries each key SheerGlass reads, so
// that an image's value for it never stands; a listing reads them as unset.
func TestCreateSetsEveryLabelItReads(t *testing.T) {
	var created map[string]string
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		switch {
		case r.Method == http.MethodPost && p == "/containers/create":
			var body struct{ Labels map[string]string }
			b, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(b, &body); err != nil {
				t.Error(err)
			}
			created = body.Labels
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"Id":"c1"}`))
		case r.Method == http.MethodPost && p == "/containers/c1/start":
			w.WriteHeader(http.StatusNoContent)
		default:
			return false
		}
		return true
	})
	d := newDriver(cli, t.TempDir())
	c := model.Container{Name: "sg-abcdef-shop-web", Image: "example.net/web:1", Labels: serviceLabels(nil)}
	if _, err := d.create(context.Background(), c, nil, fileSet{}, 0); err != nil {
		t.Fatal(err)
	}
	for _, k := range resolve.ContainerLabels {
		v, ok := created[k]
		if !ok {
			t.Errorf("created without %s: an image's value would stand", k)
		}
		if want := serviceLabels(nil)[k]; k != resolve.LabelManaged && v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	read := cleanLabels(c.Name, created)
	for _, k := range []string{resolve.LabelRun, resolve.LabelResource, resolve.LabelNextOf, resolve.LabelBuildVersion} {
		if _, ok := read[k]; ok {
			t.Errorf("%s is read as set", k)
		}
	}
	opts, _, err := runCreateOptions(runtime.RunSpec{ID: "rn-0a1b", Container: model.Container{Name: "sg-shop_run_0a1b", Image: "x:1",
		Cmd: []string{"true"}, Labels: map[string]string{resolve.LabelApp: "shop"}}, Deadline: time.Now()}, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range resolve.ContainerLabels {
		if _, ok := opts.Config.Labels[k]; !ok {
			t.Errorf("a run is created without %s", k)
		}
	}
}

// The driver neither lists, stops nor removes a service's container as a run
// for the labels its image gave it, and reports it without them.
func TestServiceWithImageRunLabelsIsNoRun(t *testing.T) {
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		item := func(id, name string, l map[string]string) string {
			b, _ := json.Marshal(l)
			return fmt.Sprintf(`{"Id":%q,"Names":["/%s"],"State":"running","Labels":%s}`, id, name, b)
		}
		switch {
		case r.Method == http.MethodGet && p == "/containers/json":
			w.Write([]byte("[" + item("c1", "sg-abcdef-shop-web", serviceLabels(inherited)) + "," +
				item("c2", "sg-abcdef-shop_run_0a1b", map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop", resolve.LabelRun: "rn-0a1b"}) + "]"))
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/c") && strings.HasSuffix(p, "/json"):
			w.Write([]byte(`{"Id":"c","State":{"Status":"running","Running":true}}`))
		default:
			return false
		}
		return true
	})
	d := newDriver(cli, t.TempDir())
	runs, err := d.Runs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].ID != "rn-0a1b" {
		t.Errorf("runs = %+v, want only rn-0a1b", runs)
	}
	if err := d.StopRun(context.Background(), "rn-0000000000000001"); err == nil {
		t.Error("the service was stopped as a run")
	}
	if err := d.RemoveRun(context.Background(), "rn-0000000000000001"); err != nil {
		t.Errorf("RemoveRun: %v", err)
	}
	obs, err := d.Running(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Name != "sg-abcdef-shop-web" {
		t.Fatalf("observed %+v, want the service alone", obs)
	}
	if _, ok := obs[0].Labels[resolve.LabelRun]; ok {
		t.Errorf("the service is reported with its image's run label: %v", obs[0].Labels)
	}
}

// An image's own sheerglass.* labels are told of with its use, and each
// use names its container.
func TestImageUseTellsOfLabels(t *testing.T) {
	var r client.ImageInspectResult
	if err := json.Unmarshal([]byte(`{"Id":"sha256:1","RepoDigests":["x@sha256:2"],"Config":{"Labels":{"sheerglass.run":"rn-1","other":"x"}}}`), &r.InspectResponse); err != nil {
		t.Fatal(err)
	}
	f := foundFrom(r, true)
	if !f.Labelled {
		t.Error("an image with sheerglass.* labels is not told of")
	}
	var plain client.ImageInspectResult
	if err := json.Unmarshal([]byte(`{"Id":"sha256:1","Config":{"Labels":{"other":"x"}}}`), &plain.InspectResponse); err != nil {
		t.Fatal(err)
	}
	if foundFrom(plain, true).Labelled {
		t.Error("an image without them is told of")
	}
	c := model.Container{Name: "sg-abcdef-shop-web", Image: "x:1", Labels: serviceLabels(nil)}
	uses := imageUses([]model.Container{c}, ensuredImages{byRef: map[string]imageFound{"x:1": f},
		ok: map[imageOrg]bool{{"x:1", "o1"}: true}})
	if len(uses) != 1 || uses[0].Container != c.Name || !uses[0].Labelled {
		t.Errorf("uses = %+v", uses)
	}
}

// A container that says sheerglass.managed=true is SheerGlass's when the
// driver's record knows it: it created it, or an assignment named it (one
// from before the record, whatever its image says). One the record does not
// know is SheerGlass's only when its image has no sheerglass.managed label
// its own could have come from: one made by hand from an image labelled so,
// even with every key SheerGlass sets, is not, nor is one whose image can't
// be read. Neither stops an apply: no assignment names it. One the record
// lost, made with labels its image does not give, is SheerGlass's.
func TestManagedOnlyWhenSheerGlassSaidSo(t *testing.T) {
	evil := withOwnLabels(map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop"})
	images := map[string]map[string]string{
		"sha256:own":  {"org.opencontainers.image.title": "x"},
		"sha256:evil": evil,
		"sha256:old":  {resolve.LabelManaged: "true", resolve.LabelApp: "shop", resolve.LabelService: "web"},
	}
	asked := 0
	d := &Driver{imageLabels: func(_ context.Context, id string) (map[string]string, error) {
		asked++
		l, ok := images[id]
		if !ok {
			return nil, errors.New("no such image")
		}
		return l, nil
	}}
	d.noteCreated("c-made")
	d.noteAssignment([]model.Container{{Name: "sg-a-shop-old", Labels: map[string]string{resolve.LabelOrg: "o", resolve.LabelApp: "shop"}}})
	old := map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop", resolve.LabelService: "web"}
	for _, c := range []struct {
		name, id, cname, image string
		labels                 map[string]string
		managed                bool
	}{
		{"made by the driver, of a labelled image", "c-made", "sg-a-shop-web", "sha256:evil", maps.Clone(evil), true},
		{"named by an assignment, made before the record, of a labelled image", "c-1", "sg-a-shop-old", "sha256:evil", old, true},
		{"a roll's copy of a name an assignment gave", "c-2", "sg-a-shop-old-next-0011aabb", "sha256:evil", old, true},
		{"made by an older release, of an app since gone", "c-3", "sg-a-shop-web", "sha256:own", old, true},
		{"made by hand from a labelled image", "c-4", "sg-a-shop-web", "sha256:old", old, false},
		{"made by the driver, unrecorded, of a labelled image", "c-8", "sg-a-shop-web", "sha256:evil",
			withOwnLabels(map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop", resolve.LabelRun: "rn-0a1b"}), true},
		{"a roll's copy of no recorded name", "c-9", "sg-a-shop-web-old-0011aabb", "sha256:old", old, false},
		{"not a roll's copy's form", "c-10", "sg-a-shop-old-next-0011aabbx", "sha256:old", old, false},
		{"made by hand from an image with every key", "c-5", "sg-a-shop-web", "sha256:evil", maps.Clone(evil), false},
		{"its image can't be read", "c-6", "sg-a-shop-web", "sha256:gone", old, false},
		{"not labelled", "c-made", "sg-a-shop-web", "sha256:evil", map[string]string{"x": "y"}, false},
	} {
		got := d.ownContainer(context.Background(), container.Summary{ID: c.id, Names: []string{"/" + c.cname}, ImageID: c.image, Labels: c.labels})
		if m := isManaged(got.Labels, nil); m != c.managed {
			t.Errorf("%s: managed %v, want %v (labels %v)", c.name, m, c.managed, got.Labels)
		}
		if !c.managed && got.Labels[resolve.LabelApp] != "" {
			t.Errorf("%s: still reads as app %q", c.name, got.Labels[resolve.LabelApp])
		}
	}
	before := asked
	d.ownContainer(context.Background(), container.Summary{ID: "c-7", Names: []string{"/sg-x"}, ImageID: "sha256:own", Labels: old})
	if asked != before {
		t.Error("an image id's labels were asked for again")
	}
}

// The record outlives the agent: a driver that reads it again knows what
// the first made and was told, and forgets what is no longer there.
func TestOwnRecordIsKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "containers.json")
	d := &Driver{RecordFile: file}
	d.noteCreated("c-1")
	d.noteAssignment([]model.Container{{Name: "sg-a-web", Labels: map[string]string{resolve.LabelOrg: "o", resolve.LabelApp: "a"}}})
	again := &Driver{RecordFile: file}
	if !again.created("c-1") {
		t.Error("the created container is forgotten")
	}
	if id, ok := again.recordedApp("sg-a-web"); !ok || id != (appIdentity{Org: "o", App: "a"}) {
		t.Errorf("sg-a-web is %+v, %v", id, ok)
	}
	again.pruneRecord([]container.Summary{{ID: "c-9", Names: []string{"/sg-b"}}}, nil)
	if again.created("c-1") {
		t.Error("a container no longer there is still recorded")
	}
	if _, ok := again.recordedApp("sg-a-web"); ok {
		t.Error("a name no longer there is still recorded")
	}
}

// The event watch judges a container as the listings do: one made by hand
// from an image labelled as SheerGlass's is no event of SheerGlass's, one
// the driver made is.
func TestEventsOnlyOfOwnContainers(t *testing.T) {
	d := &Driver{imageLabels: func(_ context.Context, ref string) (map[string]string, error) {
		return map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop"}, nil
	}}
	d.noteCreated("c-made")
	attrs := map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop", "name": "sg-a-shop-web", "image": "evil:1"}
	ev := func(id string) events.Message {
		return events.Message{Type: events.ContainerEventType, Action: events.ActionDie, Actor: events.Actor{ID: id, Attributes: attrs}}
	}
	if !d.watched(context.Background(), ev("c-made")) {
		t.Error("the die of a container the driver made is not watched")
	}
	if d.watched(context.Background(), ev("c-hand")) {
		t.Error("the die of a container made by hand from a labelled image is watched")
	}
}

// A record that can't be parsed is set aside under a name of its own and
// reported; one that can't be read is reported and never written over.
// Meanwhile what the driver made is judged by its labels (owns).
func TestDamagedRecordIsKept(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "containers.json")
	if err := os.WriteFile(file, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logged []string
	d := &Driver{RecordFile: file, Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	d.noteCreated("c-1")
	aside, _ := filepath.Glob(file + ".bad-*")
	if len(aside) != 1 {
		t.Fatalf("set aside: %v", aside)
	}
	if b, _ := os.ReadFile(aside[0]); string(b) != "{not json" {
		t.Errorf("the damaged record set aside holds %q", b)
	}
	if len(logged) == 0 {
		t.Error("the damaged record was not reported")
	}
	if !(&Driver{RecordFile: file}).created("c-1") {
		t.Error("the new record was not kept")
	}

	unreadable := filepath.Join(dir, "unreadable")
	if err := os.Mkdir(unreadable, 0o700); err != nil { // reading it fails
		t.Fatal(err)
	}
	logged = nil
	d = &Driver{RecordFile: unreadable, Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	d.noteCreated("c-2")
	if fi, err := os.Stat(unreadable); err != nil || !fi.IsDir() {
		t.Errorf("the unreadable record was written over: %v", err)
	}
	if len(logged) == 0 {
		t.Error("the unreadable record was not reported")
	}
}

// A roll's copy is of exactly the name before -next-<suffix> or
// -old-<suffix>, the suffix 8 hex digits.
func TestRollCopyOf(t *testing.T) {
	for name, want := range map[string]string{
		"sg-a-web-next-0011aabb":              "sg-a-web",
		"sg-a-web-old-0011aabb":               "sg-a-web",
		"sg-a-web-next-0011aabb-old-22334455": "sg-a-web-next-0011aabb",
		"sg-a-web-next-0011aabbx":             "",
		"sg-a-web-next-0011AABB":              "",
		"sg-a-web-older-0011aabb":             "",
		"-next-0011aabb":                      "",
		"sg-a-web":                            "",
	} {
		got, ok := rollCopyOf(name)
		if got != want || ok != (want != "") {
			t.Errorf("rollCopyOf(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
}
