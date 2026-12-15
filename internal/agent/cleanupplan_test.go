package agent

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

var cleanupNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

const (
	day     = 24 * time.Hour
	longAgo = 30 * day
)

func dig(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// webRef is the image of app shop's service web in its deployment n.
func webRef(n int) string { return fmt.Sprintf("example.net/shop/web:v%d", n) }

// tagged is an unused image with tags.
func tagged(id string, tags ...string) runtime.Image {
	return runtime.Image{ID: id, Tags: tags, Size: 100}
}

// digested is an unused image without a tag.
func digested(id string, digests ...string) runtime.Image {
	return runtime.Image{ID: id, Digests: digests, Size: 100}
}

// pulledRec records image id as pulled and last used, by uses too, age
// ago; ref is "" for an image whose tag moved away.
func pulledRec(id, ref string, age time.Duration, uses ...imageUse) imageRecord {
	for i := range uses {
		uses[i].At = cleanupNow.Add(-age)
	}
	r := imageRecord{ID: id, Pulled: true, LastUsed: cleanupNow.Add(-age), Uses: uses}
	if ref != "" {
		r.Refs = []string{ref}
	}
	return r
}

// withDigests is r with repo digests.
func withDigests(r imageRecord, digests ...string) imageRecord {
	r.Digests = digests
	return r
}

func useOf(app, service, deployment string) imageUse {
	return imageUse{Org: "o-acme", App: app, Service: service, Deployment: deployment}
}

func historyOf(app, service string, refs ...string) model.ImageHistory {
	return model.ImageHistory{Org: "o-acme", App: app, Service: service, Refs: refs}
}

func histories(h ...model.ImageHistory) model.CleanupPlanInput {
	return model.CleanupPlanInput{History: h}
}

func running(images ...string) *model.Assignment {
	a := &model.Assignment{}
	for _, i := range images {
		a.Containers = append(a.Containers, model.Container{Image: i})
	}
	return a
}

func plannedRefs(items []cleanupItem) []string {
	out := []string{}
	for _, it := range items {
		out = append(out, it.Ref)
	}
	slices.Sort(out)
	return out
}

// Each case is one rule of what a cleanup removes and keeps, with keep=3.
// An image it expects kept has nothing else keeping it.
func TestCleanupRetention(t *testing.T) {
	const old, web = "example.net/shop/web:old", "example.net/shop/web@"
	d1, d2 := dig("1"), dig("2")
	for _, tc := range []struct {
		name string
		in   cleanupInput
		want []string
		kept map[string]int
		// young: the record has not covered the window yet.
		young bool
	}{
		{"the newest three deployments stay, the older go", cleanupInput{
			Images: []runtime.Image{tagged("i5", webRef(5)), tagged("i4", webRef(4)), tagged("i3", webRef(3)),
				tagged("i2", webRef(2)), tagged("i1", webRef(1))},
			History: histories(historyOf("shop", "web", webRef(5), webRef(4), webRef(3), webRef(2), webRef(1))),
			Current: running(),
		}, []string{webRef(1), webRef(2)}, map[string]int{keptRecent: 3}, false},
		{"a record younger than the window: no last use is known, recorded or not", cleanupInput{
			Images:  []runtime.Image{tagged("i1", webRef(1)), tagged("i2", old)},
			Book:    []imageRecord{pulledRec("i2", old, longAgo)},
			History: histories(historyOf("shop", "web", webRef(5), webRef(4), webRef(3), webRef(1))),
			Current: running(),
		}, nil, map[string]int{keptUnknown: 2}, true},
		{"no record, while an app's history is incomplete", cleanupInput{
			Images: []runtime.Image{tagged("i1", webRef(1))},
			History: model.CleanupPlanInput{Incomplete: []model.AppRef{{Org: "o-acme", App: "blog"}},
				History: []model.ImageHistory{historyOf("shop", "web", webRef(5), webRef(4), webRef(3), webRef(1))}},
			Current: running(),
		}, nil, map[string]int{keptUnknown: 1}, false},
		{"a running deployment's image stays beside the newest three", cleanupInput{
			Images: []runtime.Image{tagged("i1", webRef(1)), tagged("i3", webRef(3))},
			History: histories(model.ImageHistory{Org: "o-acme", App: "shop", Service: "web",
				Refs: []string{webRef(5), webRef(4), webRef(3), webRef(1)}, Running: []string{webRef(1)}}),
			Current: running(),
		}, nil, map[string]int{keptRecent: 2}, false},
		{"a container uses it, running or stopped", cleanupInput{
			Images:  []runtime.Image{{ID: "i1", Tags: []string{old}, InUse: true}},
			Book:    []imageRecord{pulledRec("i1", old, longAgo)},
			Current: running(),
		}, nil, map[string]int{keptInUse: 1}, false},
		{"the current assignment names it, spelled another way", cleanupInput{
			Images:  []runtime.Image{tagged("i1", "redis:latest")},
			Book:    []imageRecord{pulledRec("i1", "redis:latest", longAgo)},
			Current: running("docker.io/library/redis"),
		}, nil, map[string]int{keptAssigned: 1}, false},
		{"the current assignment names it by digest", cleanupInput{
			Images:  []runtime.Image{digested("i1", web+d1)},
			Book:    []imageRecord{withDigests(pulledRec("i1", web+d1, longAgo), web+d1)},
			Current: running("example.net/shop/web:v1@" + d1),
		}, nil, map[string]int{keptAssigned: 1}, false},
		{"no assignment held: everything stays", cleanupInput{
			Images: []runtime.Image{tagged("i1", old)},
			Book:   []imageRecord{pulledRec("i1", old, longAgo)},
		}, nil, map[string]int{keptNoAssignment: 1}, false},
		{"another tool's image is never planned", cleanupInput{
			Images: []runtime.Image{tagged("i1", "other/tool:1"), tagged("i2", "other/tool:2"), {ID: "i3"}},
			// i2 was found on the node by a run: not pulled, in no history.
			Book:    []imageRecord{{ID: "i2", Refs: []string{"other/tool:2"}, LastUsed: cleanupNow.Add(-longAgo)}},
			Current: running(),
		}, nil, map[string]int{keptNotOurs: 3}, false},
		{"another tool moved our tag to its image", cleanupInput{
			Images:  []runtime.Image{tagged("theirs", webRef(1)), {ID: "ours", InUse: true}},
			Book:    []imageRecord{pulledRec("ours", webRef(1), longAgo)},
			History: histories(historyOf("shop", "web", webRef(5), webRef(4), webRef(3), webRef(1))),
			Current: running(),
		}, nil, map[string]int{keptNotOurs: 1, keptInUse: 1}, false},
		{"another tool's tag on our image: only ours goes", cleanupInput{
			Images:  []runtime.Image{tagged("i1", old, "other/tool:1")},
			Book:    []imageRecord{pulledRec("i1", old, longAgo)},
			Current: running(),
		}, []string{old}, map[string]int{}, false},
		{"only another tool's tag is left on our image", cleanupInput{
			Images:  []runtime.Image{{ID: "i1", Tags: []string{"example.net/shop/web:theirs"}, Digests: []string{web + d1}}},
			Book:    []imageRecord{withDigests(pulledRec("i1", old, longAgo), web+d1)},
			Current: running(),
		}, nil, map[string]int{keptNoRef: 1}, false},
		{"used two days ago", cleanupInput{
			Images: []runtime.Image{tagged("i1", "example.net/tools/backup:1"), tagged("i2", "example.net/tools/backup:2")},
			Book: []imageRecord{pulledRec("i1", "example.net/tools/backup:1", 2*day),
				pulledRec("i2", "example.net/tools/backup:2", 8*day)},
			Current: running(),
		}, []string{"example.net/tools/backup:2"}, map[string]int{keptUsed: 1}, false},
		{"a resource's images stay, however many", cleanupInput{
			Images: []runtime.Image{tagged("i1", "postgres:14-alpine")},
			History: histories(historyOf("shop", "resource:db",
				"postgres:17-alpine", "postgres:17-alpine", "postgres:17-alpine", "postgres:16-alpine", "postgres:14-alpine")),
			Current: running(),
		}, nil, map[string]int{keptResource: 1}, false},
		{"one app's old image is another's recent one", cleanupInput{
			Images: []runtime.Image{tagged("i1", "example.net/base:1")},
			History: histories(historyOf("shop", "web", webRef(5), webRef(4), webRef(3), "example.net/base:1"),
				historyOf("blog", "web", "example.net/base:1")),
			Current: running(),
		}, nil, map[string]int{keptRecent: 1}, false},
		{"a renamed app: the history keeps an image recorded under the old name", cleanupInput{
			Images: []runtime.Image{tagged("i1", webRef(1)), tagged("i2", webRef(2))},
			Book: []imageRecord{
				pulledRec("i1", webRef(1), 41*day, useOf("oldname", "web", "dp-1")),
				pulledRec("i2", webRef(2), 40*day, useOf("oldname", "web", "dp-2")),
				// Newer under the old name, their images gone.
				pulledRec("g3", "", 23*day, useOf("oldname", "web", "dp-3")),
				pulledRec("g4", "", 22*day, useOf("oldname", "web", "dp-4")),
				pulledRec("g5", "", 21*day, useOf("oldname", "web", "dp-5"))},
			History: histories(historyOf("newname", "web", webRef(1))),
			Current: running(),
		}, []string{webRef(2)}, map[string]int{keptRecent: 1}, false},
		{"a tag that moved: the record knows the newest deployments' images", cleanupInput{
			Images: []runtime.Image{digested("i1", web+d1), digested("i2", web+d2)},
			Book: []imageRecord{
				withDigests(pulledRec("i1", "", 50*day, useOf("shop", "web", "dp-1")), web+d1),
				withDigests(pulledRec("i2", "", 40*day, useOf("shop", "web", "dp-2")), web+d2),
				pulledRec("i3", "example.net/shop/web:latest", 9*day, useOf("shop", "web", "dp-3")),
				pulledRec("i4", "", 8*day, useOf("shop", "web", "dp-4"))},
			Current: running(),
		}, []string{web + d1}, map[string]int{keptRecent: 1}, false},
		{"an untagged image goes by its recorded digest, never one of a repository SheerGlass did not name", cleanupInput{
			Images: []runtime.Image{digested("i1", web+d1, "other/mirror@"+d1)},
			Book: []imageRecord{withDigests(pulledRec("i1", "", longAgo), web+d1, "other/mirror@"+d1),
				pulledRec("i2", old, longAgo)},
			Current: running(),
		}, []string{web + d1}, map[string]int{}, false},
		{"a ref the engine no longer has is not planned", cleanupInput{
			Images:  []runtime.Image{{ID: "i1"}},
			Book:    []imageRecord{withDigests(pulledRec("i1", old, longAgo), web+d1)},
			Current: running(),
		}, nil, map[string]int{keptNoRef: 1}, false},
		{"an app with an incomplete history keeps every image it used or named", cleanupInput{
			Images: []runtime.Image{tagged("i1", webRef(1)), tagged("i2", "example.net/blog:1"),
				tagged("i3", "example.net/gone:1"), tagged("i4", webRef(4))},
			Book: []imageRecord{
				pulledRec("i1", webRef(1), longAgo, useOf("shop", "run:run", "")),
				pulledRec("i2", "example.net/blog:1", longAgo, useOf("blog", "run:run", "")),
				// By an app the history does not list: maybe shop's old name.
				pulledRec("i3", "example.net/gone:1", longAgo, useOf("shoppe", "run:run", ""))},
			History: model.CleanupPlanInput{Incomplete: []model.AppRef{{Org: "o-acme", App: "shop"}},
				History: []model.ImageHistory{historyOf("shop", "web", webRef(9), webRef(8), webRef(7), webRef(4)),
					historyOf("blog", "web", "example.net/blog:9")}},
			Current: running(),
		}, []string{"example.net/blog:1"}, map[string]int{keptIncomplete: 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.in.Keep, tc.in.Now = 3, cleanupNow
			tc.in.Covered = !tc.young
			items, kept := planCleanup(tc.in)
			if got := plannedRefs(items); !slices.Equal(got, append([]string{}, tc.want...)) {
				t.Errorf("planned %v, want %v", got, tc.want)
			}
			if !maps.Equal(kept, tc.kept) {
				t.Errorf("kept %v, want %v", kept, tc.kept)
			}
		})
	}
}

// A policy without a usable keep keeps the default three, never none.
func TestCleanupKeepNeverBelowOne(t *testing.T) {
	in := cleanupInput{Images: []runtime.Image{tagged("i3", webRef(3)), tagged("i1", webRef(1))}, Current: running(), Now: cleanupNow, Covered: true,
		History: histories(historyOf("shop", "web", webRef(5), webRef(4), webRef(3), webRef(1)))}
	if items, _ := planCleanup(in); !slices.Equal(plannedRefs(items), []string{webRef(1)}) {
		t.Errorf("planned %v, want only %s", plannedRefs(items), webRef(1))
	}
}
