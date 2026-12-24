package docker

import (
	"slices"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// appContainer is a container of an assignment, of org's app.
func appContainer(name, org, app string) model.Container {
	return model.Container{Name: name, Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: app}}
}

// withID is c of the app whose id is id.
func withID(c model.Container, id string) model.Container {
	c.AppID = id
	return c
}

// staleNames is the names d.staleAfterFailure gives of all for cs.
func staleNames(d *Driver, all []container.Summary, cs []model.Container) []string {
	var got []string
	for _, s := range d.staleAfterFailure(all, cs) {
		got = append(got, containerName(s))
	}
	return got
}

// After a failed apply, what the assignment no longer names goes when its
// app has nothing left, and nothing else: not a wanted container, its old
// name, a run, what a roll of a wanted container left, nor what SheerGlass
// does not manage.
func TestStaleAfterFailure(t *testing.T) {
	managed := map[string]string{resolve.LabelManaged: "true"}
	all := []container.Summary{
		summary("sg-a-web", managed, container.StateRunning),
		summary("sg-a-api-old", managed, container.StateRunning), // a pending rename's old name
		summary("sg-a-web-next-0011aabb", managed, container.StateRunning),
		summary("sg-a-web-old-0011aabb", managed, container.StateExited),
		summary("sg-a-wiki", managed, container.StateRunning), // moved to another node
		summary("sg-a_run_0a1b", map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "a", resolve.LabelRun: "rn-0a1b"}, container.StateRunning),
		summary("sg-a-db", map[string]string{"x": "y"}, container.StateRunning),
	}
	d := &Driver{}
	d.noteAssignment([]model.Container{appContainer("sg-a-web", "o", "a"), appContainer("sg-a-wiki", "o", "wiki")})
	cs := []model.Container{appContainer("sg-a-web", "o", "a"), {Name: "sg-a-api", PriorName: "sg-a-api-old", Labels: appContainer("", "o", "a").Labels}}
	d.noteAssignment(cs)
	if got := staleNames(d, all, cs); !slices.Equal(got, []string{"sg-a-wiki"}) {
		t.Errorf("removed %v, want only sg-a-wiki", got)
	}
}

// After a failed apply, a container of an app that still has a container
// in the assignment stays, under whatever name: the apply may have been
// about to replace it (a renamed service), and its replacement does not
// exist yet. Whose app a container is comes from the assignments that named
// it, never from its running labels: an app renamed and then moved
// (galerie, of default, now perline, of kh: its containers still run with
// the old labels and names), and one from before organisation labels, keep
// their old containers. Only an app with nothing left on the node goes.
func TestFailedApplyKeepsAnAppThatStays(t *testing.T) {
	old := func(org, app string) map[string]string {
		return map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: app}
	}
	all := []container.Summary{
		summary("sg-x-galerie-web", old("default", "galerie"), container.StateRunning), // renamed to frontend
		summary("sg-x-galerie-api", old("default", "galerie"), container.StateRunning),
		summary("sg-x-blog-web", old("", "blog"), container.StateRunning), // before organisation labels; renamed
		summary("sg-x-blog-db", old("", "blog"), container.StateRunning),
		summary("sg-x-wiki-app", old("default", "wiki"), container.StateRunning), // moved away
		summary("sg-o2-crm-app", old("o2", "crm"), container.StateRunning),       // removed
		summary("sg-o1-crm-app", old("o1", "crm"), container.StateRunning),       // o1's crm stays
		summary("sg-unknown", old("o1", "crm"), container.StateRunning),          // no assignment named it
	}
	all = append(all,
		summary("sg-x-solo-web", old("default", "solo"), container.StateRunning),      // renamed and moved, its one service renamed
		summary("sg-x-galerie-db", old("default", "galerie"), container.StateRunning)) // a new app on the freed name galerie
	d := &Driver{}
	// What the node applied before: as the control plane gave it then.
	d.noteAssignment([]model.Container{
		withID(appContainer("sg-x-galerie-web", "default", "galerie"), "id-perline"), withID(appContainer("sg-x-galerie-api", "default", "galerie"), "id-perline"),
		withID(appContainer("sg-x-blog-web", "", "blog"), "id-blog"), withID(appContainer("sg-x-blog-db", "", "blog"), "id-blog"),
		withID(appContainer("sg-x-wiki-app", "default", "wiki"), "id-wiki"), withID(appContainer("sg-o2-crm-app", "o2", "crm"), "id-o2-crm"),
		withID(appContainer("sg-o1-crm-app", "o1", "crm"), "id-o1-crm"), withID(appContainer("sg-x-solo-web", "default", "solo"), "id-solo"),
	})
	// The failed apply: galerie renamed perline and moved to kh, its api
	// under its recorded name, web replaced by frontend, and a new app on
	// the freed name galerie, listed first; blog labelled now, web replaced
	// by www; o1's crm replaced; solo renamed lone, moved, and its one
	// service renamed.
	cs := []model.Container{
		withID(appContainer("sg-x-galerie-db", "default", "galerie"), "id-new-galerie"),
		withID(appContainer("sg-x-galerie-api", "kh", "perline"), "id-perline"), withID(appContainer("sg-kh-perline-frontend", "kh", "perline"), "id-perline"),
		withID(appContainer("sg-x-blog-db", "default", "blog"), "id-blog"), withID(appContainer("sg-x-blog-www", "default", "blog"), "id-blog"),
		withID(appContainer("sg-o1-crm-new", "o1", "crm"), "id-o1-crm"), withID(appContainer("sg-o3-bad-app", "o3", "bad"), "id-bad"),
		withID(appContainer("sg-kh-lone-app", "kh", "lone"), "id-solo"),
	}
	d.noteAssignment(cs)
	if got := staleNames(d, all, cs); !slices.Equal(got, []string{"sg-x-wiki-app", "sg-o2-crm-app"}) {
		t.Errorf("removed %v, want only the apps with nothing left: sg-x-wiki-app, sg-o2-crm-app", got)
	}
}

// The names an apply is given stay in the record though their containers
// don't exist yet when it lists: after the apply creates them, a later
// failed apply still knows whose they are.
func TestRecordKeepsTheNamesBeingApplied(t *testing.T) {
	d := &Driver{}
	wiki, web := appContainer("sg-a-wiki", "o", "wiki"), appContainer("sg-a-web", "o", "a")
	d.noteAssignment([]model.Container{wiki, web})
	d.pruneRecord(nil, []model.Container{wiki, web}) // the first apply's listing: nothing there yet
	all := []container.Summary{summary("sg-a-wiki", wiki.Labels, container.StateRunning), summary("sg-a-web", web.Labels, container.StateRunning)}
	cs := []model.Container{web}
	d.noteAssignment(cs)
	d.pruneRecord(all, cs)
	if got := staleNames(d, all, cs); !slices.Equal(got, []string{"sg-a-wiki"}) {
		t.Errorf("removed %v, want sg-a-wiki, of an app no longer on the node", got)
	}
}
