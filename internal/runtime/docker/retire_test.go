package docker

import (
	"slices"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// After a failed apply, what the assignment no longer names goes, and
// nothing else: not a wanted container, its old name, a run, what a roll of
// a wanted container left, nor what SheerGlass does not manage.
func TestStaleAfterFailure(t *testing.T) {
	managed := map[string]string{resolve.LabelManaged: "true"}
	all := []container.Summary{
		summary("sg-a-web", managed, container.StateRunning),
		summary("sg-a-api-old", managed, container.StateRunning), // a pending rename's old name
		summary("sg-a-web-next-0011aabb", managed, container.StateRunning),
		summary("sg-a-web-old-0011aabb", managed, container.StateExited),
		summary("sg-a-wiki", map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "o", resolve.LabelApp: "wiki"},
			container.StateRunning), // moved to another node
		summary("sg-a_run_0a1b", map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "a", resolve.LabelRun: "rn-0a1b"}, container.StateRunning),
		summary("sg-a-db", map[string]string{"x": "y"}, container.StateRunning),
	}
	cs := []model.Container{{Name: "sg-a-web"}, {Name: "sg-a-api", PriorName: "sg-a-api-old"}}
	var got []string
	for _, s := range staleAfterFailure(all, cs, nil) {
		got = append(got, containerName(s))
	}
	if !slices.Equal(got, []string{"sg-a-wiki"}) {
		t.Errorf("removed %v, want only sg-a-wiki", got)
	}
}

// After a failed apply, a container of an app that still has a container
// in the assignment stays, under whatever name: the apply may have been
// about to replace it (a renamed service), and its replacement does not
// exist yet. Only an app with nothing left on the node goes, and only
// with its own organisation's labels: the same app name in another
// organisation keeps nothing.
func TestFailedApplyKeepsAnAppThatStays(t *testing.T) {
	labels := func(org, app string) map[string]string {
		return map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: app}
	}
	all := []container.Summary{
		summary("sg-o1-shop-web", labels("o1", "shop"), container.StateRunning),                           // renamed to frontend
		summary("sg-o1-wiki-app", labels("o1", "wiki"), container.StateRunning),                           // moved away
		summary("sg-o2-crm-app", labels("o2", "crm"), container.StateRunning),                             // removed
		summary("sg-o1-crm-app", labels("o1", "crm"), container.StateRunning),                             // o1's crm stays
		summary("sg-o1-nolabel", map[string]string{resolve.LabelManaged: "true"}, container.StateRunning), // whose, unknown
	}
	cs := []model.Container{
		{Name: "sg-o1-shop-frontend", Labels: labels("o1", "shop")},
		{Name: "sg-o1-crm-new", Labels: labels("o1", "crm")},
		{Name: "sg-o3-bad-app", Labels: labels("o3", "bad")},
	}
	var got []string
	for _, s := range staleAfterFailure(all, cs, nil) {
		got = append(got, containerName(s))
	}
	if !slices.Equal(got, []string{"sg-o1-wiki-app", "sg-o2-crm-app"}) {
		t.Errorf("removed %v, want only the apps with nothing left: sg-o1-wiki-app, sg-o2-crm-app", got)
	}
}
