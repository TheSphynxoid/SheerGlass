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
		summary("sg-a-wiki", managed, container.StateRunning), // moved to another node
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
