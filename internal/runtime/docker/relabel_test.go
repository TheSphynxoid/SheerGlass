package docker

import (
	"context"
	"maps"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A rename or a move of an app (A2c) changes only the sheerglass.org and
// sheerglass.app label values of its stored fragments: the agent, sent
// the same containers under the same names and hashes, keeps them all.

const relabelNet = "sg-galerie-default"

// relabelAssignment is galerie's three running containers (galerieRunning)
// as the server sends them, every one kept as it runs, with the org and
// app labels of every container and of its network set to org and app.
func relabelAssignment(org, app string) *model.Assignment {
	var cs []model.Container
	for _, svc := range []string{"web", "worker", "db"} {
		l := galerieLabels(svc, svc == "db")
		l[resolve.LabelOrg], l[resolve.LabelApp] = org, app
		c := model.Container{Name: "sg-galerie-" + svc, Image: "galerie:1", Labels: l, BuildVersion: 1, ConfigHash: "h-" + svc}
		if svc == "db" {
			// Built before U1: its legacy hash, which the server sends as
			// stored.
			c.ConfigHash = "legacy-db"
		}
		c.Labels[resolve.LabelConfigHash] = c.ConfigHash
		cs = append(cs, c)
	}
	nl := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: app}
	return &model.Assignment{Containers: cs, Networks: []model.NetworkSpec{{Name: relabelNet, Labels: nl}}}
}

// TestRelabelledAssignmentKeepsContainers: galerie's assignment applied,
// then the same one with only its org and app label values changed (a
// rename: galerie to perline; a move: to another organisation as perline).
// Neither apply creates, starts, stops, removes or renames a container, or
// creates or removes a network: every container, built by U1 or before it,
// keeps running under its name.
func TestRelabelledAssignmentKeepsContainers(t *testing.T) {
	for _, c := range []struct{ name, org, app string }{
		{"a rename", "default", "perline"},
		{"a move", "o-acme", "perline"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, f := renameEngine(t, galerieRunning())
			f.networks = []network.Inspect{{Network: network.Network{Name: relabelNet, ID: "net-galerie",
				Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "galerie"}}}}
			ctx := context.Background()
			if rep, err := d.Apply(ctx, relabelAssignment("default", "galerie")); err != nil {
				t.Fatalf("apply as deployed: %v (events %q)", err, rep.Events)
			}
			if ch := f.changed(); len(ch) != 0 {
				t.Fatalf("the deployed assignment changed %v; the fixture must run it as is", ch)
			}
			before := map[string]container.Summary{}
			for _, s := range galerieRunning() {
				before[containerName(s)] = s
			}
			rep, err := d.Apply(ctx, relabelAssignment(c.org, c.app))
			if err != nil {
				t.Fatalf("apply relabelled: %v (events %q)", err, rep.Events)
			}
			if ch := f.changed(); len(ch) != 0 {
				t.Errorf("the relabelled assignment changed %v; want no create, start, stop, remove, rename or network change", ch)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.containers) != len(before) {
				t.Errorf("%d containers, were %d", len(f.containers), len(before))
			}
			for _, s := range f.containers {
				was, ok := before[containerName(s)]
				if !ok || s.ID != was.ID || s.State != container.StateRunning || !maps.Equal(s.Labels, was.Labels) {
					t.Errorf("%s (id %s, %s) is not the container that ran", containerName(s), s.ID, s.State)
				}
			}
		})
	}
}
