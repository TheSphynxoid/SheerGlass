package docker

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A roll that crashed while the container still had its old name, with a
// rename pending since: crash recovery finds the roll's containers under
// the old name, then the rename takes the recovered container. Each case
// ends with one running container under the wanted name, nothing created
// that the change does not need, and the old container stopped with its
// service's stop_grace.

const (
	crashOld  = "sg-galerie-web"
	crashNew  = "sg-" + renamePrefix + "-galerie-web"
	crashSfx  = "abcd1234"
	crashNet  = "sg-galerie-default"
	crashAddr = "10.9.0.5"
	crashAlt  = "10.9.0.6"
)

// crashWant is web as the assignment now wants it: hash h2 (the roll's),
// under its prefixed name with its legacy name as PriorName, health
// checked, stop_grace 45 s; pinned, it joins crashNet at crashAddr with
// crashAlt as its alternate slot.
func crashWant(pinned bool) *model.Assignment {
	c := model.Container{
		Name: crashNew, PriorName: crashOld, Image: "galerie:1", Labels: galerieLabels("web", false),
		ConfigHash: "h2", BuildVersion: 1, StopGrace: 45 * time.Second, Aliases: []string{"web"},
		Health: &model.Health{Cmd: []string{"CMD", "true"}},
	}
	c.Labels[resolve.LabelConfigHash] = "h2"
	a := &model.Assignment{Containers: []model.Container{c}}
	if pinned {
		a.Containers[0].Networks = []string{crashNet}
		a.Containers[0].IPv4 = map[string]string{crashNet: crashAddr}
		a.Containers[0].IPv4Alt = map[string]string{crashNet: crashAlt}
		a.Networks = []model.NetworkSpec{{Name: crashNet, IPv4Subnet: "10.9.0.0/24", IPv4Range: "10.9.0.128/25"}}
	}
	return a
}

// crashContainer is a container of web's named name, with hash h, in
// state st; pinned, on crashNet at addr answering to aliases.
func crashContainer(name, h string, st container.ContainerState, pinned bool, addr string, aliases ...string) container.Summary {
	l := galerieLabels("web", false)
	l[resolve.LabelConfigHash] = h
	l[resolve.LabelBuildVersion] = "1"
	if strings.Contains(name, "-next-") {
		l[resolve.LabelNextOf] = crashOld
	}
	s := summary(name, l, st)
	s.ImageID = "sha256:abc"
	if pinned {
		s.NetworkSettings = &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{
			crashNet: {IPAddress: netip.MustParseAddr(addr), Aliases: aliases},
		}}
	}
	return s
}

func crashEngine(t *testing.T, cs []container.Summary, pinned bool) (*Driver, *fakeEngine) {
	t.Helper()
	d, f := renameEngine(t, cs)
	if pinned {
		sub, rng := netip.MustParsePrefix("10.9.0.0/24"), netip.MustParsePrefix("10.9.0.128/25")
		f.networks = []network.Inspect{{Network: network.Network{Name: crashNet, ID: "net1",
			Labels: map[string]string{resolve.LabelManaged: "true"},
			IPAM:   network.IPAM{Config: []network.IPAMConfig{{Subnet: sub, IPRange: rng}}}}}}
	}
	return d, f
}

// renamedTo lists the engine's renames as "id->name", in order.
func renamedTo(f *fakeEngine) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if strings.HasSuffix(c, "/rename") {
			out = append(out, c)
		}
	}
	return out
}

// managedLeft lists the engine's managed containers.
func managedLeft(f *fakeEngine) []container.Summary {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []container.Summary
	for _, c := range f.containers {
		if isManaged(c.Labels, nil) {
			out = append(out, c)
		}
	}
	return out
}

func TestRenameAfterCrashedRoll(t *testing.T) {
	old := func(pinned bool, st container.ContainerState) container.Summary {
		return crashContainer(crashOld, "h1", st, pinned, crashAddr, "web")
	}
	next := func(pinned bool, name string, st container.ContainerState, aliases ...string) container.Summary {
		return crashContainer(name, "h2", st, pinned, crashAlt, aliases...)
	}
	nextName, oldName := crashOld+"-next-"+crashSfx, crashOld+"-old-"+crashSfx
	type tc struct {
		name string
		cs   func(pinned bool) []container.Summary
		// keptID is the id of the container that must end up under
		// crashNew; "" when a new one is rolled in (the change needs it).
		keptID string
		// oldID is the old container's id, stopped with stop_grace.
		oldID string
	}
	cases := []tc{
		{"before the new container started", func(p bool) []container.Summary {
			return []container.Summary{old(p, container.StateRunning), next(p, nextName, container.StateCreated)}
		}, "", "id-" + crashOld},
		{"new container started, not rejoined", func(p bool) []container.Summary {
			return []container.Summary{old(p, container.StateRunning), next(p, nextName, container.StateRunning)}
		}, "", "id-" + crashOld},
		{"rejoined, between the roll's renames", func(p bool) []container.Summary {
			o := old(p, container.StateRunning)
			o.ID, o.Names = "id-"+crashOld, []string{"/" + oldName}
			return []container.Summary{o, next(p, nextName, container.StateRunning, "web", crashOld)}
		}, "id-" + nextName, "id-" + crashOld},
		{"rejoined and swapped, old not yet stopped", func(p bool) []container.Summary {
			o := old(p, container.StateRunning)
			o.ID, o.Names = "id-"+crashOld, []string{"/" + oldName}
			n := next(p, nextName, container.StateRunning, "web", crashOld)
			n.Names = []string{"/" + crashOld}
			return []container.Summary{o, n}
		}, "id-" + nextName, "id-" + crashOld},
		{"old stopped, not yet removed", func(p bool) []container.Summary {
			o := old(p, container.StateExited)
			o.ID, o.Names = "id-"+crashOld, []string{"/" + oldName}
			n := next(p, nextName, container.StateRunning, "web", crashOld)
			n.Names = []string{"/" + crashOld}
			return []container.Summary{o, n}
		}, "id-" + nextName, "id-" + crashOld},
	}
	for _, c := range cases {
		for _, pinned := range []bool{false, true} {
			name := c.name
			if pinned {
				name += ", pinned IPv4"
			}
			t.Run(name, func(t *testing.T) {
				d, f := crashEngine(t, c.cs(pinned), pinned)
				rep, err := d.Apply(context.Background(), crashWant(pinned))
				if err != nil {
					t.Fatalf("apply: %v (events %q)", err, rep.Events)
				}
				left := managedLeft(f)
				if len(left) != 1 || containerName(left[0]) != crashNew || left[0].State != container.StateRunning {
					t.Fatalf("left %+v (events %q); want one running %s", left, rep.Events, crashNew)
				}
				var created []string
				for _, o := range f.created {
					created = append(created, o.Name)
				}
				if c.keptID != "" {
					if left[0].ID != c.keptID {
						t.Errorf("%s is %s, want the recovered %s", crashNew, left[0].ID, c.keptID)
					}
					if len(created) != 0 {
						t.Errorf("created %v; the recovered container needs nothing new", created)
					}
				} else if len(created) != 1 || !strings.HasPrefix(created[0], crashNew+"-next-") {
					t.Errorf("created %v, want the one start-first roll of %s", created, crashNew)
				}
				if got := f.stopT[c.oldID]; got != "45" {
					t.Errorf("old container stopped with t=%q, want its stop_grace 45 (events %q)", got, rep.Events)
				}
				if !slices.ContainsFunc(rep.Events, func(e string) bool {
					return strings.HasPrefix(e, "renamed container ") && strings.HasSuffix(e, " to "+crashNew)
				}) {
					t.Errorf("events %q lack the rename to %s", rep.Events, crashNew)
				}
			})
		}
	}
}

// A roll that crashed after the rename, under the new name, while the
// assignment still carries PriorName, is recovered under the new name.
func TestRecoveryUnderNewNameWhileRenamePending(t *testing.T) {
	o := crashContainer(crashNew+"-old-"+crashSfx, "h1", container.StateRunning, false, "")
	o.ID = "id-old"
	n := crashContainer(crashNew+"-next-"+crashSfx, "h2", container.StateRunning, false, "")
	n.Labels[resolve.LabelNextOf] = crashNew
	d, f := crashEngine(t, []container.Summary{o, n}, false)
	rep, err := d.Apply(context.Background(), crashWant(false))
	if err != nil {
		t.Fatalf("apply: %v (events %q)", err, rep.Events)
	}
	left := managedLeft(f)
	if len(left) != 1 || containerName(left[0]) != crashNew || left[0].ID != n.ID || len(f.created) != 0 {
		t.Fatalf("left %+v, created %d (events %q); want the adopted %s alone", left, len(f.created), rep.Events, n.ID)
	}
	if got := f.stopT["id-old"]; got != "45" {
		t.Errorf("old container stopped with t=%q, want 45", got)
	}
}

// Crash recovery sees a pending rename under its old name unless the new
// name has a roll's leftover of its own: a container of another service
// whose name only starts like <new>-next- or <new>-old- is none, so the
// rename's container is still recovered (and renamed) under its old name.
func TestRecoveryViewIgnoresLookalikes(t *testing.T) {
	want := crashWant(false).Containers
	managed := map[string]container.Summary{
		crashOld: crashContainer(crashOld, "h1", container.StateRunning, false, ""),
	}
	other := galerieLabels("web-next-x", false) // a service web-next-x: no LabelNextOf
	managed[crashNew+"-next-x"] = summary(crashNew+"-next-x", other, container.StateRunning)
	old := galerieLabels("web-old-y", false)
	managed[crashNew+"-old-y"] = summary(crashNew+"-old-y", old, container.StateRunning)
	if got := recoveryView(want, managed); got[0].Name != crashOld {
		t.Errorf("recovery sees %s, want %s (the lookalikes are no leftovers of it)", got[0].Name, crashOld)
	}

	// A real leftover of the new name keeps the new name.
	next := crashContainer(crashNew+"-next-"+crashSfx, "h2", container.StateRunning, false, "")
	next.Labels[resolve.LabelNextOf] = crashNew
	managed[crashNew+"-next-"+crashSfx] = next
	if got := recoveryView(want, managed); got[0].Name != crashNew {
		t.Errorf("recovery sees %s, want %s (its roll's -next- container)", got[0].Name, crashNew)
	}
	delete(managed, crashNew+"-next-"+crashSfx)
	managed[crashNew+"-old-"+crashSfx] = crashContainer(crashNew+"-old-"+crashSfx, "h1", container.StateRunning, false, "")
	if got := recoveryView(want, managed); got[0].Name != crashNew {
		t.Errorf("recovery sees %s, want %s (its roll's -old- container)", got[0].Name, crashNew)
	}
}
