package docker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A container's first network is its network mode, and Docker reads a mode
// in a name: host (the node's own network), none, bridge or default (Docker's
// own), container:<name or id> (another container's network namespace, of
// any organisation's). A network so named in an assignment, or given to a
// run, is refused before anything is made, its container's or any other.
func TestNetworkNamedAsADockerModeIsRefused(t *testing.T) {
	other, otherRunning := holdApp("bb", "crm", "web", "crm:1")
	for _, name := range []string{"host", "none", "bridge", "default", "container:" + otherRunning.ID, "container:" + other.Name, "Host", " host", "sg-aa:x"} {
		t.Run(name, func(t *testing.T) {
			shop, _ := holdApp("aa", "shop", "web", "shop:1")
			shop.Networks = []string{name, "sg-aa-shop-default"}
			// Docker's own networks are on every node, unlabelled.
			builtin := func(n string) network.Inspect {
				return network.Inspect{Network: network.Network{Name: n, ID: "id-" + n, Driver: n}}
			}
			f := &fakeEngine{images: true, live: true, containers: []container.Summary{otherRunning},
				networks: []network.Inspect{builtin("bridge"), builtin("host"), builtin("none"), holdNet("bb", "crm", ",")}}
			d := newDriver(f.client(t), t.TempDir())
			d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
			a := &model.Assignment{
				Networks:   []model.NetworkSpec{{Name: name}, {Name: "sg-aa-shop-default"}, {Name: "sg-bb-crm-default"}},
				Containers: []model.Container{shop, other},
			}
			if _, err := d.Apply(context.Background(), a); err == nil || !strings.Contains(err.Error(), "network") {
				t.Errorf("apply: %v, want the network refused", err)
			}
			f.mu.Lock()
			changes := f.changes
			f.mu.Unlock()
			if len(changes) > 0 {
				t.Errorf("made or changed %q before refusing", changes)
			}

			spec := runSpec(t.TempDir())
			spec.Container.Networks = []string{name}
			spec.Networks = []model.NetworkSpec{{Name: name}}
			if _, _, err := runCreateOptions(spec, t.TempDir(), nil); err == nil {
				t.Errorf("a run on network %q is accepted", name)
			}
		})
	}
}
