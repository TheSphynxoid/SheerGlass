package docker

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A pin changed on an app's network while a run of the app is on it holds
// back that app alone, as it runs, until the run ends: the network is not
// made again, the run and the app's containers are left as they are, and
// another organisation's deploy on the node is applied. The report says a
// run holds it, so the agent applies again once the run ends.
func TestRunOnANetworkToBeMadeAgainHoldsOnlyItsApp(t *testing.T) {
	shop, shopRunning := holdApp("erin", "shop", "web", "shop:1")
	shopRunning.NetworkSettings = &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{"sg-erin-shop-default": {}}}
	runL := map[string]string{resolve.LabelManaged: "true", resolve.LabelRun: "rn-0a1b", resolve.LabelOrg: "erin", resolve.LabelApp: "shop"}
	run := summary("sg-shop_run_0a1b", runL, container.StateRunning)
	run.NetworkSettings = &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{"sg-erin-shop-default": {}}}
	crm, _ := holdApp("acme", "crm", "web", "crm:1")
	shopNet := holdNet("erin", "shop", ",")
	shopNet.Containers = map[string]network.EndpointResource{shopRunning.ID: {Name: shop.Name}, run.ID: {Name: "sg-shop_run_0a1b"}}
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{shopRunning, run},
		networks: []network.Inspect{shopNet}}
	d := newDriver(f.client(t), t.TempDir())
	d.HostNets = node1
	d.HealthWait, d.PollEvery = 5*time.Second, 10*time.Millisecond
	a := &model.Assignment{
		Networks: []model.NetworkSpec{
			{Name: "sg-erin-shop-default", IPv4Subnet: "10.77.0.0/24"},
			{Name: "sg-acme-crm-default"},
		},
		Containers: []model.Container{shop, crm},
	}
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatalf("apply: %v, want only erin's shop held", err)
	}
	if !slices.Contains(createdNames(f), crm.Name) {
		t.Errorf("acme's deploy was not applied: created %v", createdNames(f))
	}
	for _, c := range f.changed() {
		if strings.Contains(c, "erin") || strings.Contains(c, shopNet.ID) {
			t.Errorf("changed %q: the held app, its network and its run are left as they are", c)
		}
	}
	if why := rep.Held[shop.Name]; !strings.Contains(why, "run rn-0a1b uses it") || len(rep.Held) != 1 {
		t.Errorf("held %q", rep.Held)
	}
	if !rep.RunHolds {
		t.Error("the report does not say a run holds an app back")
	}
}
