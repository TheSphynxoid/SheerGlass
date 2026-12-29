package docker

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// The tailnet pair (a platform container holding a network namespace on a
// gateway network, and the one sharing it) is held on its own: its
// failure holds no other platform container and no app (Task 15, I-B).

// pairWithOthers is nsPair, the holder first, then a platform Caddy on the
// edge network and an app network, then the app on its network.
func pairWithOthers() *model.Assignment {
	a := nsPair()
	slices.Reverse(a.Containers) // the holder before what shares it
	a.Containers = append(a.Containers,
		model.Container{Name: "sg-edgecaddy", Image: "caddy:2", ConfigHash: "h-c", Networks: []string{"sg-egress", "sg-aa-shop-default"},
			Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "_platform",
				resolve.LabelService: "caddy", resolve.LabelConfigHash: "h-c"}},
		model.Container{Name: "sg-aa-shop-web", Image: "shop:1", ConfigHash: "h-w", Networks: []string{"sg-aa-shop-default"},
			Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "shop",
				resolve.LabelService: "web", resolve.LabelConfigHash: "h-w"}})
	return a
}

func setHash(c *model.Container, h string) {
	c.ConfigHash = h
	c.Labels[resolve.LabelConfigHash] = h
}

func pairOnly(t *testing.T, held map[string]string) {
	t.Helper()
	for n := range held {
		if n != "sg-holder" && n != "sg-shared" {
			t.Errorf("%s held: %q; the pair's failure holds the pair alone", n, held[n])
		}
	}
	if held["sg-holder"] == "" {
		t.Errorf("the holder is not held: %v", held)
	}
}

// The holder's image can't be had: the pair waits or fails alone, and
// Caddy and the app are made.
func TestPairImageFailureHoldsNoOtherPlatform(t *testing.T) {
	f := nsFake()
	unpullable(f, "ts:typo")
	d := nsDriver(t, f)
	a := pairWithOthers()
	a.Containers[0].Image = "ts:typo"
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatal(err)
	}
	pairOnly(t, rep.Held)
	for _, n := range []string{"sg-edgecaddy", "sg-aa-shop-web"} {
		if len(createdNamed(f, n)) != 1 {
			t.Errorf("%s was not made", n)
		}
	}
}

// The holder's stop-first update fails: Caddy's own update in the same
// apply goes through, and while the failure is remembered, a later apply
// still joins Caddy to a new app's network and reports it applied. A new
// config of the holder is tried again and clears the failure.
func TestPairStopFirstFailureSkipsNoLaterPlatform(t *testing.T) {
	ctx := context.Background()
	f := nsFake()
	d := nsDriver(t, f)
	if rep, err := d.Apply(ctx, pairWithOthers()); err != nil || len(rep.Held) != 0 {
		t.Fatalf("first apply: %v, held %v", err, rep.Held)
	}
	f.mu.Lock()
	f.startFails = map[string]bool{"sg-holder": true}
	f.mu.Unlock()
	a := pairWithOthers()
	setHash(&a.Containers[0], "h-holder-2")
	setHash(&a.Containers[2], "h-c-2")
	rep, err := d.Apply(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	pairOnly(t, rep.Held)
	if len(createdNamed(f, "sg-edgecaddy")) != 2 {
		t.Errorf("Caddy's update was skipped")
	}
	// Remembered: the next apply holds the holder at once. Caddy joins a
	// new app's network all the same.
	a.Networks = append(a.Networks, model.NetworkSpec{Name: "sg-aa-crm-default"})
	a.Containers[2].Networks = append(a.Containers[2].Networks, "sg-aa-crm-default")
	a.Containers = append(a.Containers, model.Container{Name: "sg-aa-crm-web", Image: "crm:1", ConfigHash: "h-crm",
		Networks: []string{"sg-aa-crm-default"},
		Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "crm",
			resolve.LabelService: "web", resolve.LabelConfigHash: "h-crm"}})
	before := len(f.changed())
	if rep, err = d.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	pairOnly(t, rep.Held)
	joined := false
	for _, c := range f.changed()[before:] {
		if strings.HasPrefix(c, "POST /networks/sg-aa-crm-default/connect") {
			joined = true
		}
	}
	if !joined {
		t.Errorf("Caddy did not join the new app's network: %v", f.changed()[before:])
	}
	if len(createdNamed(f, "sg-aa-crm-web")) != 1 {
		t.Errorf("the new app was not made")
	}
	// A new config of the holder is tried, and the failure is gone.
	f.mu.Lock()
	f.startFails = nil
	f.mu.Unlock()
	setHash(&a.Containers[0], "h-holder-3")
	if rep, err = d.Apply(ctx, a); err != nil || len(rep.Held) != 0 {
		t.Fatalf("with a new holder: %v, held %v", err, rep.Held)
	}
}

// The holder's new image can't be had while an app network it is on must
// be made again: the network is made again, the app is applied, and the
// held holder is taken off the old network rather than removed (it keeps
// serving the other routes).
func TestPairHeldKeepsNoAppNetwork(t *testing.T) {
	ctx := context.Background()
	f := nsFake()
	d := nsDriver(t, f)
	d.HostNets = node1
	if rep, err := d.Apply(ctx, pairWithOthers()); err != nil || len(rep.Held) != 0 {
		t.Fatalf("first apply: %v, held %v", err, rep.Held)
	}
	// The app's network now pins a subnet: it is made again.
	f.mu.Lock()
	for i := range f.networks {
		if f.networks[i].Name == "sg-aa-shop-default" {
			f.networks[i].ID = "net-shop-0123456789"
		}
	}
	f.mu.Unlock()
	unpullable(f, "ts:typo")
	a := pairWithOthers()
	a.Containers[0].Image = "ts:typo"
	setHash(&a.Containers[0], "h-holder-2")
	for i := range a.Networks {
		if a.Networks[i].Name == "sg-aa-shop-default" {
			a.Networks[i].IPv4Subnet = "10.77.0.0/24"
		}
	}
	holderID := ""
	f.mu.Lock()
	for _, c := range f.containers {
		if containerName(c) == "sg-holder" {
			holderID = c.ID
		}
	}
	f.mu.Unlock()
	before := len(f.changed())
	rep, err := applySettled(t, d, a)
	if err != nil {
		t.Fatal(err)
	}
	pairOnly(t, rep.Held)
	var dropped, disconnected, holderGone bool
	for _, c := range f.changed()[before:] {
		switch {
		case c == "DELETE /networks/net-shop-0123456789":
			dropped = true
		case strings.HasPrefix(c, "POST /networks/net-shop-0123456789/disconnect"):
			disconnected = true
		case c == "DELETE /containers/"+holderID:
			holderGone = true
		}
	}
	if !dropped || !disconnected || holderGone {
		t.Errorf("network made again %v, holder taken off it %v, holder removed %v: %v", dropped, disconnected, holderGone, f.changed()[before:])
	}
	f.mu.Lock()
	running := false
	for _, c := range f.containers {
		if c.ID == holderID && c.State == container.StateRunning {
			running = true
		}
	}
	f.mu.Unlock()
	if !running {
		t.Errorf("the held holder no longer runs")
	}
}
