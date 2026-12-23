package docker

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A network SheerGlass made on the node that pins 10.99.0.0/28.
func pinnedNet() network.Inspect {
	n := pinNet("sg-bb-evil-default", "net-bb-evil-0123456789", "10.99.0.0/28", map[string]string{labelPinned: "10.99.0.0/28,"})
	return network.Inspect{Network: n.Network}
}

// Nothing goes to a backup server or a registry inside a range a network
// on the node pins, or that can't be told while one does: not the
// repository's password, not a registry login. Elsewhere, and with no such
// network, everything goes.
func TestNothingSentIntoAPinnedRange(t *testing.T) {
	ctx := context.Background()
	names := map[string]string{"backup.lan": "10.99.0.4", "far.lan": "10.50.0.9", "registry.lan": "10.99.0.5"}
	d, _ := reachDriver(t, names, pinnedNet())
	for repo, refused := range map[string]bool{
		"rest:http://user:hunter2@backup.lan:8000/r": true,
		"sftp:u@far.lan:/srv":                        false,
		"sftp:u@gone.lan:/srv":                       true,
		"rclone:remote:path":                         true,
		"/var/lib/sheerglass/backups":                false,
	} {
		err := d.RepoOK(ctx, repo)
		if refused != errors.Is(err, errSendRefused) {
			t.Errorf("%s: %v, refused %v", repo, err, refused)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the refusal holds the login: %v", repo, err)
		}
	}
	// A pull of an image whose registry is in the range: refused, and the
	// registry is never asked.
	var pulls atomic.Int32
	d, f := reachDriver(t, names, pinnedNet())
	f.imagesExcept = map[string]bool{"registry.lan/shop:1": true}
	f.images = true
	f.pull = func(w http.ResponseWriter, r *http.Request) { pulls.Add(1) }
	_, err := d.ensureImage(ctx, "registry.lan/shop:1", "aa")
	if !errors.Is(err, errSendRefused) || pulls.Load() != 0 {
		t.Errorf("pull into a pinned range: %v, %d pulls", err, pulls.Load())
	}
	// No pinned network on the node: nothing to check.
	d, _ = reachDriver(t, names)
	if err := d.RepoOK(ctx, "rest:http://backup.lan:8000/r"); err != nil {
		t.Errorf("no pinned network: %v", err)
	}
}

// A pin made before labelPinned (as v0.19.1 made one: its subnet in its
// IPAM config, no label) and a range Docker chose are guarded as a labelled
// pin is: by the range Docker holds for the network. Only a network that
// pins, or may, refuses a host that can't be told.
func TestUnlabelledNetworksAreGuarded(t *testing.T) {
	ctx := context.Background()
	names := map[string]string{"backup.lan": "10.99.0.4", "far.lan": "10.50.0.9", "registry.lan": "172.18.0.7"}
	old := pinNet("sg-bb-evil-default", "net-bb-evil-0123456789", "10.99.0.0/28", nil)
	chosen := pinNet("sg-aa-shop-default", "net-aa-shop-0123456789", "172.18.0.0/16", map[string]string{labelPinned: ","})
	d, f := reachDriver(t, names, network.Inspect{Network: old.Network}, network.Inspect{Network: chosen.Network})
	for repo, refused := range map[string]bool{
		"rest:http://user:hunter2@backup.lan:8000/r": true,
		"rest:http://registry.lan:8000/r":            true,
		"sftp:u@far.lan:/srv":                        false,
		"rclone:remote:path":                         true, // the old network may pin
	} {
		err := d.RepoOK(ctx, repo)
		if refused != errors.Is(err, errSendRefused) {
			t.Errorf("%s: %v, refused %v", repo, err, refused)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the refusal holds the login: %v", repo, err)
		}
	}
	var pulls atomic.Int32
	f.imagesExcept = map[string]bool{"registry.lan/shop:1": true}
	f.images = true
	f.pull = func(w http.ResponseWriter, r *http.Request) { pulls.Add(1) }
	if _, err := d.ensureImage(ctx, "registry.lan/shop:1", "aa"); !errors.Is(err, errSendRefused) || pulls.Load() != 0 {
		t.Errorf("pull into a range Docker chose: %v, %d pulls", err, pulls.Load())
	}
	// Once a plan saw that the old network's spec pins nothing, a host
	// that can't be told is no longer refused for it; its range still is.
	d.notePins([]netPlan{{spec: model.NetworkSpec{Name: old.Name}, existing: &old}})
	if err := d.RepoOK(ctx, "rclone:remote:path"); err != nil {
		t.Errorf("no network pins: %v", err)
	}
	if err := d.RepoOK(ctx, "rest:http://backup.lan:8000/r"); !errors.Is(err, errSendRefused) {
		t.Errorf("into the old network's range: %v", err)
	}
	// Its spec pins: refused again.
	d.notePins([]netPlan{{spec: model.NetworkSpec{Name: old.Name, IPv4Subnet: "10.99.0.0/28"}, existing: &old}})
	if err := d.RepoOK(ctx, "rclone:remote:path"); !errors.Is(err, errSendRefused) {
		t.Errorf("an old pin, can't be told: %v", err)
	}
}

// A network's own gateway is the node's address on that network, not an
// app's: a target there (a store on the node itself) is not refused, though
// every other address of the range is.
func TestGatewayOfANetworkIsTheNode(t *testing.T) {
	ctx := context.Background()
	n := pinNet("sg-aa-shop-default", "net-aa-shop-0123456789", "172.18.0.0/16", map[string]string{labelPinned: ","})
	n.IPAM.Config[0].Gateway = netip.MustParseAddr("172.18.0.1")
	d, _ := reachDriver(t, nil, network.Inspect{Network: n.Network})
	if err := d.RepoOK(ctx, "rest:http://172.18.0.1:8000/r"); err != nil {
		t.Errorf("the gateway: %v", err)
	}
	if err := d.RepoOK(ctx, "rest:http://172.18.0.7:8000/r"); !errors.Is(err, errSendRefused) {
		t.Errorf("an app's address: %v", err)
	}
	// A pinned network's gateway is the pin's choice, and one made before
	// the label may be a pin's: neither is taken for the node.
	for name, labels := range map[string]map[string]string{
		"pinned":         {labelPinned: "10.99.0.0/29,"},
		"made before it": nil,
	} {
		p := pinNet("sg-bb-evil-default", "net-bb-evil-0123456789", "10.99.0.0/29", labels)
		p.IPAM.Config[0].Gateway = netip.MustParseAddr("10.99.0.1")
		d, _ := reachDriver(t, map[string]string{"backup.victim.lan": "10.99.0.1"}, network.Inspect{Network: p.Network})
		if err := d.RepoOK(ctx, "rest:http://u:pw@backup.victim.lan:8000/r"); !errors.Is(err, errSendRefused) {
			t.Errorf("%s: the gateway of the range: %v", name, err)
		}
	}
}
