package docker

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moby/moby/api/types/network"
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
