//go:build docker

package docker

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// A network pinned as v0.19.1 pinned one, its subnet in its IPAM config and
// no labelPinned, on a real engine: nothing of the node's goes into its
// range, and a host that can't be told is refused while it may pin.
func TestOldPinOnTheEngineIsGuarded(t *testing.T) {
	e := newEnv(t)
	v4, _ := subnet()
	p := netip.MustParsePrefix(v4)
	inside := p.Addr().Next().Next().Next()
	if _, err := e.d.cli.NetworkCreate(e.ctx, e.name("default"), client.NetworkCreateOptions{
		Driver: "bridge", Labels: withLabels(e.labels(resolve.LabelNetwork, "default"), e.d.Selector),
		IPAM: &network.IPAM{Config: []network.IPAMConfig{{Subnet: p}}},
	}); err != nil {
		t.Fatal(err)
	}
	e.d.LookupHost = func(_ context.Context, h string) ([]netip.Addr, error) {
		switch h {
		case "backup.lan":
			return []netip.Addr{inside}, nil
		case "far.lan":
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		}
		return nil, errors.New("no such host")
	}
	for repo, refused := range map[string]bool{
		"rest:http://user:pw@backup.lan:8000/r": true,
		"sftp:u@far.lan:/srv":                   false,
		"rclone:remote:path":                    true,
	} {
		if err := e.d.RepoOK(e.ctx, repo); refused != errors.Is(err, errSendRefused) {
			t.Errorf("%s: %v, refused %v", repo, err, refused)
		}
	}
	if err := e.d.registryOK(e.ctx, "backup.lan:5000/shop:1"); !errors.Is(err, errSendRefused) {
		t.Errorf("a registry in the old pin's range: %v", err)
	}
}
