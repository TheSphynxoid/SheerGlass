//go:build docker

package ingress_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// edgeAt is a PeerAddrs that tells one address for sg-tailnet: the
// verifier's peer check is not what this test is about.
type edgeAt netip.Addr

func (e edgeAt) EdgeAddress(_ context.Context, name string) (netip.Addr, error) {
	if name != ingress.TailnetName {
		return netip.Addr{}, runtime.ErrNoContainer
	}
	return netip.Addr(e), nil
}

// The agent's verifier asks a real sg-tailnet's tailscaled, through the
// socket its run volume holds on the host, as SheerGlass lays the volume
// out: the device of the tailnet is let in by a tailnet entry, the box's
// own device and an address no device has are not. The test runs as root,
// so the verifier asks as its uid for tailscaled (no root).
func TestVerifierAsksTheRealTailnet(t *testing.T) {
	r := newTailnetRig(t)
	r.pulled(settings.DefaultTailnetImage)
	r.apply(r.allowAssignment([]ingress.Route{r.route("open.example.test")}))
	keys := r.startHeadscale("box", "alice")
	a := r.realTailnetAssignment(keys[0])
	r.apply(a)
	box := r.tailnetIP(r.tailHolder(), "/run/sg/"+ingress.TailnetSocket)
	r.startPeer(keys[1])
	alice := r.tailnetIP(r.peerName(), "")

	i := slices.IndexFunc(a.Volumes, func(v model.VolumeSpec) bool { return v.Name == ingress.TailnetRunVolume })
	if i < 0 {
		t.Fatal("the pair has no run volume")
	}
	dir, err := volume.Dir(r.d.DataRoot, a.Volumes[i])
	if err != nil {
		t.Fatal(err)
	}
	from := netip.MustParseAddr("10.255.0.6")
	v := agent.NewVerifier(clock.Real, edgeAt(from))
	key := sha256.Sum256([]byte("the test's verifier key"))
	const route = "t.example.test"
	v.Update(&model.VerifyTable{Port: 853, Routes: map[string][]model.VerifyEntry{route: {{Tailnet: true}}},
		Peers: []string{ingress.TailnetName}, Proxies: []string{"10.255.0.2"}}, key[:])
	v.AskTailnet(r.d.DataRoot, dir)
	check := func(peer netip.Addr) int {
		req := httptest.NewRequest(http.MethodGet, ingress.VerifierPath, nil)
		req.RemoteAddr = netip.AddrPortFrom(from, 40000).String()
		for k, val := range map[string]string{"Sg-Route": route, "Sg-Via": "entry", "Sg-Client": peer.String(), "Sg-Peer": peer.String()} {
			req.Header.Set(k, val)
		}
		w := httptest.NewRecorder()
		v.ServeHTTP(w, req)
		return w.Code
	}
	testwait.For(t, "the device let in", func() bool { return check(alice) == http.StatusOK })
	if c := check(box); c != http.StatusForbidden {
		t.Errorf("the box's own device: %d", c)
	}
	if c := check(netip.MustParseAddr("100.64.9.9")); c != http.StatusForbidden {
		t.Errorf("an address no device has: %d", c)
	}
	// Elsewhere than the run volume, nothing is asked: nobody is let in.
	v.AskTailnet(r.d.DataRoot, dir+"-not")
	if c := check(alice); c != http.StatusForbidden {
		t.Errorf("with no socket: %d", c)
	}
}
