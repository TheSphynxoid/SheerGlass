package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// edgeEngine answers the inspect of one container and of sg-edge: c is the
// container's inspect, net sg-edge's; a nil one is not found. Every
// request is recorded.
type edgeEngine struct {
	c, net map[string]any
	paths  []string
}

func (e *edgeEngine) client(t *testing.T) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		e.paths = append(e.paths, r.Method+" "+p)
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		var body map[string]any
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
			return
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
			body = e.c
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			body = e.net
		default:
			t.Errorf("unexpected request %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if body == nil {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"No such object"}`))
			return
		}
		json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

const edgeNetID = "edgenet0123456789"

func edgeContainer(name string, labels map[string]string, running bool, nets map[string]any) map[string]any {
	return map[string]any{
		"Id": "c0ffee" + name, "Name": "/" + name, "Image": "sha256:img",
		"Config":          map[string]any{"Labels": labels},
		"State":           map[string]any{"Running": running, "Status": map[bool]string{true: "running", false: "exited"}[running]},
		"NetworkSettings": map[string]any{"Networks": nets},
	}
}

func edgeNet(labels map[string]string) map[string]any {
	return map[string]any{"Id": edgeNetID, "Name": "sg-edge", "Labels": labels,
		"IPAM": map[string]any{"Config": []any{map[string]any{"Subnet": "10.9.0.0/24", "Gateway": "10.9.0.1"}}}}
}

var managed = map[string]string{resolve.LabelManaged: "true"}

func onEdge(ip string) map[string]any {
	return map[string]any{"sg-edge": map[string]any{"NetworkID": edgeNetID, "IPAddress": ip}}
}

// A container's address on sg-edge is read only from a container that is
// SheerGlass's, running, named as asked, on the managed sg-edge; anything
// else is no address, and says the container is not there to ask.
// The verifier reads sg-edge's subnets: the managed network's, IPv4 and
// IPv6, and no other's.
func TestNetworkSubnetsOnlyManaged(t *testing.T) {
	ctx := context.Background()
	e := &edgeEngine{net: edgeNet(managed)}
	d := newDriver(e.client(t), t.TempDir())
	if s, err := d.NetworkSubnets(ctx, "sg-edge"); err != nil || !slices.Equal(s, []string{"10.9.0.0/24"}) {
		t.Fatalf("the managed sg-edge: %q, %v", s, err)
	}
	dual := edgeNet(managed)
	dual["IPAM"] = map[string]any{"Config": []any{
		map[string]any{"Subnet": "10.9.0.0/24", "Gateway": "10.9.0.1"},
		map[string]any{"Subnet": "fd00:9::/64", "Gateway": "fd00:9::1"},
	}}
	e = &edgeEngine{net: dual}
	if s, err := newDriver(e.client(t), t.TempDir()).NetworkSubnets(ctx, "sg-edge"); err != nil || !slices.Equal(s, []string{"10.9.0.0/24", "fd00:9::/64"}) {
		t.Errorf("a dual-stack sg-edge: %q, %v", s, err)
	}
	for _, p := range e.paths {
		if !strings.HasPrefix(p, "GET ") && p != "HEAD /_ping" {
			t.Errorf("NetworkSubnet sent %s", p)
		}
	}
	other := edgeNet(managed)
	other["Name"] = "sg-edge-x"
	for what, n := range map[string]map[string]any{
		"an unmanaged sg-edge":      edgeNet(map[string]string{}),
		"no sg-edge":                nil,
		"a network of another name": other,
	} {
		e := &edgeEngine{net: n}
		d := newDriver(e.client(t), t.TempDir())
		if s, err := d.NetworkSubnets(ctx, "sg-edge"); err != nil || len(s) != 0 {
			t.Errorf("%s: %q, %v", what, s, err)
		}
	}
}

func TestEdgeAddressOnlyManaged(t *testing.T) {
	ctx := context.Background()
	good := func() *edgeEngine {
		return &edgeEngine{c: edgeContainer("sg-caddy", managed, true, onEdge("10.9.0.3")), net: edgeNet(managed)}
	}
	e := good()
	d := newDriver(e.client(t), t.TempDir())
	a, err := d.EdgeAddress(ctx, "sg-caddy")
	if err != nil || a.String() != "10.9.0.3" {
		t.Fatalf("a managed sg-caddy: %v, %v", a, err)
	}
	for _, p := range e.paths {
		if !strings.HasPrefix(p, "GET ") && p != "HEAD /_ping" {
			t.Errorf("EdgeAddress sent %s", p)
		}
	}
	for what, f := range map[string]func(e *edgeEngine){
		"an unlabelled container of that name": func(e *edgeEngine) { e.c = edgeContainer("sg-caddy", map[string]string{}, true, onEdge("10.9.0.3")) },
		"one labelled managed=false": func(e *edgeEngine) {
			e.c = edgeContainer("sg-caddy", map[string]string{resolve.LabelManaged: "false"}, true, onEdge("10.9.0.3"))
		},
		"one of another name":     func(e *edgeEngine) { e.c = edgeContainer("sg-caddy-x", managed, true, onEdge("10.9.0.3")) },
		"one that is not running": func(e *edgeEngine) { e.c = edgeContainer("sg-caddy", managed, false, onEdge("10.9.0.3")) },
		"one not on sg-edge":      func(e *edgeEngine) { e.c = edgeContainer("sg-caddy", managed, true, map[string]any{}) },
		"one on another network called sg-edge": func(e *edgeEngine) {
			e.c = edgeContainer("sg-caddy", managed, true, map[string]any{"sg-edge": map[string]any{"NetworkID": "other", "IPAddress": "10.9.0.3"}})
		},
		"one with no address there": func(e *edgeEngine) { e.c = edgeContainer("sg-caddy", managed, true, onEdge("")) },
		"an IPv6 address there":     func(e *edgeEngine) { e.c = edgeContainer("sg-caddy", managed, true, onEdge("fd00::3")) },
		"no such container":         func(e *edgeEngine) { e.c = nil },
		"an unmanaged sg-edge":      func(e *edgeEngine) { e.net = edgeNet(map[string]string{}) },
		"no sg-edge":                func(e *edgeEngine) { e.net = nil },
	} {
		e := good()
		f(e)
		d := newDriver(e.client(t), t.TempDir())
		a, err := d.EdgeAddress(ctx, "sg-caddy")
		if err == nil || a.IsValid() {
			t.Errorf("%s: %v, %v", what, a, err)
			continue
		}
		if !errors.Is(err, runtime.ErrNoContainer) {
			t.Errorf("%s: %v, want it to say the container is not there", what, err)
		}
	}
	// A name the driver's Selector does not take is not read either.
	e = good()
	d = newDriver(e.client(t), t.TempDir())
	d.Selector = map[string]string{"sheerglass.test": "mine"}
	if a, err := d.EdgeAddress(ctx, "sg-caddy"); err == nil || a.IsValid() {
		t.Errorf("outside the Selector: %v, %v", a, err)
	}
}

// What the engine says when it fails is not carried: the error is the
// driver's own, and is not ErrNoContainer (the verifier keeps the address
// it had).
func TestEdgeAddressCarriesNoEngineText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		if strings.HasSuffix(r.URL.Path, "/_ping") {
			w.Write([]byte("OK"))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"message":"engine-text-marker"}`))
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	d := newDriver(cli, t.TempDir())
	_, err = d.EdgeAddress(context.Background(), "sg-caddy")
	if err == nil || strings.Contains(err.Error(), "engine-text-marker") || errors.Is(err, runtime.ErrNoContainer) {
		t.Errorf("EdgeAddress on a failing engine: %v", err)
	}
}
