package ingress

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// A route sends its domain to a port of the ingress host through the edge
// gateway, with its own list; without a gateway, or with a list that can't
// be built, it is closed, never open.
func TestHostRoutes(t *testing.T) {
	gate := []spec.AllowEntry{{IPs: []string{"203.0.113.0/24"}}}
	a := &spec.App{Name: "office",
		Services: map[string]spec.Service{"web": {Expose: &spec.Expose{Port: 8080, Domain: "web.example.test"}}},
		Routes: map[string]spec.HostRoute{
			"back":  {Domain: "Back.Example.Test", Port: 9100, Allow: gate},
			"admin": {Domain: "admin.example.test", Port: 9200},
		}}
	gw := netip.MustParseAddr("10.254.254.1")
	allow, err := NewAllow("back.example.test", gate)
	if err != nil {
		t.Fatal(err)
	}
	want := []Exposed{
		{HostRoute: "admin", Route: Route{Domain: "admin.example.test", Upstream: "10.254.254.1:9200"}},
		{HostRoute: "back", Route: Route{Domain: "back.example.test", Upstream: "10.254.254.1:9100", Allow: allow}},
	}
	if got := HostRoutes(a, gw); !reflect.DeepEqual(got, want) {
		t.Errorf("HostRoutes = %+v, want %+v", got, want)
	}
	// No gateway known: closed, dialling nothing.
	for _, e := range HostRoutes(a, netip.Addr{}) {
		if !e.Route.Closed || e.Route.Upstream != "" {
			t.Errorf("without a gateway: %+v", e)
		}
	}
	// A gateway that is no gateway (loopback, every address, link-local,
	// multicast) closes them too, as a port outside 1 to 65535 does.
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "::1"} {
		for _, e := range HostRoutes(a, netip.MustParseAddr(bad)) {
			if !e.Route.Closed || e.Route.Upstream != "" {
				t.Errorf("gateway %s: %+v", bad, e)
			}
		}
	}
	for _, p := range []int{0, 70000, -1} {
		got := HostRoutes(&spec.App{Routes: map[string]spec.HostRoute{"x": {Domain: "x.example.test", Port: p}}}, gw)
		if !got[0].Route.Closed || got[0].Route.Upstream != "" {
			t.Errorf("port %d: %+v", p, got[0])
		}
	}
	// A list that can't be built closes that route alone.
	a.Routes["back"] = spec.HostRoute{Domain: "back.example.test", Port: 9100, Allow: []spec.AllowEntry{{}}}
	got := HostRoutes(a, gw)
	if len(got) != 2 || got[0].Route.Closed || !got[1].Route.Closed || got[1].Route.Upstream != "" {
		t.Errorf("with a list that can't be built: %+v", got)
	}

	// A route's domain is an exposed domain; Exposures routes services alone.
	ds := ExposedDomains(a)
	if len(ds) != 3 || ds[0].HostRoute != "admin" || ds[1].HostRoute != "back" || ds[2].Service != "web" ||
		ds[0].Route.Upstream != "" || ds[1].Route.Domain != "back.example.test" {
		t.Errorf("ExposedDomains = %+v", ds)
	}
	ex, err := Exposures(&spec.App{Services: a.Services, Routes: map[string]spec.HostRoute{"admin": a.Routes["admin"]}}, func(sn string) string { return "c-" + sn })
	if err != nil || len(ex) != 1 || ex[0].Service != "web" {
		t.Errorf("Exposures = %+v, %v", ex, err)
	}
	// Each one's list, as the spec has it.
	if l := ds[2].List(a); l != nil {
		t.Errorf("web's list = %+v", l)
	}
	if l := ds[1].List(a); len(l) != 1 {
		t.Errorf("back's list = %+v", l)
	}
	// IPv6 gateway: the dial is bracketed.
	if got := HostRoutes(&spec.App{Routes: map[string]spec.HostRoute{"x": {Domain: "x.example.test", Port: 1}}}, netip.MustParseAddr("fd00::1")); got[0].Route.Upstream != "[fd00::1]:1" {
		t.Errorf("IPv6 upstream = %q", got[0].Route.Upstream)
	}
}
