package ingress

import (
	"encoding/json"
	"testing"
)

// dialsOf is each domain's dialled upstreams in a Caddy config.
func dialsOf(t *testing.T, conf []byte) map[string][]string {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(conf, &cfg); err != nil {
		t.Fatal(err)
	}
	rs, _ := serverRoutes(cfg)
	out := map[string][]string{}
	for _, r := range rs {
		if d, dials, ok := proxyRoute(r); ok {
			out[d] = dials
		}
	}
	return out
}

// A held app keeps the routes it has live, its changed port and its
// dropped domain included; every other app's route is the new config's.
func TestKeepRoutesOfHeldApps(t *testing.T) {
	const edge = "10.0.10.0/24"
	live, err := CaddyConfig([]Route{
		{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:80"},
		{Domain: "old.example.net", Upstream: "sg-erin-shop-web:81"},
		{Domain: "crm.example.net", Upstream: "sg-acme-crm-web:80"},
	}, edge, false)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := CaddyConfig([]Route{
		{Domain: "shop.example.net", Upstream: "sg-erin-shop-web:8080"},
		{Domain: "new.example.net", Upstream: "sg-erin-shop-api:80"},
		{Domain: "crm.example.net", Upstream: "sg-acme-crm-web:9000"},
	}, edge, false)
	if err != nil {
		t.Fatal(err)
	}
	held := func(h string) bool { return h == "sg-erin-shop-web" || h == "sg-erin-shop-api" }
	got, err := KeepRoutes(conf, live, held)
	if err != nil {
		t.Fatal(err)
	}
	ds := dialsOf(t, got)
	want := map[string]string{
		"shop.example.net": "sg-erin-shop-web:80",  // kept: the held app's live route
		"old.example.net":  "sg-erin-shop-web:81",  // kept: dropped by the held deploy
		"new.example.net":  "sg-erin-shop-api:80",  // new, nothing live: as composed
		"crm.example.net":  "sg-acme-crm-web:9000", // another app's change: applied
	}
	if len(ds) != len(want) {
		t.Errorf("routes %v", ds)
	}
	for d, w := range want {
		if len(ds[d]) != 1 || ds[d][0] != w {
			t.Errorf("%s dials %v, want %s", d, ds[d], w)
		}
	}
	// Nothing held: the new config as it is.
	same, err := KeepRoutes(conf, live, func(string) bool { return false })
	if err != nil || string(same) != string(conf) {
		t.Errorf("with nothing held the config changed (%v)", err)
	}
}
