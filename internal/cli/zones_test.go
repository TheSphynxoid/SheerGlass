package cli

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func serveZones(h *harness, v api.ZonesView) {
	h.mux.HandleFunc("GET /v1/zones", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, v)
	})
}

func TestZonesList(t *testing.T) {
	h := newHarness(t)
	serveZones(h, api.ZonesView{
		Zones: []api.ZoneView{
			{ID: "0123456789abcdef0123456789abcdef", Name: "example.net", Status: "active", Managed: true},
			{ID: "fedcba9876543210fedcba9876543210", Name: "example.org", Status: "pending"},
			{ID: "00112233445566778899aabbccddeeff", Name: "gone.net", Managed: true, Unlisted: true},
		},
		Token: api.TokenCheck{Active: true},
	})
	if code := h.run("zones"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	hdr := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	if want := []string{"ZONE", "STATUS", "MANAGED", "ID"}; !slices.Equal(hdr, want) {
		t.Errorf("header = %v, want %v", hdr, want)
	}
	for _, w := range []string{"example.net", "active", "example.org", "pending",
		"gone.net", "not visible to the token", "0123456789abcdef0123456789abcdef", "token: active"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	// example.org is not managed; example.net is.
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		switch f[0] {
		case "example.net":
			if f[2] != "yes" {
				t.Errorf("example.net managed = %q, want yes", f[2])
			}
		case "example.org":
			if f[2] != "no" {
				t.Errorf("example.org managed = %q, want no", f[2])
			}
		}
	}

	h.stdout.Reset()
	if code := h.run("zones", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	var v api.ZonesView
	if err := json.Unmarshal(h.stdout.Bytes(), &v); err != nil || len(v.Zones) != 3 || !v.Token.Active {
		t.Errorf("json: %v, %+v", err, v)
	}
}

func TestZonesReportsMissingPermissions(t *testing.T) {
	h := newHarness(t)
	serveZones(h, api.ZonesView{Token: api.TokenCheck{Active: true, Missing: []string{"Zone:Read"}}})
	if code := h.run("zones"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"no zones", "Zone:Read"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestZonesRefusesArguments(t *testing.T) {
	h := newHarness(t)
	if code := h.run("zones", "extra"); code == 0 {
		t.Errorf("zones extra: exit 0, want a usage error")
	}
}
