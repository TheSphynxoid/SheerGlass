package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// serveDNS fakes /v1/dns; it returns the "zone/id" of each delete.
func serveDNS(t *testing.T, h *harness, rows ...api.DNSRow) *[]string {
	deleted := new([]string)
	h.mux.HandleFunc("GET /v1/dns", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.DNSView{Records: rows, Routes: []api.RouteRow{{Host: "galerie.example.net", App: "galerie", InUse: true}},
			Warnings: []string{"zone other.org: could not list its DNS records: slow"}})
	})
	h.mux.HandleFunc("DELETE /v1/dns/{zone}/{id}", func(w http.ResponseWriter, r *http.Request) {
		*deleted = append(*deleted, r.PathValue("zone")+"/"+r.PathValue("id"))
		w.WriteHeader(http.StatusNoContent)
	})
	return deleted
}

var (
	rowUsed = api.DNSRow{Zone: "example.net", Host: "galerie.example.net", Type: "CNAME", Target: "t.cfargotunnel.com",
		Managed: true, App: "galerie", Deployment: "d-1", InUse: true, ID: "r1", ZoneID: "z1",
		Created: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Modified: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
	rowOld = api.DNSRow{Zone: "example.net", Host: "old.example.net", Type: "CNAME", Target: "t.cfargotunnel.com",
		Managed: true, App: "galerie", ID: "r2", ZoneID: "z1"}
	rowTXT = api.DNSRow{Zone: "example.net", Host: "old.example.net", Type: "TXT", Target: "v=x", ID: "r3", ZoneID: "z1"}
)

func TestDNSList(t *testing.T) {
	h := newHarness(t)
	serveDNS(t, h, rowUsed, rowOld, rowTXT)
	if code := h.run("dns", "list"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"galerie.example.net", "in use", "unused", "not managed", "old.example.net", "ROUTES", "warning: zone other.org"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	hdr := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	if want := []string{"ZONE", "HOST", "TYPE", "TARGET", "STATE", "APP", "DEPLOYMENT", "CREATED", "UPDATED"}; !slices.Equal(hdr, want) {
		t.Errorf("header = %v, want %v", hdr, want)
	}
	// Created comes before updated in the rows too: this record was created
	// on the 1st and updated on the 2nd.
	if i, j := strings.Index(out, "2026-12-01"), strings.Index(out, "2026-12-02"); i < 0 || j < i {
		t.Errorf("created/updated order in rows:\n%s", out)
	}
	h.stdout.Reset()
	if code := h.run("dns", "list", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	var v api.DNSView
	if err := json.Unmarshal(h.stdout.Bytes(), &v); err != nil || len(v.Records) != 3 {
		t.Errorf("json: %v, %+v", err, v)
	}
}

func TestDNSDelete(t *testing.T) {
	h := newHarness(t)
	deleted := serveDNS(t, h, rowUsed, rowOld, rowTXT)

	// No terminal, no --yes: what would go, and nothing changes.
	if code := h.run("dns", "delete", "old.example.net"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "old.example.net") || !strings.Contains(out, "--yes") || len(*deleted) != 0 {
		t.Errorf("deleted %v, out:\n%s", *deleted, out)
	}
	// A terminal: it asks.
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return true }
	h.cli.Stdin = strings.NewReader("n\n")
	if code := h.run("dns", "delete", "old.example.net"); code == 0 || len(*deleted) != 0 {
		t.Fatalf("answer no: exit %d, deleted %v", code, *deleted)
	}
	h.cli.Stdin = strings.NewReader("y\n")
	if code := h.run("dns", "delete", "old.example.net"); code != 0 || len(*deleted) != 1 || (*deleted)[0] != "z1/r2" {
		t.Fatalf("answer yes: exit %d, deleted %v: %s", code, *deleted, h.stderr)
	}
	stdinIsTerminal = func(io.Reader) bool { return false }
	if code := h.run("dns", "delete", "old.example.net", "--yes"); code != 0 || len(*deleted) != 2 {
		t.Fatalf("--yes: exit %d, deleted %v", code, *deleted)
	}
}

func TestDNSDeleteRefusals(t *testing.T) {
	h := newHarness(t)
	two := rowOld
	two.ID, two.Type = "r9", "A"
	deleted := serveDNS(t, h, rowUsed, rowOld, rowTXT, two)
	for _, c := range []struct {
		host, want string
	}{
		{"galerie.example.net", "in use by app galerie"},
		{"old.example.net", "r2"}, // several tagged records: they are listed
		{"nothing.example.net", "no record"},
		{"", ""},
	} {
		args := []string{"dns", "delete", "--yes"}
		if c.host != "" {
			args = append(args, c.host)
		}
		h.stderr.Reset()
		if code := h.run(args...); code == 0 || !strings.Contains(h.stderr.String(), c.want) {
			t.Errorf("%q: exit %d, stderr %q", c.host, code, h.stderr)
		}
	}
	if len(*deleted) != 0 {
		t.Errorf("deleted %v", *deleted)
	}
	// The untagged record alone is not deletable.
	h2 := newHarness(t)
	serveDNS(t, h2, rowTXT)
	if code := h2.run("dns", "delete", "old.example.net", "--yes"); code == 0 || !strings.Contains(h2.stderr.String(), "not managed") {
		t.Errorf("untagged: exit %d, stderr %q", code, h2.stderr)
	}
}

// The public entry's record is SheerGlass's own: listed as used by it, and
// its delete refused before any call, naming the setting to change.
func TestDNSPublicEntry(t *testing.T) {
	h := newHarness(t)
	pub := api.DNSRow{Zone: "example.net", Host: "sheerglass.example.net", Type: "CNAME", Target: "t.cfargotunnel.com",
		Managed: true, InUse: true, UsedBy: api.UsedByPublicEntry, ID: "rp", ZoneID: "z1"}
	deleted := serveDNS(t, h, pub)
	if code := h.run("dns", "list"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "SheerGlass (public entry)") {
		t.Errorf("the public entry is not named:\n%s", out)
	}
	if code := h.run("dns", "delete", "sheerglass.example.net", "--yes"); code == 0 || len(*deleted) != 0 {
		t.Fatalf("exit %d, deleted %v", code, *deleted)
	}
	if e := h.stderr.String(); !strings.Contains(e, "public entry") || !strings.Contains(e, "public.mode") || strings.Contains(e, "by app") {
		t.Errorf("stderr = %s", e)
	}
}
