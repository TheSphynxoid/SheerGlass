package names

import (
	"slices"
	"strings"
	"testing"
)

func TestObjectNames(t *testing.T) {
	if got := Object("k3f9q2", "galerie", "web"); got != "sg-k3f9q2-galerie-web" {
		t.Errorf("Object = %q", got)
	}
	if got := Run("k3f9q2", "galerie", "rn-ab12"); got != "sg-k3f9q2-galerie_run_ab12" {
		t.Errorf("Run = %q", got)
	}
	if got := Object("", "galerie", "web"); got != "sg-galerie-web" {
		t.Errorf("legacy Object = %q", got)
	}
	if got := Run("", "galerie", "rn-ab12"); got != "sg-galerie_run_ab12" {
		t.Errorf("legacy Run = %q", got)
	}
}

func TestTableReadsRecords(t *testing.T) {
	if _, err := NewTable("", "galerie", nil); err == nil {
		t.Error("NewTable with no prefix: want an error")
	}
	tb, err := NewTable("k3f9q2", "galerie", []Recorded{
		{Kind: Container, Ref: "web", Name: "sg-galerie-web"},
		{Kind: Volume, Ref: "media", Name: "sg-galerie-media", NextName: "sg-k3f9q2-galerie-media"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := tb.Name(Container, "web"); got != "sg-galerie-web" {
		t.Errorf("Name(web) = %q, want the recorded sg-galerie-web", got)
	}
	if got := tb.Prior(Container, "web"); got != "" {
		t.Errorf("Prior(web) = %q, want none", got)
	}
	if got := tb.Name(Container, "worker"); got != "sg-k3f9q2-galerie-worker" {
		t.Errorf("Name(worker) = %q", got)
	}
	// A volume and a container of one ref are two objects.
	if got := tb.Name(Volume, "web"); got != "sg-k3f9q2-galerie-web" {
		t.Errorf("Name(volume web) = %q", got)
	}
	if got, want := tb.Made(), []Recorded{
		{Kind: Container, Ref: "worker", Name: "sg-k3f9q2-galerie-worker"},
		{Kind: Volume, Ref: "web", Name: "sg-k3f9q2-galerie-web"},
	}; !slices.Equal(got, want) {
		t.Errorf("Made = %v, want %v", got, want)
	}
	if got := tb.Name(Volume, "media"); got != "sg-k3f9q2-galerie-media" {
		t.Errorf("Name(media) = %q, want its NextName", got)
	}
	if got := tb.Prior(Volume, "media"); got != "sg-galerie-media" {
		t.Errorf("Prior(media) = %q, want sg-galerie-media", got)
	}
	if got := tb.Run("rn-ab12"); got != "sg-k3f9q2-galerie_run_ab12" {
		t.Errorf("Run = %q", got)
	}
}

// An app that lost its names in a clash keeps the legacy form for every
// object, and makes nothing to record.
func TestLegacyTableNeverPrefixes(t *testing.T) {
	tb := NewLegacyTable("shop", nil)
	if got := tb.Name(Container, "web"); got != "sg-shop-web" {
		t.Errorf("Name(web) = %q, want sg-shop-web", got)
	}
	if got := tb.Name(Network, "default"); got != "sg-shop-default" {
		t.Errorf("Name(default) = %q", got)
	}
	if got := tb.Run("rn-ab12"); got != "sg-shop_run_ab12" {
		t.Errorf("Run = %q", got)
	}
	if m := tb.Made(); len(m) != 0 {
		t.Errorf("Made = %v, want none", m)
	}
}

// TestDataTableNamesAfterDataName: a new object of a data table is named
// after the app's data name; a recorded one keeps its record; the app's
// name, and its runs', stay the app's. A data name equal to the app's
// name names as NewTable does.
func TestDataTableNamesAfterDataName(t *testing.T) {
	rec := []Recorded{{Kind: Container, Ref: "db", Name: "sg-galerie-db"}}
	tb, err := NewDataTable("k3f9q2", "perline", "galerie", rec)
	if err != nil {
		t.Fatal(err)
	}
	if got := tb.Name(Container, "db"); got != "sg-galerie-db" {
		t.Errorf("recorded db = %q", got)
	}
	if got := tb.Name(Container, "cache"); got != "sg-k3f9q2-galerie-cache" {
		t.Errorf("new cache = %q", got)
	}
	if tb.App() != "perline" || tb.Run("rn-ab12") != "sg-k3f9q2-perline_run_ab12" {
		t.Errorf("app %q run %q", tb.App(), tb.Run("rn-ab12"))
	}
	same, err := NewDataTable("k3f9q2", "galerie", "galerie", nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := NewTable("k3f9q2", "galerie", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"web", "db"} {
		if a, b := same.Name(Volume, ref), plain.Name(Volume, ref); a != b {
			t.Errorf("%s: data table %q, table %q", ref, a, b)
		}
	}
	if _, err := NewDataTable("k3f9q2", "galerie", "", nil); err == nil {
		t.Error("an empty data name is accepted")
	}
}

// The tailnet pair's state volume is named for its control server: a new
// server is a new name, and only such a name reads as one.
func TestTailnetStateNames(t *testing.T) {
	a, b := TailnetState("0123456789abcdef"), TailnetState("fedcba9876543210")
	if a == b || a != "sg-tailnetstate-0123456789abcdef" {
		t.Errorf("TailnetState = %q, %q", a, b)
	}
	for name, want := range map[string]bool{
		a: true, b: true,
		"sg-tailnetstate": false, "sg-tailnetstate-0123": false, "sg-tailnetstate-0123456789ABCDEF": false,
		"sg-tailnetstate-0123456789abcdef0": false, "sg-tailnetrun": false, "sg-k3f9q2-shop-data": false,
		"sg-tailnetstate-../../x0123456789": false,
	} {
		if IsTailnetState(name) != want {
			t.Errorf("IsTailnetState(%q) = %v", name, !want)
		}
	}
}

// A database's read-only role is named after the app's data identity, so a
// rename or a move keeps it: a postgres name of lower-case letters, digits
// and underscores, at most 63 bytes, never the owner's (the data name).
func TestDBReaderName(t *testing.T) {
	got := DBReader("org-1", "galerie")
	if got != DBReader("org-1", "galerie") || got == DBReader("org-2", "galerie") || got == DBReader("org-1", "perline") {
		t.Errorf("DBReader is not one name per data identity: %q", got)
	}
	long := DBReader("org-1", "a-very-long-app-name-of-31-char")
	for _, n := range []string{got, long} {
		if len(n) > 63 || n == "galerie" || !strings.HasPrefix(n, "sg_read_") || strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			t.Errorf("DBReader = %q: not a plain postgres name of SheerGlass's", n)
		}
	}
	if !strings.HasPrefix(got, "sg_read_galerie_") {
		t.Errorf("DBReader = %q, want it to name the data", got)
	}
}
