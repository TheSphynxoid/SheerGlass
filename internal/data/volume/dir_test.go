package volume

import (
	"path/filepath"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

func TestDir(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	vols := filepath.Join(root, "volumes")
	cases := []struct {
		v       model.VolumeSpec
		want    string
		wantErr bool
	}{
		{model.VolumeSpec{Name: "sg-galerie-photos", Path: "default/galerie/photos"}, filepath.Join(vols, "default", "galerie", "photos"), false},
		{model.VolumeSpec{Name: "sg-galerie-photos"}, filepath.Join(vols, "sg-galerie-photos"), false},
		{model.VolumeSpec{Name: "abs", Path: filepath.Join(vols, "default", "x", "y")}, filepath.Join(vols, "default", "x", "y"), false},
		{model.VolumeSpec{Name: "escape", Path: "../../etc"}, "", true},
		{model.VolumeSpec{Name: "outside", Path: filepath.Join(root, "elsewhere")}, "", true},
		{model.VolumeSpec{Name: "root", Path: "."}, "", true},
	}
	for _, c := range cases {
		got, err := Dir(root, c.v)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("Dir(%+v) = %q, %v; want %q, err=%v", c.v, got, err, c.want, c.wantErr)
		}
	}
}

// A volume's path is <organisation>/<data name>/<resource>, or a single name
// (a volume laid out before v0.16.0), and nothing else.
func TestVolumePathHasOneOfTwoShapes(t *testing.T) {
	for p, ok := range map[string]bool{
		"":             true, // the volume's name
		"shop-media":   true,
		"org/shop/res": true,
		"org/shop":     false,
		"org/a/b/c":    false,
		"..x":          false,
		"..o/a/r":      false,
		"o/..a/r":      false,
		"o/./a/r":      false,
		"o/a/../b/r":   false,
		".":            false,
	} {
		_, err := Dir(t.TempDir(), model.VolumeSpec{Name: "v", Path: p})
		if (err == nil) != ok {
			t.Errorf("path %q: %v, want ok %v", p, err, ok)
		}
	}
}

// No volume's directory lies inside another's, nor inside or around one a
// container on the node binds already (whatever app or run it is).
func TestNoVolumeInsideAnother(t *testing.T) {
	if err := Overlap(map[string]string{"a": "/v/volumes/o/x/r", "b": "/v/volumes/xy", "c": "/v/volumes/o/x/s"},
		[]string{"/v/volumes/o/x/r", "/v/volumes/p/q/r", "/srv/elsewhere"}); err != nil {
		t.Errorf("apart: %v", err)
	}
	if err := Overlap(map[string]string{"a": "/v/volumes/o", "b": "/v/volumes/o/x/r"}, nil); err == nil {
		t.Error("b inside a was not refused")
	}
	// A flat name equal to an organisation another container binds under.
	if err := Overlap(map[string]string{"legacy": "/v/volumes/o"}, []string{"/v/volumes/o/x/r"}); err == nil {
		t.Error("a flat name around a bound volume was not refused")
	}
	// A new volume under the flat volume a running container binds.
	if err := Overlap(map[string]string{"new": "/v/volumes/o/x/r"}, []string{"/v/volumes/o"}); err == nil {
		t.Error("a volume inside a bound one was not refused")
	}
}

// Of two volumes of which one lies inside the other, the one a container
// binds already is kept, and the other is refused; neither bound, both are.
func TestOverlapsRefusesTheVolumeNotInUse(t *testing.T) {
	dirs := map[string]string{"legacy": "/v/volumes/o", "crm": "/v/volumes/o/x/r", "apart": "/v/volumes/p/q/r"}
	got := Overlaps(dirs, []string{"/v/volumes/o/x/r"})
	if _, ok := got["legacy"]; !ok || len(got) != 1 {
		t.Errorf("bound crm: refused %v, want legacy alone", got)
	}
	got = Overlaps(dirs, nil)
	if _, ok := got["legacy"]; !ok || got["crm"] == nil || len(got) != 2 {
		t.Errorf("none bound: refused %v, want legacy and crm", got)
	}
	if got := Overlaps(map[string]string{"a": "/v/volumes/o/x/r"}, []string{"/v/volumes/o/x/r"}); len(got) != 0 {
		t.Errorf("a volume bound by its own container was refused: %v", got)
	}
}
