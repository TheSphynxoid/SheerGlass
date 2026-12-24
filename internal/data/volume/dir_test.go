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

// No volume's directory lies inside another's.
func TestNoVolumeInsideAnother(t *testing.T) {
	if err := Nested(map[string]string{"a": "/v/volumes/x", "b": "/v/volumes/xy", "c": "/v/volumes/y"}); err != nil {
		t.Errorf("apart: %v", err)
	}
	if err := Nested(map[string]string{"a": "/v/volumes/x", "b": "/v/volumes/x/esc"}); err == nil {
		t.Error("b inside a was not refused")
	}
}
