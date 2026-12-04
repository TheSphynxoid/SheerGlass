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
