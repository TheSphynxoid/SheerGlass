package brand

import (
	"bytes"
	"flag"
	"image"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the generated brand files")

// files are the generated brand files, by path from the repository root.
func files(t *testing.T) map[string][]byte {
	t.Helper()
	icon, word, banner := Icon(), Wordmark(), Banner()
	png := func(a Art, scale int) []byte {
		b, err := a.PNG(scale)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return map[string][]byte{
		"internal/ui/assets/brand/icon.svg":     icon.SVG(1, ""),
		"internal/ui/assets/brand/icon-32.png":  png(icon, 2),
		"internal/ui/assets/brand/icon-180.png": png(icon, 12),
		"internal/ui/assets/brand/wordmark.svg": word.SVG(1, ""),
		"docs/brand/banner.svg":                 banner.SVG(8, "SheerGlass"),
	}
}

// TestBrandFiles keeps every brand file in the repository the one these
// grids draw. After changing a grid or the palette, run
// go test ./internal/brand/ -update and commit the files.
func TestBrandFiles(t *testing.T) {
	for rel, want := range files(t) {
		p := filepath.Join("..", "..", filepath.FromSlash(rel))
		if *update {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s: %v (run go test ./internal/brand/ -update)", rel, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is not what the grids draw: run go test ./internal/brand/ -update", rel)
		}
	}
}

// TestIconFitsTheGrid keeps the icon 16 by 16 on an opaque ground, and
// every drawing's pixels inside its bounds, so nothing is cut at tab size.
func TestIconFitsTheGrid(t *testing.T) {
	icon := Icon()
	if icon.W != 16 || icon.H != 16 || icon.Ground.A != 0xff {
		t.Fatalf("icon is %dx%d with ground alpha %d, want 16x16, opaque", icon.W, icon.H, icon.Ground.A)
	}
	for _, a := range []Art{icon, Wordmark(), Banner()} {
		for p := range a.Pixels {
			if !p.In(image.Rect(0, 0, a.W, a.H)) {
				t.Errorf("pixel %v outside %dx%d", p, a.W, a.H)
			}
		}
	}
}
