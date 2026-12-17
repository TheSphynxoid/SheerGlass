package brand

import (
	"bytes"
	"flag"
	"image"
	"image/color"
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
		"internal/ui/assets/brand/icon.svg":           icon.SVG(1, ""),
		"internal/ui/assets/brand/icon-32.png":        png(icon, 2),
		"internal/ui/assets/brand/icon-180.png":       png(icon, 12),
		"internal/ui/assets/brand/wordmark.svg":       word.SVG(1, ""),
		"internal/ui/assets/brand/wordmark-light.svg": WordmarkLight().SVG(1, ""),
		"docs/brand/banner.svg":                       banner.SVG(8, "SheerGlass"),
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
	for _, a := range []Art{icon, Wordmark(), WordmarkLight(), Banner()} {
		for p := range a.Pixels {
			if !p.In(image.Rect(0, 0, a.W, a.H)) {
				t.Errorf("pixel %v outside %dx%d", p, a.W, a.H)
			}
		}
	}
}

// TestWordmarkLight keeps the wordmark for a light ground the same drawing
// in other colours: ink dark enough to read on white.
func TestWordmarkLight(t *testing.T) {
	dark, light := Wordmark(), WordmarkLight()
	if light.W != dark.W || light.H != dark.H || light.Ground != dark.Ground || len(light.Pixels) != len(dark.Pixels) {
		t.Fatalf("the light wordmark is %dx%d with %d pixels, want %dx%d with %d",
			light.W, light.H, len(light.Pixels), dark.W, dark.H, len(dark.Pixels))
	}
	want := map[color.RGBA]color.RGBA{
		Accent: {0xb9, 0x3c, 0x0a, 0xff},
		Light:  {0xe0, 0x64, 0x1f, 0xff},
		Shadow: {0xf3, 0xcd, 0xb8, 0xff},
	}
	for p, c := range dark.Pixels {
		if light.Pixels[p] != want[c] {
			t.Errorf("pixel %v is %v, want %v for the dark wordmark's %v", p, light.Pixels[p], want[c], c)
		}
	}
}
