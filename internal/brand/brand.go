// Package brand draws the SheerGlass icon and wordmark: pixel art on a
// grid, in the UI's orange, with a one-pixel shadow down and right and a
// light pixel on each top-left corner (the "glass"). Every brand file in
// the repository is generated from the grids here (TestBrandFiles, with
// -update to rewrite them), so the favicon, the UI and the README never
// drift apart.
package brand

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"strings"
)

// The palette: the UI's accent, its darkest shade for the shadow, a light
// tint for the lit corners, white for the glint, and the UI's black.
var (
	Accent = color.RGBA{0xff, 0x8a, 0x3d, 0xff}
	Shadow = color.RGBA{0x4a, 0x21, 0x08, 0xff}
	Light  = color.RGBA{0xff, 0xc4, 0x9a, 0xff}
	Glint  = color.RGBA{0xff, 0xff, 0xff, 0xff}
	Black  = color.RGBA{0x00, 0x00, 0x00, 0xff}
	Edge   = color.RGBA{0x40, 0x40, 0x40, 0xff}
)

// onLight is the wordmark's palette on a light ground: the accent, lit
// corners and shadow of the UI's light theme, by the colour each replaces.
var onLight = map[color.RGBA]color.RGBA{
	Accent: {0xb9, 0x3c, 0x0a, 0xff},
	Light:  {0xe0, 0x64, 0x1f, 0xff},
	Shadow: {0xf3, 0xcd, 0xb8, 0xff},
}

// Art is a drawing on a grid: each pixel's colour, by position, over a
// ground colour (transparent when its alpha is zero).
type Art struct {
	W, H   int
	Ground color.RGBA
	Pixels map[image.Point]color.RGBA
}

// glyphs are the wordmark's letters, 7 rows from the cap line to the
// baseline; lowercase letters sit in the bottom 5 rows.
var glyphs = map[rune][]string{
	'S': {".####", "#....", "#....", ".###.", "....#", "....#", "####."},
	'G': {".####", "#....", "#....", "#.###", "#...#", "#...#", ".###."},
	'h': {"#....", "#....", "####.", "#...#", "#...#", "#...#", "#...#"},
	'e': {".....", ".....", ".###.", "#...#", "#####", "#....", ".####"},
	'r': {"....", "....", "#.##", "##..", "#...", "#...", "#..."},
	'l': {"##.", ".#.", ".#.", ".#.", ".#.", ".#.", "###"},
	'a': {".....", ".....", ".###.", "....#", ".####", "#...#", ".####"},
	's': {".....", ".....", ".####", "#....", ".###.", "....#", "####."},
}

// The icon's letters are two pixels thick, to hold at 16 pixels.
var (
	iconS = []string{".#####", "##....", "##....", ".####.", "....##", "....##", "#####."}
	iconG = []string{".#####", "##....", "##....", "##.###", "##..##", "##..##", ".#####"}
)

// Icon is the 16×16 icon: SG, shaded, with a glint on each letter, on
// black.
func Icon() Art {
	a := Art{W: 16, H: 16, Ground: Black, Pixels: map[image.Point]color.RGBA{}}
	ink := cells(iconS, 1, 4)
	for p := range cells(iconG, 9, 4) {
		ink[p] = true
	}
	shade(a, ink)
	a.Pixels[image.Pt(2, 4)] = Glint
	a.Pixels[image.Pt(10, 4)] = Glint
	return a
}

// Wordmark is "SheerGlass" in the pixel letters, shaded, on a transparent
// ground (one column and row larger than the letters, for the shadow).
func Wordmark() Art {
	ink := map[image.Point]bool{}
	x := 0
	for i, r := range "SheerGlass" {
		if i > 0 {
			x++
		}
		g := glyphs[r]
		for p := range cells(g, x, 0) {
			ink[p] = true
		}
		x += len(g[0])
	}
	a := Art{W: x + 1, H: 8, Pixels: map[image.Point]color.RGBA{}}
	shade(a, ink)
	return a
}

// WordmarkLight is the same wordmark for a light ground.
func WordmarkLight() Art {
	a := Wordmark()
	for p, c := range a.Pixels {
		a.Pixels[p] = onLight[c]
	}
	return a
}

// Banner is the README's banner: the icon, framed as a tile, and the
// wordmark side by side on black, with a margin.
func Banner() Art {
	icon, word := Icon(), Wordmark()
	const m, gap = 4, 5
	a := Art{W: m + icon.W + gap + word.W + m, H: m + icon.H + m, Ground: Black, Pixels: map[image.Point]color.RGBA{}}
	for i := -1; i <= icon.W; i++ {
		for _, p := range []image.Point{{i, -1}, {i, icon.H}, {-1, i}, {icon.W, i}} {
			a.Pixels[p.Add(image.Pt(m, m))] = Edge
		}
	}
	for p, c := range icon.Pixels {
		a.Pixels[p.Add(image.Pt(m, m))] = c
	}
	off := image.Pt(m+icon.W+gap, m+(icon.H-word.H)/2)
	for p, c := range word.Pixels {
		a.Pixels[p.Add(off)] = c
	}
	return a
}

// cells is the set of "#" positions of rows, moved by (ox, oy).
func cells(rows []string, ox, oy int) map[image.Point]bool {
	out := map[image.Point]bool{}
	for y, row := range rows {
		for x, c := range row {
			if c == '#' {
				out[image.Pt(ox+x, oy+y)] = true
			}
		}
	}
	return out
}

// shade paints ink into a: the shadow one pixel down and right wherever
// the ink does not cover it, the ink in the accent, and the light tint on
// each pixel with no ink above it or to its left.
func shade(a Art, ink map[image.Point]bool) {
	for p := range ink {
		if s := p.Add(image.Pt(1, 1)); !ink[s] {
			a.Pixels[s] = Shadow
		}
	}
	for p := range ink {
		c := Accent
		if !ink[p.Add(image.Pt(0, -1))] && !ink[p.Add(image.Pt(-1, 0))] {
			c = Light
		}
		a.Pixels[p] = c
	}
}

// SVG draws a as an SVG of the given size per pixel, one path per colour,
// with crisp edges. title, when set, names the image for screen readers.
func (a Art) SVG(scale int, title string) []byte {
	byColor := map[color.RGBA]*strings.Builder{}
	var order []color.RGBA
	for y := 0; y < a.H; y++ {
		for x := 0; x < a.W; x++ {
			c, ok := a.Pixels[image.Pt(x, y)]
			if !ok {
				continue
			}
			b := byColor[c]
			if b == nil {
				b = &strings.Builder{}
				byColor[c] = b
				order = append(order, c)
			}
			fmt.Fprintf(b, "M%d %dh1v1h-1z", x, y)
		}
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges"`, a.W*scale, a.H*scale, a.W, a.H)
	if title != "" {
		fmt.Fprintf(&out, ` role="img" aria-label="%s"><title>%s</title>`, title, title)
	} else {
		out.WriteString(` aria-hidden="true">`)
	}
	if g := a.Ground; g.A != 0 {
		fmt.Fprintf(&out, `<rect width="%d" height="%d" fill="#%02x%02x%02x"/>`, a.W, a.H, g.R, g.G, g.B)
	}
	for _, c := range order {
		fmt.Fprintf(&out, `<path fill="#%02x%02x%02x" d="%s"/>`, c.R, c.G, c.B, byColor[c].String())
	}
	out.WriteString("</svg>\n")
	return out.Bytes()
}

// PNG draws a as a PNG, each grid pixel scale pixels square; pixels with
// no colour are transparent.
func (a Art) PNG(scale int) ([]byte, error) {
	img := image.NewNRGBA(image.Rect(0, 0, a.W*scale, a.H*scale))
	if a.Ground.A != 0 {
		draw.Draw(img, img.Bounds(), image.NewUniform(a.Ground), image.Point{}, draw.Src)
	}
	for p, c := range a.Pixels {
		for dy := 0; dy < scale; dy++ {
			for dx := 0; dx < scale; dx++ {
				img.Set(p.X*scale+dx, p.Y*scale+dy, c)
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
