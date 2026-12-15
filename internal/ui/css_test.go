package ui

import (
	"image/color"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// cssRule is one block of input.css: its selector (or at-rule), the blocks
// it sits in from the outside in, and its own declarations in order.
type cssRule struct {
	selector string
	within   []string
	decls    [][2]string
}

var cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

// cssRules reads styles/input.css into its blocks. It knows what that file
// uses: nested blocks, comments and declarations, with no brace or
// semicolon inside a string.
func cssRules(t *testing.T) []cssRule {
	t.Helper()
	b, err := os.ReadFile("styles/input.css")
	if err != nil {
		t.Fatal(err)
	}
	var rules []cssRule
	var open []int // indexes into rules, the outermost first
	text := ""
	decl := func() {
		k, v, ok := strings.Cut(text, ":")
		if ok && len(open) > 0 {
			r := &rules[open[len(open)-1]]
			r.decls = append(r.decls, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
		}
		text = ""
	}
	for _, c := range cssComment.ReplaceAllString(string(b), "") {
		switch c {
		case '{':
			r := cssRule{selector: strings.Join(strings.Fields(text), " ")}
			for _, i := range open {
				r.within = append(r.within, rules[i].selector)
			}
			open = append(open, len(rules))
			rules = append(rules, r)
			text = ""
		case '}':
			decl()
			if len(open) == 0 {
				t.Fatal("input.css closes a block it did not open")
			}
			open = open[:len(open)-1]
		case ';':
			decl()
		default:
			text += string(c)
		}
	}
	if len(open) != 0 {
		t.Fatal("input.css leaves a block open")
	}
	return rules
}

// cssRuleOf is the one rule of input.css with the selector that sets a
// custom property.
func cssRuleOf(t *testing.T, selector string) cssRule {
	t.Helper()
	var found []cssRule
	for _, r := range cssRules(t) {
		if r.selector == selector && len(customProperties(r)) > 0 {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("input.css has %d rules %q that set custom properties, want 1", len(found), selector)
	}
	return found[0]
}

func customProperties(r cssRule) map[string]string {
	props := map[string]string{}
	for _, d := range r.decls {
		if strings.HasPrefix(d[0], "--") {
			props[d[0]] = d[1]
		}
	}
	return props
}

// cssBlock is the custom properties of one rule of input.css.
func cssBlock(t *testing.T, selector string) map[string]string {
	t.Helper()
	return customProperties(cssRuleOf(t, selector))
}

// hexColour reads a token that is an opaque "#rgb" or "#rrggbb".
func hexColour(t *testing.T, block map[string]string, token string) color.RGBA {
	t.Helper()
	h := strings.TrimPrefix(block["--color-"+token], "#")
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	n, err := strconv.ParseUint(h, 16, 32)
	if err != nil || len(h) != 6 {
		t.Fatalf("--color-%s is %q, want an opaque hex colour", token, block["--color-"+token])
	}
	return color.RGBA{uint8(n >> 16), uint8(n >> 8), uint8(n), 0xff}
}

// contrast is the WCAG 2 contrast ratio of two opaque colours.
func contrast(a, b color.RGBA) float64 {
	lum := func(c color.RGBA) float64 {
		ch := func(v uint8) float64 {
			s := float64(v) / 255
			if s <= 0.04045 {
				return s / 12.92
			}
			return math.Pow((s+0.055)/1.055, 2.4)
		}
		return 0.2126*ch(c.R) + 0.7152*ch(c.G) + 0.0722*ch(c.B)
	}
	la, lb := lum(a), lum(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestContrastMaths checks contrast against known ratios.
func TestContrastMaths(t *testing.T) {
	white, black := color.RGBA{255, 255, 255, 255}, color.RGBA{0, 0, 0, 255}
	if got := contrast(white, black); math.Abs(got-21) > 1e-9 {
		t.Errorf("contrast(white, black) = %v, want 21", got)
	}
	if got := contrast(color.RGBA{0x77, 0x77, 0x77, 255}, white); math.Abs(got-4.48) > 0.01 {
		t.Errorf("contrast(#777, white) = %v, want 4.48", got)
	}
}

var colourLiteral = regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\b(?:rgb|hsl)a?\(`)

// TestNoColourOutsideTokens keeps every colour of the UI a token, so that a
// theme is a set of values: a literal may stand only in @theme or in a rule
// that sets nothing but custom properties.
func TestNoColourOutsideTokens(t *testing.T) {
	for _, r := range cssRules(t) {
		if strings.HasPrefix(r.selector, "@theme") || len(customProperties(r)) == len(r.decls) {
			continue
		}
		for _, d := range r.decls {
			if m := colourLiteral.FindString(d[1]); m != "" {
				t.Errorf("%s { %s: %s }: the colour %q is not a token", r.selector, d[0], d[1], m)
			}
		}
	}
}

// grounds are the opaque colours text and controls sit on.
var grounds = []string{"bg", "surface-1", "surface-2"}

// wantContrast checks the pairs both themes must meet: 4.5 for text, 3 for
// a control's border.
func wantContrast(t *testing.T, block map[string]string) {
	t.Helper()
	check := func(fg, bg string, least float64) {
		if got := contrast(hexColour(t, block, fg), hexColour(t, block, bg)); got < least {
			t.Errorf("%s on %s: contrast %.2f, want at least %.1f", fg, bg, got, least)
		}
	}
	for _, g := range grounds {
		for _, fg := range []string{"fg", "muted", "dim", "accent", "ok", "warn", "err", "series-blue"} {
			check(fg, g, 4.5)
		}
		check("field", g, 3)
	}
	check("on-err", "err", 4.5)
}

func TestContrastDark(t *testing.T) {
	wantContrast(t, cssBlock(t, "@theme static"))
}

// TestPlaceholderReadable keeps a field's example text in the dim colour at
// full strength: the contrast tests above measure that colour, not a faded
// one.
func TestPlaceholderReadable(t *testing.T) {
	for _, r := range cssRules(t) {
		if r.selector != ".input::placeholder" {
			continue
		}
		got := map[string]string{}
		for _, d := range r.decls {
			got[d[0]] = d[1]
		}
		if got["color"] != "var(--color-dim)" || got["opacity"] != "1" {
			t.Errorf(".input::placeholder is %v, want color var(--color-dim) at opacity 1", got)
		}
		return
	}
	t.Error("input.css has no .input::placeholder")
}
