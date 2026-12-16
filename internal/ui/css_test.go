package ui

import (
	"image/color"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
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

// colourNames are CSS's named colours. transparent and currentColor are not
// among them: they carry no colour of their own.
const colourNames = `aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet
brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue
darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange
darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise
darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia
gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo
ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan
lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue
lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon
mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue
mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin
navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen
paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red
rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue
slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white
whitesmoke yellow yellowgreen`

var (
	colourLiteral = regexp.MustCompile(`(?i)#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(|\b(?:` +
		strings.Join(strings.Fields(colourNames), "|") + `)\b`)
	// cssReference is what may hold a colour's name without being one: a
	// custom property or a file.
	cssReference = regexp.MustCompile(`--[\w-]+|url\([^)]*\)`)
)

// colourIn is the first colour written out in a value, or "".
func colourIn(value string) string {
	return colourLiteral.FindString(cssReference.ReplaceAllString(value, ""))
}

func TestColourIn(t *testing.T) {
	for _, v := range []string{"#fff", "#0F0F0F", "RGB(0 0 0)", "rgba(0, 0, 0, 0.3)", "hsl(0 0% 0%)", "hwb(0 0% 0%)",
		"lab(0 0 0)", "oklch(0 0 0)", "color(srgb 0 0 0)", "white", "1px solid Orange", "color-mix(in srgb, white 6%, black)"} {
		if colourIn(v) == "" {
			t.Errorf("%q holds a colour that was not seen", v)
		}
	}
	for _, v := range []string{"transparent", "currentColor", "var(--color-ok)", "var(--red)", `url("/assets/white.svg")`,
		"color-mix(in srgb, var(--color-fg) 6%, transparent)", "nowrap"} {
		if m := colourIn(v); m != "" {
			t.Errorf("%q holds no colour, %q was seen", v, m)
		}
	}
}

// TestNoColourOutsideTokens keeps every colour of the UI a token, so that a
// theme is a set of values: a colour is written out only as a --color- token
// of the one @theme and of the light blocks.
func TestNoColourOutsideTokens(t *testing.T) {
	themes := 0
	for _, r := range cssRules(t) {
		if strings.HasPrefix(r.selector, "@theme") {
			if themes++; r.selector != "@theme static" || themes > 1 {
				t.Errorf("%s: keep every token in the one @theme static, which the theme tests read", r.selector)
			}
		}
		values := slices.Contains([]string{"@theme static", lightForced, lightSystem, lightPrint}, r.selector)
		for _, d := range r.decls {
			if m := colourIn(d[1]); m != "" && !(values && strings.HasPrefix(d[0], "--color-")) {
				t.Errorf("%s { %s: %s }: the colour %q is not a --color- token", r.selector, d[0], d[1], m)
			}
		}
	}
}

// arbitraryValue is a Tailwind class that writes its value out: bg-[#fff].
var arbitraryValue = regexp.MustCompile(`-\[[^\]\s]+\]`)

// TestNoColourInTemplates keeps the templates and app.js to the same tokens.
// With Tailwind's own palette switched off, a class such as bg-white makes
// no rule.
func TestNoColourInTemplates(t *testing.T) {
	if got := cssBlock(t, "@theme static")["--color-*"]; got != "initial" {
		t.Errorf("@theme static sets --color-* to %q, want initial: Tailwind's palette is on", got)
	}
	for _, f := range cssInputs(t) {
		if !strings.HasSuffix(f, ".templ") && !strings.HasSuffix(f, ".js") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range arbitraryValue.FindAllString(string(b), -1) {
			if m := colourIn(strings.ReplaceAll(c, "_", " ")); m != "" {
				t.Errorf("%s: the class value %s writes out the colour %q", f, c, m)
			}
		}
	}
}

// TestPanelsAreSolid keeps the page's glow from shining through a panel: the
// contrast of the text on it is measured on surface-1.
func TestPanelsAreSolid(t *testing.T) {
	found := false
	for _, r := range cssRules(t) {
		if r.selector != ".panel" {
			continue
		}
		for _, d := range r.decls {
			switch d[0] {
			case "background":
				found = true
				if d[1] != "var(--color-surface-1)" {
					t.Errorf(".panel's background is %s, want var(--color-surface-1)", d[1])
				}
			case "backdrop-filter", "opacity":
				t.Errorf(".panel sets %s", d[0])
			}
		}
	}
	if !found {
		t.Error(".panel has no background")
	}
}

var (
	templLink = regexp.MustCompile(`<a [^>]*>.*?</a>`)
	templTag  = regexp.MustCompile(`<[^>]*>`)
	templExpr = regexp.MustCompile(`\{[^}]*\}`)
	letter    = regexp.MustCompile(`\pL`)
)

// TestLinksInTextAreMarked keeps a link within a sentence the class that
// underlines it (TestBrowserLinksInText looks at the page): nobody has to
// tell it by its colour. It reads the templates, as many of the sentences
// show only in a rare state.
func TestLinksInTextAreMarked(t *testing.T) {
	found := 0
	for _, f := range cssInputs(t) {
		if !strings.HasSuffix(f, ".templ") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(b), "\n") {
			links := templLink.FindAllString(line, -1)
			rest := templExpr.ReplaceAllString(templTag.ReplaceAllString(templLink.ReplaceAllString(line, ""), ""), "")
			if links == nil || !letter.MatchString(rest) || strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, a := range links {
				found++
				if !strings.Contains(a, `class="text-link"`) {
					t.Errorf("%s:%d: a link in a sentence without the class text-link: %s", f, n+1, a)
				}
			}
		}
	}
	if found < 5 {
		t.Errorf("found %d links in sentences: the test looks at too little", found)
	}
}

// glassTokens are the translucent grounds a part of the page may have.
var glassTokens = regexp.MustCompile(`var\(--color-(?:glass[\w-]*|shade|bar|btn)\)`)

const reducedTransparency = "@media (prefers-reduced-transparency: reduce)"

// selectors are the parts of a rule's selector list.
func selectors(r cssRule) []string {
	parts := strings.Split(r.selector, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// TestReducedTransparencyCoversGlass keeps every part with glass in the
// block for people who asked for less transparency: a blur is off there, and
// a translucent ground has another.
func TestReducedTransparencyCoversGlass(t *testing.T) {
	glass, solid := map[[2]string]bool{}, map[[2]string]string{}
	for _, r := range cssRules(t) {
		reduced := slices.Contains(r.within, reducedTransparency)
		if !reduced && strings.Contains(strings.Join(r.within, " "), "@media") {
			continue
		}
		for _, d := range r.decls {
			prop := strings.TrimSuffix(d[0], "-color")
			if prop != "backdrop-filter" && prop != "background" {
				continue
			}
			for _, s := range selectors(r) {
				switch {
				case reduced:
					solid[[2]string{s, prop}] = d[1]
				case prop == "backdrop-filter" || glassTokens.MatchString(d[1]):
					glass[[2]string{s, prop}] = true
				}
			}
		}
	}
	if len(glass) == 0 {
		t.Fatal("no glass found: the test looks at nothing")
	}
	for g := range glass {
		got := solid[g]
		if got == "" || glassTokens.MatchString(got) || g[1] == "backdrop-filter" && got != "none" {
			t.Errorf("%s has glass (%s), and with reduced transparency %q", g[0], g[1], got)
		}
	}
}

// TestGlassOnlyOnTheFrame keeps blurred glass to what frames the page: the
// sidebar, the top bar and the ground behind a dialog.
func TestGlassOnlyOnTheFrame(t *testing.T) {
	for _, r := range cssRules(t) {
		for _, d := range r.decls {
			if d[0] != "backdrop-filter" || d[1] == "none" {
				continue
			}
			for _, s := range selectors(r) {
				if !slices.Contains([]string{".sidebar", ".topbar", ".modal::backdrop"}, s) {
					t.Errorf("%s sets backdrop-filter", s)
				}
			}
		}
	}
}

func TestReducedMotionStopsAll(t *testing.T) {
	for _, r := range cssRules(t) {
		if !slices.Equal(r.within, []string{"@media (prefers-reduced-motion: reduce)"}) ||
			!slices.Equal(selectors(r), []string{"*", "*::before", "*::after"}) {
			continue
		}
		for _, prop := range []string{"animation", "transition"} {
			if !slices.Contains(r.decls, [2]string{prop, "none !important"}) {
				t.Errorf("reduced motion does not set %s: none !important on everything: %v", prop, r.decls)
			}
		}
		return
	}
	t.Error("no rule stops all motion when the computer asks for less")
}

// TestFocusNeverRemoved keeps the focus visible: only the page's main part
// and a dialog, which take it by script, or a control whose wrapper shows it,
// may go without an outline.
func TestFocusNeverRemoved(t *testing.T) {
	var within []string
	for _, r := range cssRules(t) {
		for _, s := range selectors(r) {
			if w, _, ok := strings.Cut(s, ":focus-within"); ok {
				within = append(within, w)
			}
		}
	}
	for _, r := range cssRules(t) {
		for _, d := range r.decls {
			if d[0] != "outline" && d[0] != "outline-style" && d[0] != "outline-width" ||
				!slices.Contains([]string{"none", "0", "0px"}, strings.TrimSuffix(d[1], " !important")) {
				continue
			}
			for _, s := range selectors(r) {
				name, _, _ := strings.Cut(s, ":")
				if name == "dialog" || name == "main" || slices.ContainsFunc(within, func(w string) bool { return strings.HasPrefix(s, w+" ") }) {
					continue
				}
				t.Errorf("%s { %s: %s } removes the focus", s, d[0], d[1])
			}
		}
	}
	for _, f := range cssInputs(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(f, ".templ") && regexp.MustCompile(`\boutline-(?:none|hidden|0)\b`).Match(b) {
			t.Errorf("%s removes an outline by class", f)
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
	// A table row under the pointer: its text, and a badge's word on its own
	// colour at 8%.
	row := hovered(t, block)
	for _, fg := range []string{"fg", "muted", "dim", "accent", "ok", "warn", "err"} {
		c := hexColour(t, block, fg)
		if got := contrast(c, row); got < 4.5 {
			t.Errorf("%s on a hovered row: contrast %.2f, want at least 4.5", fg, got)
		}
		if fg != "accent" && fg != "ok" && fg != "warn" {
			continue
		}
		if got := contrast(c, mixed(c, row, 0.08)); got < 4.5 {
			t.Errorf("a %s badge on a hovered row: contrast %.2f, want at least 4.5", fg, got)
		}
	}
}

var rgbaToken = regexp.MustCompile(`^rgba\((\d+), (\d+), (\d+), ([\d.]+)\)$`)

// hovered is a panel's ground with the hover token over it.
func hovered(t *testing.T, block map[string]string) color.RGBA {
	t.Helper()
	m := rgbaToken.FindStringSubmatch(block["--color-hover"])
	if m == nil {
		t.Fatalf("--color-hover is %q, want rgba(r, g, b, a)", block["--color-hover"])
	}
	var v [4]float64
	for i := range v {
		v[i], _ = strconv.ParseFloat(m[i+1], 64)
	}
	return mixed(color.RGBA{uint8(v[0]), uint8(v[1]), uint8(v[2]), 0xff}, hexColour(t, block, "surface-1"), v[3])
}

// lightForced and lightSystem are the selectors of the light values: chosen,
// and taken from a computer set to light.
const (
	lightForced = `:root[data-theme="light"]`
	lightSystem = `:root:not([data-theme="dark"])`
	lightMedia  = "@media (prefers-color-scheme: light)"
	lightPrint  = `:root:not([data-theme="light"])`
)

// mixed is a over b at the given strength, as color-mix with transparent
// paints it.
func mixed(a, b color.RGBA, strength float64) color.RGBA {
	ch := func(x, y uint8) uint8 {
		return uint8(math.Round(float64(x)*strength + float64(y)*(1-strength)))
	}
	return color.RGBA{ch(a.R, b.R), ch(a.G, b.G), ch(a.B, b.B), 0xff}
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

func TestContrastLight(t *testing.T) {
	block := cssBlock(t, lightForced)
	wantContrast(t, block)
	for _, g := range []string{"primary", "primary-hover"} {
		if got := contrast(hexColour(t, block, "on-accent"), hexColour(t, block, g)); got < 4.5 {
			t.Errorf("on-accent on %s: contrast %.2f, want at least 4.5", g, got)
		}
	}
	// A disabled primary button still reads: its form may be at work.
	if got := contrast(hexColour(t, block, "on-primary-off"), hexColour(t, block, "primary-off")); got < 4.5 {
		t.Errorf("on-primary-off on primary-off: contrast %.2f, want at least 4.5", got)
	}
	// A badge's word stands on its own colour at 8%.
	ground := hexColour(t, block, "surface-2")
	for _, c := range []string{"accent", "ok", "warn"} {
		fg := hexColour(t, block, c)
		if got := contrast(fg, mixed(fg, ground, 0.08)); got < 4.5 {
			t.Errorf("%s on its own tint over surface-2: contrast %.2f, want at least 4.5", c, got)
		}
	}
}

// TestLightThemesAgree keeps the two copies of the light values the same
// (chosen, and taken from the computer), and complete: a colour left out
// would stay dark.
func TestLightThemesAgree(t *testing.T) {
	forced, system := cssBlock(t, lightForced), cssBlock(t, lightSystem)
	if !maps.Equal(forced, system) {
		for k := range forced {
			if forced[k] != system[k] {
				t.Errorf("%s is %q when chosen, %q from the computer", k, forced[k], system[k])
			}
		}
		for k := range system {
			if _, ok := forced[k]; !ok {
				t.Errorf("%s is set from the computer only", k)
			}
		}
	}
	for k := range cssBlock(t, "@theme static") {
		if strings.HasPrefix(k, "--color-") && k != "--color-*" && forced[k] == "" {
			t.Errorf("%s has no light value", k)
		}
	}
	if in := cssRuleOf(t, lightSystem).within; len(in) == 0 || in[len(in)-1] != lightMedia {
		t.Errorf("%s sits in %q, want it inside %s", lightSystem, in, lightMedia)
	}
	if in := cssRuleOf(t, lightForced).within; strings.Contains(strings.Join(in, " "), "@media") {
		t.Errorf("%s sits in %q: a chosen theme must not depend on the computer", lightForced, in)
	}
}

// TestPrintIsLight keeps the dark theme, chosen or the computer's, on the
// screen: printed without its backgrounds, its pale text could not be read.
func TestPrintIsLight(t *testing.T) {
	if forced, printed := cssBlock(t, lightForced), cssBlock(t, lightPrint); !maps.Equal(forced, printed) {
		t.Errorf("printed: %v\nwant the light theme: %v", printed, forced)
	}
	if in := cssRuleOf(t, lightPrint).within; len(in) == 0 || in[len(in)-1] != "@media print" {
		t.Errorf("%s sits in %q, want it inside @media print", lightPrint, in)
	}
}

// TestColorScheme keeps the browser's own parts (scrollbars, date pickers)
// in the theme of the page.
func TestColorScheme(t *testing.T) {
	want := map[string]string{":root": "dark", lightForced: "light", lightSystem: "light", lightPrint: "light"}
	for _, r := range cssRules(t) {
		for _, d := range r.decls {
			if d[0] != "color-scheme" {
				continue
			}
			if want[r.selector] != d[1] {
				t.Errorf("%s sets color-scheme %s, want %q", r.selector, d[1], want[r.selector])
			}
			delete(want, r.selector)
		}
	}
	for sel, v := range want {
		t.Errorf("%s does not set color-scheme: %s", sel, v)
	}
}

// TestWordmarkFollowsTheme keeps the name drawn for the ground it stands on.
func TestWordmarkFollowsTheme(t *testing.T) {
	for sel, want := range map[string]string{
		"@theme static": `url("/assets/brand/wordmark.svg")`,
		lightForced:     `url("/assets/brand/wordmark-light.svg")`,
	} {
		if got := cssBlock(t, sel)["--wordmark"]; got != want {
			t.Errorf("%s: --wordmark is %q, want %q", sel, got, want)
		}
	}
	for _, r := range cssRules(t) {
		if r.selector != ".brand-name" {
			continue
		}
		for _, d := range r.decls {
			if d[0] == "background" && strings.HasPrefix(d[1], "var(--wordmark)") {
				return
			}
		}
	}
	t.Error(".brand-name does not draw var(--wordmark)")
}
