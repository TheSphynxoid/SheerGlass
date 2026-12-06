// Package qr draws a QR code as an SVG, for the web UI's authenticator
// set-up: byte mode, error correction level L, versions 1 to 10 (up to 271
// bytes), and nothing else. It needs no dependency and no network, and the
// text it is given never leaves the server except as the picture.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// MaxBytes is the longest text Encode takes.
const MaxBytes = 271

// block is the error correction layout of one version at level L: ec
// codewords per block and the blocks, as (count, data codewords) groups.
type block struct {
	ec     int
	g1, d1 int
	g2, d2 int
}

// blocks[v-1] is version v's layout (ISO/IEC 18004 table 9, level L).
var blocks = [10]block{
	{7, 1, 19, 0, 0}, {10, 1, 34, 0, 0}, {15, 1, 55, 0, 0}, {20, 1, 80, 0, 0}, {26, 1, 108, 0, 0},
	{18, 2, 68, 0, 0}, {20, 2, 78, 0, 0}, {24, 2, 97, 0, 0}, {30, 2, 116, 0, 0}, {18, 2, 68, 2, 69},
}

// align[v-1] are version v's alignment pattern centres, per axis.
var align = [10][]int{
	nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50},
}

func (b block) dataWords() int { return b.g1*b.d1 + b.g2*b.d2 }

// GF(256) with the polynomial x^8+x^4+x^3+x^2+1.
var exp, log [256]int

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		exp[i], log[x] = x, i
		if x <<= 1; x >= 256 {
			x ^= 0x11D
		}
	}
}

func gfMul(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	return exp[(log[a]+log[b])%255]
}

// remainder is the n error correction codewords of data: its polynomial
// times x^n, modulo the generator (x-a^0)...(x-a^(n-1)).
func remainder(data []byte, n int) []byte {
	gen := make([]int, n)
	gen[n-1] = 1
	root := 1
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			gen[j] = gfMul(gen[j], root)
			if j+1 < n {
				gen[j] ^= gen[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	rem := make([]int, n)
	for _, d := range data {
		f := int(d) ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for j := range rem {
			rem[j] ^= gfMul(gen[j], f)
		}
	}
	out := make([]byte, n)
	for i, r := range rem {
		out[i] = byte(r)
	}
	return out
}

// codewords is text as the symbol's data codewords of version v, padded,
// with the error correction of each block, interleaved.
func codewords(text string, v int) []byte {
	b := blocks[v-1]
	var bits []bool
	put := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, val>>i&1 == 1)
		}
	}
	put(0b0100, 4)
	if v < 10 {
		put(len(text), 8)
	} else {
		put(len(text), 16)
	}
	for i := 0; i < len(text); i++ {
		put(int(text[i]), 8)
	}
	total := b.dataWords() * 8
	put(0, min(4, total-len(bits)))
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	data := make([]byte, 0, b.dataWords())
	for i := 0; i < len(bits); i += 8 {
		var w byte
		for _, bit := range bits[i : i+8] {
			w <<= 1
			if bit {
				w |= 1
			}
		}
		data = append(data, w)
	}
	for pad := byte(0xEC); len(data) < b.dataWords(); pad ^= 0xEC ^ 0x11 {
		data = append(data, pad)
	}
	var datas, ecs [][]byte
	for i, off := 0, 0; i < b.g1+b.g2; i++ {
		n := b.d1
		if i >= b.g1 {
			n = b.d2
		}
		datas = append(datas, data[off:off+n])
		ecs = append(ecs, remainder(data[off:off+n], b.ec))
		off += n
	}
	var out []byte
	for i := 0; i < max(b.d1, b.d2); i++ {
		for _, d := range datas {
			if i < len(d) {
				out = append(out, d[i])
			}
		}
	}
	for i := 0; i < b.ec; i++ {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

// symbol is a matrix under construction; fn marks the function modules.
type symbol struct {
	size int
	dark [][]bool
	fn   [][]bool
}

func newSymbol(size int) *symbol {
	s := &symbol{size: size}
	for i := 0; i < size; i++ {
		s.dark = append(s.dark, make([]bool, size))
		s.fn = append(s.fn, make([]bool, size))
	}
	return s
}

// set draws a function module at column x, row y; off the matrix is a no-op.
func (s *symbol) set(x, y int, dark bool) {
	if x >= 0 && x < s.size && y >= 0 && y < s.size {
		s.dark[y][x], s.fn[y][x] = dark, true
	}
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

// functions draws the finders with their separators, timing, alignment and
// version patterns, and reserves the format areas.
func (s *symbol) functions(v int) {
	for i := 0; i < s.size; i++ {
		s.set(6, i, i%2 == 0)
		s.set(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {s.size - 4, 3}, {3, s.size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				d := max(abs(dx), abs(dy))
				s.set(c[0]+dx, c[1]+dy, d != 2 && d != 4)
			}
		}
	}
	pos := align[v-1]
	for i, cy := range pos {
		for j, cx := range pos {
			if (i == 0 && j == 0) || (i == 0 && j == len(pos)-1) || (i == len(pos)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					s.set(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	s.format(0)
	if v >= 7 {
		rem := v
		for i := 0; i < 12; i++ {
			rem = rem<<1 ^ (rem>>11)*0x1F25
		}
		bits := v<<12 | rem
		for i := 0; i < 18; i++ {
			a, b := s.size-11+i%3, i/3
			s.set(a, b, bits>>i&1 == 1)
			s.set(b, a, bits>>i&1 == 1)
		}
	}
}

// format draws the format information of level L and mask, twice, and the
// always-dark module.
func (s *symbol) format(mask int) {
	data := 1<<3 | mask // level L is 01
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := 0; i <= 5; i++ {
		s.set(8, i, bit(i))
	}
	s.set(8, 7, bit(6))
	s.set(8, 8, bit(7))
	s.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		s.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		s.set(s.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		s.set(8, s.size-15+i, bit(i))
	}
	s.set(8, s.size-8, true)
}

// place writes data's bits into the free modules in the zigzag the
// standard fixes; the remainder bits stay light.
func (s *symbol) place(data []byte) {
	i := 0
	for right := s.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < s.size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = s.size - 1 - vert
				}
				if !s.fn[y][x] && i < len(data)*8 {
					s.dark[y][x] = data[i>>3]>>(7-i&7)&1 == 1
					i++
				}
			}
		}
	}
}

func maskBit(mask, i, j int) bool {
	switch mask {
	case 0:
		return (i+j)%2 == 0
	case 1:
		return i%2 == 0
	case 2:
		return j%3 == 0
	case 3:
		return (i+j)%3 == 0
	case 4:
		return (i/2+j/3)%2 == 0
	case 5:
		return i*j%2+i*j%3 == 0
	case 6:
		return (i*j%2+i*j%3)%2 == 0
	}
	return ((i+j)%2+i*j%3)%2 == 0
}

// masked is s with mask applied to its data modules and its format drawn.
func (s *symbol) masked(mask int) *symbol {
	m := newSymbol(s.size)
	for y := range s.dark {
		copy(m.dark[y], s.dark[y])
		copy(m.fn[y], s.fn[y])
		for x := range s.dark[y] {
			if !s.fn[y][x] && maskBit(mask, y, x) {
				m.dark[y][x] = !m.dark[y][x]
			}
		}
	}
	m.format(mask)
	return m
}

// penalty scores s by the standard's run, block and balance rules (not its
// finder-pattern rule, which only tunes the choice); lower is better.
func (s *symbol) penalty() int {
	score := 0
	line := func(at func(i int) bool) {
		run := 1
		for i := 1; i < s.size; i++ {
			if at(i) == at(i-1) {
				run++
				continue
			}
			if run >= 5 {
				score += 3 + run - 5
			}
			run = 1
		}
		if run >= 5 {
			score += 3 + run - 5
		}
	}
	dark := 0
	for y := 0; y < s.size; y++ {
		line(func(i int) bool { return s.dark[y][i] })
		line(func(i int) bool { return s.dark[i][y] })
		for x := 0; x < s.size; x++ {
			if s.dark[y][x] {
				dark++
			}
			if x+1 < s.size && y+1 < s.size && s.dark[y][x] == s.dark[y][x+1] && s.dark[y][x] == s.dark[y+1][x] && s.dark[y][x] == s.dark[y+1][x+1] {
				score += 3
			}
		}
	}
	total := s.size * s.size
	return score + ((abs(dark*20-total*10)+total-1)/total-1)*10
}

// Encode returns the symbol of text as rows of modules, true for dark: the
// smallest version that holds it, the mask with the lowest penalty. Text
// over MaxBytes is an error.
func Encode(text string) ([][]bool, error) {
	v := 0
	for i, b := range blocks {
		need := 4 + 8*len(text)
		if i+1 < 10 {
			need += 8
		} else {
			need += 16
		}
		if need <= b.dataWords()*8 {
			v = i + 1
			break
		}
	}
	if v == 0 {
		return nil, errors.New("qr: text too long")
	}
	s := newSymbol(17 + 4*v)
	s.functions(v)
	s.place(codewords(text, v))
	var best *symbol
	for mask := 0; mask < 8; mask++ {
		if m := s.masked(mask); best == nil || m.penalty() < best.penalty() {
			best = m
		}
	}
	return best.dark, nil
}

// SVG is the symbol of text as an SVG element: black modules on a white
// square with the four-module quiet zone, no script, no style attribute,
// no external reference.
func SVG(text string) (string, error) {
	m, err := Encode(text)
	if err != nil {
		return "", err
	}
	n := len(m) + 8
	var d strings.Builder
	for y, row := range m {
		for x, dark := range row {
			if dark {
				fmt.Fprintf(&d, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" class="qr" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges" role="img" aria-label="QR code of the authenticator URI"><rect width="%d" height="%d" fill="#fff"/><path d="%s" fill="#000"/></svg>`,
		n, n, n*5, n*5, n, n, d.String()), nil
}

// termQuiet is the quiet zone, in modules, of Terminal's drawing.
const termQuiet = 4

// Terminal draws the symbol of text for a terminal, as qrencode -t UTF8
// does: two modules per character row in the half blocks ▀ ▄ █ and space,
// with the light modules (and the four-module quiet zone) as blocks, so a
// dark terminal shows a dark code on a light border, which is what phones
// read. The symbol has an odd number of rows; the row past its end is left
// as the terminal's background.
func Terminal(text string) (string, error) {
	m, err := Encode(text)
	if err != nil {
		return "", err
	}
	n := len(m) + 2*termQuiet
	// light is a module that is drawn as a block; past the end it is not.
	light := func(x, y int) bool {
		if y >= n {
			return false
		}
		x, y = x-termQuiet, y-termQuiet
		return !(y >= 0 && y < len(m) && x >= 0 && x < len(m) && m[y][x])
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		for x := 0; x < n; x++ {
			switch top, bottom := light(x, y), light(x, y+1); {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}
