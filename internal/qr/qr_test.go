package qr

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// The Reed-Solomon code against the worked example every QR tutorial uses:
// "HELLO WORLD", version 1, ten error correction codewords.
func TestRemainderKnownVector(t *testing.T) {
	data := []byte{32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17}
	want := []byte{196, 35, 39, 119, 235, 215, 231, 226, 93, 23}
	if got := remainder(data, 10); !bytes.Equal(got, want) {
		t.Errorf("remainder = %v, want %v", got, want)
	}
}

// The format information of level L for each mask, as the standard's table
// gives it, read back from the first copy in the matrix.
func TestFormatInfoKnownVectors(t *testing.T) {
	want := []string{"111011111000100", "111001011110011", "111110110101010", "111100010011101",
		"110011000101111", "110001100011000", "110110001000001", "110100101110110"}
	for mask, w := range want {
		s := newSymbol(21)
		s.format(mask)
		pos := [15][2]int{} // bit i: column, row
		for i := 0; i <= 5; i++ {
			pos[i] = [2]int{8, i}
		}
		pos[6], pos[7], pos[8] = [2]int{8, 7}, [2]int{8, 8}, [2]int{7, 8}
		for i := 9; i < 15; i++ {
			pos[i] = [2]int{14 - i, 8}
		}
		var got strings.Builder
		for i := 14; i >= 0; i-- {
			if s.dark[pos[i][1]][pos[i][0]] {
				got.WriteByte('1')
			} else {
				got.WriteByte('0')
			}
		}
		if got.String() != w {
			t.Errorf("mask %d: format bits %s, want %s", mask, got.String(), w)
		}
		// The second copy says the same.
		var second strings.Builder
		for i := 14; i >= 0; i-- {
			x, y := 8, 21-15+i
			if i < 8 {
				x, y = 21-1-i, 8
			}
			if s.dark[y][x] {
				second.WriteByte('1')
			} else {
				second.WriteByte('0')
			}
		}
		if second.String() != w {
			t.Errorf("mask %d: second copy %s, want %s", mask, second.String(), w)
		}
	}
}

// Version 7's version information, as the standard's table gives it.
func TestVersionInfoKnownVector(t *testing.T) {
	s := newSymbol(17 + 4*7)
	s.functions(7)
	var got strings.Builder
	for i := 17; i >= 0; i-- {
		if s.dark[i/3][s.size-11+i%3] {
			got.WriteByte('1')
		} else {
			got.WriteByte('0')
		}
	}
	if got.String() != "000111110010010100" {
		t.Errorf("version 7 bits = %s", got.String())
	}
}

// Every version leaves exactly as many free modules as it has codeword
// bits plus its remainder bits, so nothing is lost or overwritten.
func TestFreeModulesMatchCodewords(t *testing.T) {
	rem := []int{0, 7, 7, 7, 7, 7, 0, 0, 0, 0}
	for v := 1; v <= 10; v++ {
		s := newSymbol(17 + 4*v)
		s.functions(v)
		free := 0
		for _, row := range s.fn {
			for _, f := range row {
				if !f {
					free++
				}
			}
		}
		b := blocks[v-1]
		words := b.dataWords() + b.ec*(b.g1+b.g2)
		if free != words*8+rem[v-1] {
			t.Errorf("version %d: %d free modules, want %d", v, free, words*8+rem[v-1])
		}
	}
}

// decode reads text back out of a symbol: it undoes the mask named by the
// format bits, reads the zigzag, de-interleaves, checks every block's error
// correction and parses the byte-mode data.
func decode(t *testing.T, m [][]bool) string {
	t.Helper()
	size := len(m)
	v := (size - 17) / 4
	s := newSymbol(size)
	s.functions(v)
	// Format bits 14..10 hold level and mask, XORed with 0x5412.
	bits := 0
	pos := func(i int) (int, int) {
		switch {
		case i <= 5:
			return 8, i
		case i == 6:
			return 8, 7
		case i == 7:
			return 8, 8
		case i == 8:
			return 7, 8
		}
		return 14 - i, 8
	}
	for i := 0; i < 15; i++ {
		x, y := pos(i)
		if m[y][x] {
			bits |= 1 << i
		}
	}
	bits ^= 0x5412
	if bits>>13 != 1 {
		t.Fatalf("level bits %b, want 01 (L)", bits>>13)
	}
	mask := bits >> 10 & 7
	var all []byte
	var cur byte
	n := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if s.fn[y][x] {
					continue
				}
				bit := m[y][x] != maskBit(mask, y, x)
				cur <<= 1
				if bit {
					cur |= 1
				}
				if n++; n%8 == 0 {
					all = append(all, cur)
					cur = 0
				}
			}
		}
	}
	b := blocks[v-1]
	nb := b.g1 + b.g2
	sizes := make([]int, nb)
	for i := range sizes {
		sizes[i] = b.d1
		if i >= b.g1 {
			sizes[i] = b.d2
		}
	}
	datas := make([][]byte, nb)
	ecs := make([][]byte, nb)
	k := 0
	for i := 0; i < max(b.d1, b.d2); i++ {
		for j := range datas {
			if i < sizes[j] {
				datas[j] = append(datas[j], all[k])
				k++
			}
		}
	}
	for i := 0; i < b.ec; i++ {
		for j := range ecs {
			ecs[j] = append(ecs[j], all[k])
			k++
		}
	}
	var data []byte
	for j := range datas {
		if want := remainder(datas[j], b.ec); !bytes.Equal(want, ecs[j]) {
			t.Fatalf("block %d: error correction does not match its data", j)
		}
		data = append(data, datas[j]...)
	}
	var bs strings.Builder
	for _, d := range data {
		fmt.Fprintf(&bs, "%08b", d)
	}
	str := bs.String()
	if str[:4] != "0100" {
		t.Fatalf("mode bits %s, want 0100 (bytes)", str[:4])
	}
	cc, off := 8, 4
	if v >= 10 {
		cc = 16
	}
	var count int
	for _, c := range str[off : off+cc] {
		count = count<<1 | int(c-'0')
	}
	off += cc
	out := make([]byte, count)
	for i := range out {
		for _, c := range str[off : off+8] {
			out[i] = out[i]<<1 | byte(c-'0')
		}
		off += 8
	}
	return string(out)
}

// Text of every length round-trips through the symbol, which has the
// version the length needs.
func TestEncodeRoundTrip(t *testing.T) {
	seen := map[int]bool{}
	for n := 0; n <= MaxBytes; n++ {
		text := strings.Repeat("otpauth://totp/Sheer:dana?secret=ABC&", n/30+1)[:n]
		m, err := Encode(text)
		if err != nil {
			t.Fatalf("length %d: %v", n, err)
		}
		seen[len(m)] = true
		if got := decode(t, m); got != text {
			t.Fatalf("length %d: decoded %q", n, got)
		}
	}
	if len(seen) != 10 {
		t.Errorf("symbol sizes seen = %d, want one per version (10)", len(seen))
	}
}

func TestEncodeTooLong(t *testing.T) {
	if _, err := Encode(strings.Repeat("x", MaxBytes+1)); err == nil {
		t.Error("an over-long text was encoded")
	}
}

// The patterns every symbol carries: finders, timing, the dark module.
func TestStructure(t *testing.T) {
	m, err := Encode("hello")
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 21 {
		t.Fatalf("size %d, want 21 (version 1)", len(m))
	}
	finder := []string{"1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"}
	for _, o := range [][2]int{{0, 0}, {14, 0}, {0, 14}} {
		for dy, row := range finder {
			for dx, c := range row {
				if m[o[1]+dy][o[0]+dx] != (c == '1') {
					t.Fatalf("finder at %v: module (%d,%d) wrong", o, dx, dy)
				}
			}
		}
	}
	for i := 8; i < 13; i++ {
		if m[6][i] != (i%2 == 0) || m[i][6] != (i%2 == 0) {
			t.Errorf("timing module %d wrong", i)
		}
	}
	if !m[13][8] {
		t.Error("the dark module is light")
	}
}

// The SVG is self-contained: no script, style attribute, link or event
// handler, so the page's CSP lets it through, and it carries only modules.
func TestSVG(t *testing.T) {
	s, err := SVG("otpauth://totp/SheerGlass:dana?secret=JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"<script", "style=", "href", "onload", "onclick", "http://", "<image", "<foreignObject"} {
		if strings.Contains(strings.Replace(s, `xmlns="http://www.w3.org/2000/svg"`, "", 1), bad) {
			t.Errorf("the SVG contains %q", bad)
		}
	}
	if !strings.HasPrefix(s, "<svg ") || !strings.HasSuffix(s, "</svg>") || !strings.Contains(s, `role="img"`) {
		t.Errorf("not a self-contained svg: %.80s", s)
	}
	if strings.Contains(s, "JBSWY3DPEHPK3PXP") {
		t.Error("the SVG carries the text itself")
	}
}

// The terminal drawing reads back as the symbol (light modules are the
// blocks), inside a four-module border of blocks.
func TestTerminal(t *testing.T) {
	text := "otpauth://totp/SheerGlass:dana?secret=JBSWY3DPEHPK3PXP"
	s, err := Terminal(text)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Encode(text)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	n := len(m) + 2*termQuiet
	if termQuiet != 4 || len(lines) != (n+1)/2 {
		t.Fatalf("%d lines, want %d", len(lines), (n+1)/2)
	}
	got := make([][]bool, len(m))
	for y := range got {
		got[y] = make([]bool, len(m))
	}
	for ly, line := range lines {
		cells := []rune(line)
		if len(cells) != n {
			t.Fatalf("line %d has %d cells, want %d", ly, len(cells), n)
		}
		for x, c := range cells {
			for half, light := range [2]bool{c == '█' || c == '▀', c == '█' || c == '▄'} {
				y, xx := 2*ly+half, x
				inside := y >= termQuiet && y < termQuiet+len(m) && xx >= termQuiet && xx < termQuiet+len(m)
				switch {
				case y >= n:
					if light {
						t.Fatal("the row past the symbol is drawn")
					}
				case !inside:
					if !light {
						t.Fatalf("dark cell in the quiet zone at (%d,%d)", xx, y)
					}
				default:
					got[y-termQuiet][xx-termQuiet] = !light
				}
			}
		}
	}
	if d := decode(t, got); d != text {
		t.Errorf("decoded %q", d)
	}
}
