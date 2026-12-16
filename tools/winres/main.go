// Command winres writes the Windows resources of sheerglass.exe: the icon of
// internal/brand, and the name, description and version that Windows shows in
// the file's properties. The result is an object file (.syso) that `go build`
// links into the program next to it; build.sh makes it, and deletes it again.
// The same version gives the same bytes. It is not shipped.
//
//	go run ./tools/winres -version v1.2.3 -out cmd/sheerglass/rsrc_windows_amd64.syso
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image/png"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/TheSphynxoid/sheerglass/internal/brand"
)

const description = "SheerGlass command line"

// Resource types, and the language of all of them (English, US).
const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	langEnUS    = 0x0409
)

// iconScales are the icon's sizes, as multiples of its 16 pixel grid.
var iconScales = []int{1, 2, 3, 4, 16}

func main() {
	version := flag.String("version", "", "the version, as scripts/version.sh prints it")
	out := flag.String("out", "", "the .syso file to write")
	flag.Parse()
	b, err := object(*version)
	if err == nil {
		err = os.WriteFile(*out, b, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
}

// resource is one resource: its type, its id and its bytes.
type resource struct {
	kind, id uint32
	data     []byte
}

// object is the object file with every resource, ordered by type and id.
func object(version string) ([]byte, error) {
	info, err := versionInfo(version)
	if err != nil {
		return nil, err
	}
	icons, group, err := icon()
	if err != nil {
		return nil, err
	}
	var rs []resource
	for i, b := range icons {
		rs = append(rs, resource{rtIcon, uint32(i + 1), b})
	}
	return coff(append(rs, resource{rtGroupIcon, 1, group}, resource{rtVersion, 1, info})), nil
}

var versionRe = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)(?:\+(?:(\d+)\.)?g[0-9a-z]+(?:\.dirty)?)?$`)

// numbers is version as Windows compares it: major, minor, patch, and the
// commits since that release (at most 65535).
func numbers(version string) (n [4]uint16, err error) {
	m := versionRe.FindStringSubmatch(version)
	if m == nil {
		return n, fmt.Errorf("version %q is not vMAJOR.MINOR.PATCH, with or without build metadata", version)
	}
	for i, s := range m[1:] {
		if s == "" {
			continue
		}
		v, err := strconv.ParseUint(s, 10, 16)
		if err != nil && i < 3 {
			return n, fmt.Errorf("version %q: %w", version, err)
		}
		n[i] = uint16(v) // the largest there is when out of range
	}
	return n, nil
}

// block is one node of a version resource: its length, the length of its
// value (in characters for text), whether that is text, its key, the value
// and what it holds, each on a multiple of 4 bytes.
func block(key string, text bool, value []byte, children ...[]byte) []byte {
	valueLen, kind := len(value), uint16(0)
	if text {
		valueLen, kind = len(value)/2, 1
	}
	b := binary.LittleEndian.AppendUint16(nil, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(valueLen))
	b = binary.LittleEndian.AppendUint16(b, kind)
	b = append(b, utf16z(key)...)
	if len(value) > 0 {
		b = append(pad(b, 4), value...)
	}
	for _, c := range children {
		b = append(pad(b, 4), c...)
	}
	binary.LittleEndian.PutUint16(b, uint16(len(b)))
	return b
}

// versionInfo is the VS_VERSIONINFO resource.
func versionInfo(version string) ([]byte, error) {
	n, err := numbers(version)
	if err != nil {
		return nil, err
	}
	ms, ls := uint32(n[0])<<16|uint32(n[1]), uint32(n[2])<<16|uint32(n[3])
	var fixed []byte
	for _, v := range []uint32{0xfeef04bd, 0x10000, ms, ls, ms, ls, 0x3f, 0, 0x40004 /* Windows NT */, 1 /* a program */, 0, 0, 0} {
		fixed = binary.LittleEndian.AppendUint32(fixed, v)
	}
	shown := strings.TrimPrefix(version, "v")
	var texts [][]byte
	for _, kv := range [][2]string{
		{"FileDescription", description},
		{"FileVersion", shown},
		{"InternalName", "sheerglass"},
		{"OriginalFilename", "sheerglass.exe"},
		{"ProductName", "SheerGlass"},
		{"ProductVersion", shown},
	} {
		texts = append(texts, block(kv[0], true, utf16z(kv[1])))
	}
	const unicode = 1200
	lang := binary.LittleEndian.AppendUint16(nil, langEnUS)
	lang = binary.LittleEndian.AppendUint16(lang, unicode)
	return block("VS_VERSION_INFO", false, fixed,
		block("StringFileInfo", true, nil, block("040904b0", true, nil, texts...)),
		block("VarFileInfo", true, nil, block("Translation", false, lang))), nil
}

// icon is the brand's icon in every size, and the directory that names them.
func icon() (images [][]byte, group []byte, err error) {
	group = binary.LittleEndian.AppendUint16(group, 0)
	group = binary.LittleEndian.AppendUint16(group, 1) // an icon
	group = binary.LittleEndian.AppendUint16(group, uint16(len(iconScales)))
	for i, scale := range iconScales {
		b, err := brand.Icon().PNG(scale)
		if err != nil {
			return nil, nil, err
		}
		side := 16 * scale
		if side < 256 { // as a bitmap: not every program reads a small PNG
			if b, err = bitmap(b); err != nil {
				return nil, nil, err
			}
		}
		images = append(images, b)
		group = append(group, byte(side), byte(side), 0, 0) // 256 is written as 0
		group = binary.LittleEndian.AppendUint16(group, 1)
		group = binary.LittleEndian.AppendUint16(group, 32)
		group = binary.LittleEndian.AppendUint32(group, uint32(len(b)))
		group = binary.LittleEndian.AppendUint16(group, uint16(i+1))
	}
	return images, group, nil
}

// bitmap is a PNG as an icon's bitmap: 32 bits a pixel from the bottom row
// up, then a mask of one bit a pixel, unused beside the alpha channel.
func bitmap(file []byte) ([]byte, error) {
	img, err := png.Decode(bytes.NewReader(file))
	if err != nil {
		return nil, err
	}
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	var b []byte
	for _, v := range []uint32{40, uint32(w), uint32(2 * h), 1 | 32<<16, 0, 0, 0, 0, 0, 0} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	for y := h - 1; y >= 0; y-- {
		for x := range w {
			// The icon has no half-transparent pixel, so this is exact.
			r, g, bl, a := img.At(x, y).RGBA()
			b = append(b, byte(bl>>8), byte(g>>8), byte(r>>8), byte(a>>8))
		}
	}
	return append(b, make([]byte, (w+31)/32*4*h)...), nil
}

// coff is an object file for x86-64 Windows with one section, .rsrc: the
// tree of directories (type, id, language), the entries that say where each
// resource is, and the resources. The linker adds the section's address to
// each of those places, as the relocations ask. No time is written.
func coff(rs []resource) []byte {
	const dirLen, entryLen, dataLen = 16, 8, 16
	le := binary.LittleEndian
	var kinds []uint32
	count := map[uint32]int{}
	for _, r := range rs {
		if count[r.kind] == 0 {
			kinds = append(kinds, r.kind)
		}
		count[r.kind]++
	}
	// Where each level begins: the root, a directory for each type, one for
	// each resource, and their entries.
	ids := dirLen + entryLen*len(kinds)
	langs := ids + dirLen*len(kinds) + entryLen*len(rs)
	entries := langs + (dirLen+entryLen)*len(rs)
	dir := func(b []byte, n int) []byte {
		b = append(b, make([]byte, dirLen-2)...)
		return le.AppendUint16(b, uint16(n))
	}
	const sub = 1 << 31 // the place is a directory's
	s := dir(nil, len(kinds))
	at := ids
	for _, k := range kinds {
		s = le.AppendUint32(le.AppendUint32(s, k), sub|uint32(at))
		at += dirLen + entryLen*count[k]
	}
	for i, r := range rs {
		if i == 0 || rs[i-1].kind != r.kind {
			s = dir(s, count[r.kind])
		}
		s = le.AppendUint32(le.AppendUint32(s, r.id), sub|uint32(langs+(dirLen+entryLen)*i))
	}
	for i := range rs {
		s = le.AppendUint32(le.AppendUint32(dir(s, 1), langEnUS), uint32(entries+dataLen*i))
	}
	at = entries + dataLen*len(rs)
	for _, r := range rs {
		for _, v := range []uint32{uint32(at), uint32(len(r.data)), 0, 0} {
			s = le.AppendUint32(s, v)
		}
		at += (len(r.data) + 7) / 8 * 8
	}
	for _, r := range rs {
		s = append(pad(s, 8), r.data...)
	}
	s = pad(s, 8)

	const header, sectionHeader, reloc = 20, 40, 10
	raw := header + sectionHeader
	b := le.AppendUint16(nil, 0x8664) // x86-64
	b = le.AppendUint16(b, 1)         // sections
	b = le.AppendUint32(b, 0)         // no time
	b = le.AppendUint32(b, uint32(raw+len(s)+reloc*len(rs)))
	b = le.AppendUint32(b, 1) // symbols
	b = le.AppendUint32(b, 0)
	b = append(b, ".rsrc\x00\x00\x00"...)
	for _, v := range []uint32{0, 0, uint32(len(s)), uint32(raw), uint32(raw + len(s)), 0} {
		b = le.AppendUint32(b, v)
	}
	b = le.AppendUint32(b, uint32(len(rs)))
	b = le.AppendUint32(b, 0x40000040) // data, read only
	b = append(b, s...)
	for i := range rs {
		b = le.AppendUint32(b, uint32(entries+dataLen*i))
		b = le.AppendUint32(b, 0) // the symbol
		b = le.AppendUint16(b, 3) // an address relative to the program's start
	}
	b = append(b, ".rsrc\x00\x00\x00"...)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint16(b, 1) // of section 1
	b = le.AppendUint16(b, 0)
	b = append(b, 3, 0)          // static
	return le.AppendUint32(b, 4) // no long names
}

func pad(b []byte, to int) []byte {
	for len(b)%to != 0 {
		b = append(b, 0)
	}
	return b
}

// utf16z is s in UTF-16 with its end.
func utf16z(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}
