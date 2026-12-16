package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/TheSphynxoid/sheerglass/internal/brand"
)

func TestNumbers(t *testing.T) {
	for in, want := range map[string][4]uint16{
		"v0.19.0":                     {0, 19, 0, 0},
		"v1.2.3+4.gabc1234":           {1, 2, 3, 4},
		"v1.2.3+4.gabc1234.dirty":     {1, 2, 3, 4},
		"v1.2.3+70000.gabc1234.dirty": {1, 2, 3, 65535},
		"v0.0.0+gabc1234":             {0, 0, 0, 0}, // a checkout without tags
	} {
		if got, err := numbers(in); err != nil || got != want {
			t.Errorf("%s: %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "dev", "1.2.3", "v1.2", "v1.2.70000", "v1.2.3\x00"} {
		if got, err := numbers(bad); err == nil {
			t.Errorf("%q: %v", bad, got)
		}
	}
}

func TestSameInputSameFile(t *testing.T) {
	a, err := object("v0.19.0")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := object("v0.19.0")
	if !bytes.Equal(a, b) {
		t.Error("two runs differ")
	}
	c, _ := object("v0.19.1")
	if bytes.Equal(a, c) {
		t.Error("the version is not in it")
	}
}

// build links the resources into a small Windows program, as build.sh does
// with the CLI.
func build(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := object(version)
	if err != nil {
		t.Fatal(err)
	}
	write("go.mod", []byte("module example.net/x\n\ngo 1.26\n"))
	write("main.go", []byte("package main\n\nfunc main() {}\n"))
	write("rsrc_windows_amd64.syso", res)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", "x.exe", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return filepath.Join(dir, "x.exe")
}

// The linked program holds the icon and the version where Windows looks.
func TestLinkedResources(t *testing.T) {
	f, err := pe.Open(build(t, "v0.19.0"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := f.Section(".rsrc")
	dir := f.OptionalHeader.(*pe.OptionalHeader64).DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
	if s == nil || dir.VirtualAddress != s.VirtualAddress || dir.Size == 0 {
		t.Fatalf("no resources: %+v %+v", s, dir)
	}
	data, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	found := map[uint32][][]byte{} // by type
	var walk func(off, kind uint32, depth int)
	walk = func(off, kind uint32, depth int) {
		last := uint32(0)
		for i := range uint32(le.Uint16(data[off+14:])) {
			e := data[off+16+8*i:]
			id, to := le.Uint32(e), le.Uint32(e[4:])
			if i > 0 && id <= last {
				t.Errorf("ids not in order: %d after %d", id, last)
			}
			last = id
			if depth == 0 {
				kind = id
			}
			if to&(1<<31) != 0 {
				walk(to&^(1<<31), kind, depth+1)
				continue
			}
			at, size := le.Uint32(data[to:])-s.VirtualAddress, le.Uint32(data[to+4:])
			found[kind] = append(found[kind], data[at:at+size])
		}
	}
	walk(0, 0, 0)
	if len(found[rtVersion]) != 1 || len(found[rtGroupIcon]) != 1 || len(found[rtIcon]) != len(iconScales) {
		t.Fatalf("versions %d, icon groups %d, icons %d", len(found[rtVersion]), len(found[rtGroupIcon]), len(found[rtIcon]))
	}
	for _, text := range []string{"ProductName", "SheerGlass", "FileDescription", description, "ProductVersion", "0.19.0"} {
		var u []byte
		for _, c := range utf16.Encode([]rune(text + "\x00")) {
			u = le.AppendUint16(u, c)
		}
		if !bytes.Contains(found[rtVersion][0], u) {
			t.Errorf("the version resource lacks %q", text)
		}
	}
	// The largest icon is the brand's, pixel for pixel.
	want, err := brand.Icon().PNG(16)
	if err != nil {
		t.Fatal(err)
	}
	big := found[rtIcon][len(iconScales)-1]
	if !bytes.Equal(big, want) {
		t.Error("the 256 pixel icon is not the brand's")
	}
	if img, err := png.Decode(bytes.NewReader(big)); err != nil || img.Bounds().Dx() != 256 {
		t.Errorf("%v", err)
	}
}
