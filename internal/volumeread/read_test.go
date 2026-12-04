package volumeread

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// volume makes a volume directory holding files (slash path -> content;
// a path ending in "/" is a directory).
func volume(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// tarEntries reads a tar stream into name -> content ("<dir>" for a
// directory, "-> target" for a symlink).
func tarEntries(t *testing.T, b []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			out[h.Name] = "<dir>"
		case tar.TypeSymlink:
			out[h.Name] = "-> " + h.Linkname
		case tar.TypeReg:
			c, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			out[h.Name] = string(c)
		default:
			out[h.Name] = "<other>"
		}
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{"": ".", ".": ".", "a": "a", "a/b.txt": "a/b.txt"} {
		got, err := CleanPath(in)
		if err != nil || got != want {
			t.Errorf("CleanPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"..", "../x", "a/../../x", "a/..", "/etc/shadow", "/", "a//b", "./a", "a/", "a\x00b", `a\b`, `C:\x`, `C:x`, "../../etc/shadow"} {
		if got, err := CleanPath(bad); err == nil {
			t.Errorf("CleanPath(%q) = %q, want a refusal", bad, got)
		}
	}
}

// TestVolumeReadRefusesEscapes: `..` and absolute paths are refused before
// anything is opened (the symlink case is in read_linux_test.go).
func TestVolumeReadRefusesEscapes(t *testing.T) {
	outer := t.TempDir()
	if err := os.WriteFile(filepath.Join(outer, "secret"), []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	vol := filepath.Join(outer, "vol")
	if err := os.Mkdir(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(outer, "secret")
	for _, p := range []string{"../secret", "a/../../secret", "/etc/shadow", abs, filepath.ToSlash(abs)} {
		e, err := Open(vol, p)
		if err == nil {
			e.Close()
			t.Errorf("Open(%q) opened", p)
			continue
		}
		if strings.Contains(err.Error(), outer) && !strings.Contains(p, outer) {
			t.Errorf("Open(%q): %v names the host path", p, err)
		}
	}
}

func TestVolumeReadFileAndDir(t *testing.T) {
	vol := volume(t, map[string]string{"photos/a.jpg": "AAA", "photos/sub/b.jpg": "BB", "empty/": "", "top.txt": "top"})
	e, err := Open(vol, "photos/a.jpg")
	if err != nil {
		t.Fatal(err)
	}
	if e.Kind != KindFile || e.Size != 3 {
		t.Errorf("entry %+v", e)
	}
	b, _ := io.ReadAll(e.File)
	e.Close()
	if string(b) != "AAA" {
		t.Errorf("content %q", b)
	}

	e, err = Open(vol, "photos")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.Kind != KindTar || e.Dir != "photos" {
		t.Fatalf("entry %+v", e)
	}
	var buf bytes.Buffer
	if err := WriteTar(&buf, e.Root, e.Dir, 1<<20); err != nil {
		t.Fatal(err)
	}
	got := tarEntries(t, buf.Bytes())
	want := map[string]string{"a.jpg": "AAA", "sub/": "<dir>", "sub/b.jpg": "BB"}
	if len(got) != len(want) {
		t.Errorf("tar %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("tar[%q] = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}

	// The whole volume.
	whole, err := Open(vol, "")
	if err != nil {
		t.Fatal(err)
	}
	defer whole.Close()
	buf.Reset()
	if err := WriteTar(&buf, whole.Root, whole.Dir, 1<<20); err != nil {
		t.Fatal(err)
	}
	names := slices.Sorted(func(yield func(string) bool) {
		for k := range tarEntries(t, buf.Bytes()) {
			if !yield(k) {
				return
			}
		}
	})
	if !slices.Equal(names, []string{"empty/", "photos/", "photos/a.jpg", "photos/sub/", "photos/sub/b.jpg", "top.txt"}) {
		t.Errorf("whole volume: %v", names)
	}

	if _, err := Open(vol, "missing.txt"); err == nil || !strings.Contains(err.Error(), "missing.txt") {
		t.Errorf("missing: %v", err)
	}
}

// TestVolumeReadMax: a tar stream stops with an error once it would pass
// max bytes, and never writes more than max.
func TestVolumeReadMax(t *testing.T) {
	vol := volume(t, map[string]string{"big/a": strings.Repeat("x", 4000), "big/b": strings.Repeat("y", 4000)})
	e, err := Open(vol, "big")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	var buf bytes.Buffer
	err = WriteTar(&buf, e.Root, e.Dir, 5000)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("WriteTar over max: %v", err)
	}
	if buf.Len() > 5000 {
		t.Errorf("wrote %d bytes, max 5000", buf.Len())
	}
	buf.Reset()
	if err := WriteTar(&buf, e.Root, e.Dir, 1<<20); err != nil {
		t.Fatalf("under max: %v", err)
	}
}
