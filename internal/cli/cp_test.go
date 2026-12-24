package cli

import (
	"archive/tar"
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// serveCopy answers the copy route of galerie's media volume with kind and
// body, recording nothing more than the harness does.
func serveCopy(h *harness, kind string, body []byte) {
	h.mux.HandleFunc("GET /v1/apps/galerie/volumes/media/files", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(api.HeaderCopyKind, kind)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.Write(body)
	})
}

// tarOf builds a tar stream of hdrs, each regular file with its content.
type tarEntry struct {
	hdr  tar.Header
	body string
}

func tarOf(t *testing.T, es ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range es {
		h := e.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func file(name, body string, mode int64) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode}, body: body}
}

func dirEntry(name string, mode int64) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: mode}}
}

func symlink(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777}}
}

func TestCLICpFile(t *testing.T) {
	h := newHarness(t)
	serveCopy(h, api.CopyFile, []byte("photo-bytes"))
	dir := t.TempDir()
	dest := filepath.Join(dir, "out.jpg")
	if code := h.run("cp", "galerie:media/photos/a.jpg", dest); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if b, err := os.ReadFile(dest); err != nil || string(b) != "photo-bytes" {
		t.Errorf("file %q %v", b, err)
	}
	sent := h.sent()
	if len(sent) != 1 || sent[0] != "GET /v1/apps/galerie/volumes/media/files?max=2147483648&path=photos%2Fa.jpg" {
		t.Errorf("requests %v", sent)
	}
	// Into an existing directory: under the file's own name.
	if code := h.run("cp", "galerie:media/photos/a.jpg", dir); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "a.jpg")); err != nil || string(b) != "photo-bytes" {
		t.Errorf("file in dir %q %v", b, err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o644 {
			t.Errorf("mode %v", fi.Mode())
		}
	}
	// Bad sources are refused before any request.
	h.requests = nil
	for _, src := range []string{"galerie", "galerie:", ":media/a", "galerie:media/../../etc/shadow", "galerie:/etc/shadow", "galerie:media/a\x00b"} {
		if code := h.run("cp", src, filepath.Join(dir, "x")); code == 0 {
			t.Errorf("cp %q: exit 0", src)
		}
	}
	if len(h.sent()) != 0 {
		t.Errorf("requests for bad sources %v", h.sent())
	}
}

func TestCLICpRefusesOverwrite(t *testing.T) {
	h := newHarness(t)
	serveCopy(h, api.CopyFile, []byte("new"))
	dir := t.TempDir()
	dest := filepath.Join(dir, "a.jpg")
	if err := os.WriteFile(dest, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("cp", "galerie:media/a.jpg", dest); code == 0 {
		t.Error("overwrote a file")
	}
	if code := h.run("cp", "galerie:media/a.jpg", dir); code == 0 {
		t.Error("overwrote a file inside the directory")
	}
	if b, _ := os.ReadFile(dest); string(b) != "old" {
		t.Errorf("file now %q", b)
	}
	if !strings.Contains(h.stderr.String(), "exists") {
		t.Errorf("stderr %q", h.stderr)
	}

	// A tar never overwrites a file either.
	h2 := newHarness(t)
	serveCopy(h2, api.CopyTar, tarOf(t, file("a.jpg", "new", 0o644)))
	if code := h2.run("cp", "galerie:media/photos", dir); code == 0 {
		t.Error("tar overwrote a file")
	}
	if b, _ := os.ReadFile(dest); string(b) != "old" {
		t.Errorf("file now %q", b)
	}
}

func TestCLICpTarExtracts(t *testing.T) {
	h := newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t,
		dirEntry("sub/", 0o777),
		file("sub/run.sh", "#!/bin/sh", 0o4777),
		file("top.txt", "top", 0o666),
		file("implicit/dir/f.txt", "f", 0o600),
	))
	dest := filepath.Join(t.TempDir(), "out")
	if code := h.run("cp", "galerie:media/photos", dest); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for name, want := range map[string]string{"sub/run.sh": "#!/bin/sh", "top.txt": "top", "implicit/dir/f.txt": "f"} {
		if b, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name))); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{"sub": 0o755 | os.ModeDir, "sub/run.sh": 0o755, "top.txt": 0o644, "implicit/dir/f.txt": 0o644} {
			fi, err := os.Lstat(filepath.Join(dest, filepath.FromSlash(name)))
			if err != nil || fi.Mode()&(os.ModePerm|os.ModeDir|os.ModeSetuid) != want {
				t.Errorf("%s: mode %v %v, want %v", name, fi.Mode(), err, want)
			}
		}
	}
}

// symlinksWork reports whether this system lets the test create symlinks.
func symlinksWork(t *testing.T) bool {
	dir := t.TempDir()
	return os.Symlink("x", filepath.Join(dir, "probe")) == nil
}

func TestCLICpTarRefusesEscapingEntries(t *testing.T) {
	for _, c := range []struct {
		name  string
		entry tarEntry
	}{
		{"dot-dot", file("../evil.txt", "evil", 0o644)},
		{"dot-dot inside", file("a/../../evil.txt", "evil", 0o644)},
		{"dot-dot dir", dirEntry("../evil/", 0o755)},
		{"absolute", file("/tmp/evil.txt", "evil", 0o644)},
		{"absolute windows", file(`C:\evil.txt`, "evil", 0o644)},
		{"backslash dot-dot", file(`..\evil.txt`, "evil", 0o644)},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			serveCopy(h, api.CopyTar, tarOf(t, file("ok.txt", "ok", 0o644), c.entry))
			outer := t.TempDir()
			dest := filepath.Join(outer, "out")
			if code := h.run("cp", "galerie:media/photos", dest); code == 0 {
				t.Errorf("entry %q accepted", c.entry.hdr.Name)
			}
			if _, err := os.Stat(filepath.Join(outer, "evil.txt")); err == nil {
				t.Error("wrote outside the destination")
			}
			if _, err := os.Stat(filepath.Join(outer, "evil")); err == nil {
				t.Error("made a directory outside the destination")
			}
		})
	}

	// Symlinks whose target leaves the destination are skipped with a
	// warning, the rest extracted.
	h := newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t,
		symlink("etc", "/etc"),
		symlink("up", "../"),
		symlink("sneaky", "sub/../../x"),
		symlink("winabs", `C:\Windows`),
		file("ok.txt", "ok", 0o644),
	))
	dest := filepath.Join(t.TempDir(), "out")
	if code := h.run("cp", "galerie:media/photos", dest); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, n := range []string{"etc", "up", "sneaky", "winabs"} {
		if _, err := os.Lstat(filepath.Join(dest, n)); err == nil {
			t.Errorf("escaping symlink %s created", n)
		}
		if !strings.Contains(h.stderr.String(), n) {
			t.Errorf("no warning naming %s: %q", n, h.stderr)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "ok.txt")); string(b) != "ok" {
		t.Errorf("ok.txt %q", b)
	}
}

// An entry whose path goes through a symlink, one already in the
// destination or one the archive just made, is refused.
func TestCLICpTarRefusesEntriesThroughSymlinks(t *testing.T) {
	if !symlinksWork(t) {
		t.Skip("symlinks are not available here")
	}
	outer := t.TempDir()
	dest := filepath.Join(outer, "out")
	if err := os.MkdirAll(filepath.Join(dest, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outer, filepath.Join(dest, "pre")); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t, file("pre/evil.txt", "evil", 0o644)))
	if code := h.run("cp", "galerie:media/photos", dest); code == 0 {
		t.Error("wrote through an existing symlink")
	}
	if _, err := os.Stat(filepath.Join(outer, "evil.txt")); err == nil {
		t.Error("wrote outside the destination")
	}

	h = newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t, symlink("l", "sub"), file("l/x.txt", "x", 0o644)))
	if code := h.run("cp", "galerie:media/photos", dest); code == 0 {
		t.Error("wrote through a symlink the archive made")
	}
	if fi, err := os.Lstat(filepath.Join(dest, "l")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("inside symlink l: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "sub", "x.txt")); err == nil {
		t.Error("wrote through the symlink")
	}

	// A symlink whose target goes through an existing symlink is skipped.
	h = newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t, symlink("via", "pre/x")))
	if code := h.run("cp", "galerie:media/photos", dest); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if _, err := os.Lstat(filepath.Join(dest, "via")); err == nil {
		t.Error("symlink through a symlink created")
	}
}

func TestCLICpMax(t *testing.T) {
	h := newHarness(t)
	serveCopy(h, api.CopyFile, bytes.Repeat([]byte("x"), 100))
	dir := t.TempDir()
	dest := filepath.Join(dir, "big")
	if code := h.run("cp", "galerie:media/big", dest, "--max", "50"); code == 0 {
		t.Error("copied over --max")
	}
	if !strings.Contains(h.stderr.String(), "max") {
		t.Errorf("stderr %q", h.stderr)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("partial file left behind")
	}
	if sent := h.sent(); len(sent) != 1 || !strings.Contains(sent[0], "max=50&") {
		t.Errorf("requests %v", sent)
	}
	for _, bad := range []string{"3GiB", "0", "-1", "lots"} {
		h.requests = nil
		if code := h.run("cp", "galerie:media/big", filepath.Join(dir, "x"), "--max", bad); code == 0 {
			t.Errorf("--max %s accepted", bad)
		}
		if len(h.sent()) != 0 {
			t.Errorf("--max %s: requests %v", bad, h.sent())
		}
	}
	h.requests = nil
	if code := h.run("cp", "galerie:media/big", filepath.Join(dir, "ok"), "--max", "1KiB"); code != 0 {
		t.Errorf("--max 1KiB: exit %d: %s", code, h.stderr)
	}
	if sent := h.sent(); len(sent) != 1 || !strings.Contains(sent[0], "max=1024&") {
		t.Errorf("requests %v", sent)
	}

	// A tar over --max stops too.
	h2 := newHarness(t)
	serveCopy(h2, api.CopyTar, tarOf(t, file("a", strings.Repeat("y", 4000), 0o644)))
	if code := h2.run("cp", "galerie:media/photos", filepath.Join(dir, "tarout"), "--max", "1000"); code == 0 {
		t.Error("tar copied over --max")
	}
}

// A stream cut short is an error, and the partial file is removed.
func TestCLICpTruncatedStream(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/galerie/volumes/media/files", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(api.HeaderCopyKind, api.CopyFile)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	dest := filepath.Join(t.TempDir(), "f")
	if code := h.run("cp", "galerie:media/f", dest); code == 0 {
		t.Error("a cut stream succeeded")
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("partial file left behind")
	}
}

// The names in a copy are the volume's, not the CLI's: every name cp prints
// shows its control and escape characters as escapes, on one line.
func TestCLICpShowsNamesEscaped(t *testing.T) {
	odd := "x\x1b]52;c;ZXZpbA==\x07\x1b[2K\r\ncopied all\u009b"
	h := newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t,
		symlink(odd, "/etc"),
		symlink("link"+odd, "../x"+odd),
		tarEntry{hdr: tar.Header{Name: "fifo" + odd, Typeflag: tar.TypeFifo, Mode: 0o644}},
		file("ok.txt", "ok", 0o644),
	))
	dest := filepath.Join(t.TempDir(), "out")
	code := h.run("cp", "galerie:media/photos", dest)
	out := h.stdout.String() + h.stderr.String()
	if code != 0 {
		t.Fatalf("exit %d: %q", code, out)
	}
	if strings.ContainsAny(out, "\x1b\x07\r\u009b") {
		t.Errorf("cp printed a control character: %q", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "copied all") {
			t.Errorf("a name began a line of its own: %q", out)
		}
	}
	if n := strings.Count(h.stderr.String(), `\u001b]52`); n < 3 {
		t.Errorf("the names are not shown escaped (%d): %q", n, out)
	}

	// A name in an error is shown the same way.
	h = newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t, file("../"+odd, "evil", 0o644)))
	if code := h.run("cp", "galerie:media/photos", filepath.Join(t.TempDir(), "out")); code == 0 {
		t.Fatal("an entry with .. was accepted")
	}
	if out := h.stderr.String(); strings.ContainsAny(out, "\x1b\x07\r\u009b") || strings.Contains(out, "\ncopied all") {
		t.Errorf("the error printed the name raw: %q", out)
	}
}

// A name in an error from the system (a parent that is no directory) is
// shown on one line too.
func TestCLICpErrorNamesOnOneLine(t *testing.T) {
	odd := "d\r\ncopied all\x1b[2K"
	h := newHarness(t)
	serveCopy(h, api.CopyTar, tarOf(t, file(odd, "f", 0o644), file(odd+"/inner.txt", "x", 0o644)))
	if code := h.run("cp", "galerie:media/photos", filepath.Join(t.TempDir(), "out")); code == 0 {
		t.Skip("this system took the name as a directory")
	}
	if out := h.stderr.String(); strings.ContainsAny(out, "\x1b\r") || strings.Contains(out, "\ncopied all") {
		t.Errorf("the error printed the name raw: %q", out)
	}
}
