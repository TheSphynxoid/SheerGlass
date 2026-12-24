package atrest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	testLabel = "2026-12-15T10-00-00Z/state.db"
	// What the format says: 64 KiB of text in each chunk, 16 bytes more on
	// disk, after a header of 75 bytes.
	plainChunk  = 64 << 10
	sealedChunk = plainChunk + 16
	headerBytes = 75
)

// testText is n bytes in which no two chunks are alike.
func testText(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i ^ i>>8 ^ i>>16*7)
	}
	return b
}

func encryptFile(t *testing.T, plain, master []byte, label string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := EncryptFile(&buf, bytes.NewReader(plain), master, label); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func otherMaster() []byte {
	m := testSecret()
	m[0] ^= 1
	return m
}

func TestFileRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, plainChunk - 1, plainChunk, plainChunk + 1, 2 * plainChunk, 3*plainChunk + 5} {
		plain := testText(n)
		enc := encryptFile(t, plain, testSecret(), testLabel)
		if want := headerBytes + n + 16*max(1, (n+plainChunk-1)/plainChunk); len(enc) != want {
			t.Errorf("%d bytes take %d encrypted, want %d", n, len(enc), want)
		}
		if n >= 16 && bytes.Contains(enc, plain[:16]) {
			t.Errorf("%d bytes: the text is in the encrypted file", n)
		}
		for what, r := range map[string]io.Reader{
			"whole": bytes.NewReader(enc), "in halves": iotest.HalfReader(bytes.NewReader(enc)),
			"the end with the last bytes": iotest.DataErrReader(bytes.NewReader(enc)),
		} {
			var out bytes.Buffer
			if err := DecryptFile(&out, r, testSecret(), testLabel); err != nil {
				t.Fatalf("%d bytes, %s: %v", n, what, err)
			}
			if !bytes.Equal(out.Bytes(), plain) {
				t.Errorf("%d bytes, %s: came back different", n, what)
			}
		}
	}
	if bytes.Equal(encryptFile(t, nil, testSecret(), testLabel)[headerBytes:], encryptFile(t, nil, testSecret(), testLabel)[headerBytes:]) {
		t.Error("two files share a key")
	}
}

// fileRefused checks that enc doesn't decrypt, and that nothing but whole,
// true chunks from the start of plain was written before the error.
func fileRefused(t *testing.T, what string, enc, plain, master []byte, label string) {
	t.Helper()
	var out bytes.Buffer
	err := DecryptFile(&out, bytes.NewReader(enc), master, label)
	if !errors.Is(err, ErrCannotOpen) {
		t.Errorf("%s: error %v, want ErrCannotOpen", what, err)
	}
	if !bytes.HasPrefix(plain, out.Bytes()) || out.Len()%plainChunk != 0 {
		t.Errorf("%s: %d unchecked bytes were written", what, out.Len())
	}
}

func TestFileTruncatedReorderedOrSwapped(t *testing.T) {
	m := testSecret()
	plain := testText(3*plainChunk + 100)
	enc := encryptFile(t, plain, m, testLabel)
	head := enc[:headerBytes]
	chunk := func(i int) []byte {
		rest := enc[headerBytes+i*sealedChunk:]
		return rest[:min(len(rest), sealedChunk)]
	}
	c0, c1, c2, last := chunk(0), chunk(1), chunk(2), chunk(3)
	if len(last) != 100+16 {
		t.Fatalf("the last chunk has %d bytes", len(last))
	}
	other := encryptFile(t, plain, m, testLabel) // same text, same label, another file

	for what, b := range map[string][]byte{
		"the last chunk cut":              slices.Concat(head, c0, c1, c2),
		"two chunks cut":                  slices.Concat(head, c0, c1),
		"every chunk cut":                 head,
		"a byte cut":                      enc[:len(enc)-1],
		"the first chunk cut":             slices.Concat(head, c1, c2, last),
		"a middle chunk cut":              slices.Concat(head, c0, c2, last),
		"the last chunk alone":            slices.Concat(head, last),
		"two chunks swapped":              slices.Concat(head, c1, c0, c2, last),
		"a chunk twice":                   slices.Concat(head, c0, c0, c1, c2, last),
		"the last chunk twice":            slices.Concat(enc, last),
		"a byte added":                    append(bytes.Clone(enc), 0),
		"two files joined":                slices.Concat(enc, other),
		"a chunk of another file":         slices.Concat(head, other[headerBytes:headerBytes+sealedChunk], c1, c2, last),
		"the header of another file":      slices.Concat(other[:headerBytes], enc[headerBytes:]),
		"empty":                           nil,
		"a cut header":                    head[:headerBytes-1],
		"not an encrypted file":           []byte(strings.Repeat("SQLite format 3\x00", 100)),
		"a sealed value, without a magic": enc[4:],
	} {
		fileRefused(t, what, b, plain, m, testLabel)
	}

	// The header is checked byte for byte, and each chunk at its start,
	// middle and tag.
	var at []int
	for i := range headerBytes {
		at = append(at, i)
	}
	for i := range 4 {
		start := headerBytes + i*sealedChunk
		at = append(at, start, start+len(chunk(i))/2, start+len(chunk(i))-1)
	}
	for _, i := range at {
		b := bytes.Clone(enc)
		b[i] ^= 1
		fileRefused(t, fmt.Sprintf("a bit of byte %d flipped", i), b, plain, m, testLabel)
	}

	fileRefused(t, "another label", enc, plain, m, "2026-12-16T10-00-00Z/state.db")
	fileRefused(t, "another file name", enc, plain, m, "2026-12-15T10-00-00Z/master.key")
	fileRefused(t, "no label", enc, plain, m, "")
	fileRefused(t, "another master key", enc, plain, otherMaster(), testLabel)

	// A file that ends at a chunk's edge: its full last chunk is marked as
	// the last, so one can be neither taken off nor added.
	two := testText(2 * plainChunk)
	enc = encryptFile(t, two, m, testLabel)
	fileRefused(t, "a full last chunk cut", enc[:headerBytes+sealedChunk], two, m, testLabel)
	one := encryptFile(t, two[:plainChunk], m, testLabel)
	fileRefused(t, "bytes after a full last chunk", append(bytes.Clone(one), make([]byte, 16)...), two, m, testLabel)
}

// A file's header is a sealed value under the master key; the two never
// stand in for each other.
func TestFileKeyIsNoColumnValue(t *testing.T) {
	m, err := MasterKey(testSecret())
	if err != nil {
		t.Fatal(err)
	}
	enc := encryptFile(t, []byte("text"), testSecret(), testLabel)
	s := scan(t, enc[4:headerBytes])
	for _, p := range []Place{
		{Table: "data_keys", Column: "wrapped", Row: []string{testLabel}},
		{Table: "file", Column: "key", Row: []string{testLabel}},
		{Row: []string{testLabel}},
	} {
		if _, err := m.Open(p, s); !errors.Is(err, ErrCannotOpen) {
			t.Errorf("a file's wrapped key opens as a value of %q: %v", p.Table, err)
		}
	}
}

var errDisk = errors.New("made-up disk error")

type failingWriter struct{ left int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.left -= len(p); w.left < 0 {
		return 0, errDisk
	}
	return len(p), nil
}

// A source that fails must never look like one that ended: the backup would
// be short and still decrypt.
func TestFileReportsReadAndWriteErrors(t *testing.T) {
	m := testSecret()
	plain := testText(2*plainChunk + 9)
	enc := encryptFile(t, plain, m, testLabel)
	for _, cause := range []error{errDisk, io.ErrUnexpectedEOF} {
		for _, n := range []int{0, 5, plainChunk, plainChunk + 5, 2 * plainChunk} {
			src := io.MultiReader(bytes.NewReader(plain[:n]), iotest.ErrReader(cause))
			if err := EncryptFile(io.Discard, src, m, testLabel); !errors.Is(err, cause) {
				t.Errorf("encrypt, reading fails with %v after %d bytes: %v", cause, n, err)
			}
		}
		for _, n := range []int{0, 5, headerBytes, headerBytes + sealedChunk, len(enc)} {
			src := io.MultiReader(bytes.NewReader(enc[:n]), iotest.ErrReader(cause))
			if err := DecryptFile(io.Discard, src, m, testLabel); !errors.Is(err, cause) {
				t.Errorf("decrypt, reading fails with %v after %d bytes: %v", cause, n, err)
			}
		}
	}
	for _, n := range []int{0, headerBytes, headerBytes + sealedChunk} {
		if err := EncryptFile(&failingWriter{n}, bytes.NewReader(plain), m, testLabel); !errors.Is(err, errDisk) {
			t.Errorf("encrypt, writing fails after %d bytes: %v", n, err)
		}
		if err := DecryptFile(&failingWriter{n}, bytes.NewReader(enc), m, testLabel); !errors.Is(err, errDisk) {
			t.Errorf("decrypt, writing fails after %d bytes: %v", n, err)
		}
	}
	if err := EncryptFile(io.Discard, bytes.NewReader(plain), m[:31], testLabel); err == nil {
		t.Error("EncryptFile took a short master key")
	}
	if err := DecryptFile(io.Discard, bytes.NewReader(enc), m[:31], testLabel); err == nil {
		t.Error("DecryptFile took a short master key")
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func onlyFile(t *testing.T, path string) {
	t.Helper()
	es, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Name() != filepath.Base(path) {
		t.Errorf("the folder holds %v, want only %s", es, filepath.Base(path))
	}
}

func TestRewrapLeavesTheBody(t *testing.T) {
	old, next := testSecret(), otherMaster()
	plain := testText(plainChunk + 7)
	enc := encryptFile(t, plain, old, testLabel)
	path := filepath.Join(t.TempDir(), "state.db.enc")
	if err := os.WriteFile(path, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	opens := func(master []byte) bool {
		t.Helper()
		var out bytes.Buffer
		err := DecryptFile(&out, bytes.NewReader(read(t, path)), master, testLabel)
		return err == nil && bytes.Equal(out.Bytes(), plain)
	}

	// Refused: the file stays byte for byte as it was.
	for what, err := range map[string]error{
		"a wrong old key":    RewrapFile(path, bytes.Repeat([]byte{9}, KeySize), next, testLabel),
		"another label":      RewrapFile(path, old, next, "other/state.db"),
		"a short new key":    RewrapFile(path, old, next[:31], testLabel),
		"a file not there":   RewrapFile(path+".none", old, next, testLabel),
		"a folder, not file": RewrapFile(filepath.Dir(path), old, next, testLabel),
	} {
		if err == nil {
			t.Errorf("%s: no error", what)
		}
	}
	if !bytes.Equal(read(t, path), enc) {
		t.Fatal("a refused rewrap changed the file")
	}
	onlyFile(t, path)

	// Stopped just before the rename: the old file is untouched, and the
	// new one beside it is already whole.
	defer func() { rename = os.Rename }()
	rename = func(from, to string) error {
		if to != path || !bytes.Equal(read(t, path), enc) {
			t.Error("the old file changed before the rename")
		}
		if b := read(t, from); len(b) != len(enc) || !bytes.Equal(b[headerBytes:], enc[headerBytes:]) {
			t.Error("the new file is not whole before the rename")
		}
		return errDisk
	}
	if err := RewrapFile(path, old, next, testLabel); !errors.Is(err, errDisk) {
		t.Errorf("a failed rename: %v", err)
	}
	if !bytes.Equal(read(t, path), enc) || !opens(old) {
		t.Error("the old file is not whole after a failed rename")
	}
	onlyFile(t, path)
	rename = os.Rename

	if err := RewrapFile(path, old, next, testLabel); err != nil {
		t.Fatal(err)
	}
	onlyFile(t, path)
	got := read(t, path)
	if !bytes.Equal(got[headerBytes:], enc[headerBytes:]) {
		t.Error("the rewrap changed the body")
	}
	if bytes.Equal(got[:headerBytes], enc[:headerBytes]) {
		t.Error("the header is the old one")
	}
	if opens(old) || !opens(next) {
		t.Error("after the rewrap the new key alone must open the file")
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}

	// A second run, as after an interrupted rotation, has nothing to do.
	if err := RewrapFile(path, old, next, testLabel); err != nil {
		t.Errorf("a file already under the new key: %v", err)
	}
	if !bytes.Equal(read(t, path), got) {
		t.Error("the second run changed the file")
	}
}

// TestRewrapIsOnDisk checks the order new file, rename, folder, and that a
// failure of either flush is returned: nil tells the caller that the file no
// longer needs the old key, also after a power loss.
func TestRewrapIsOnDisk(t *testing.T) {
	old, next := testSecret(), otherMaster()
	path := filepath.Join(t.TempDir(), "state.db.enc")
	enc := encryptFile(t, []byte("text"), old, testLabel)
	reset := func() {
		t.Helper()
		if err := os.WriteFile(path, enc, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	realFile, realDir := syncFile, syncDir
	defer func() { rename, syncFile, syncDir = os.Rename, realFile, realDir }()
	var steps []string
	var fileErr, dirErr error
	syncFile = func(f *os.File) error {
		if b := read(t, f.Name()); len(b) != len(enc) {
			t.Error("the new file is flushed before it is whole")
		}
		steps = append(steps, "file")
		return fileErr
	}
	rename = func(from, to string) error {
		steps = append(steps, "rename")
		return os.Rename(from, to)
	}
	syncDir = func(dir string) error {
		if dir != filepath.Dir(path) {
			t.Errorf("flushed the folder %s", dir)
		}
		steps = append(steps, "folder")
		return dirErr
	}
	run := func(what string, want error, wantSteps ...string) {
		t.Helper()
		steps = nil
		if err := RewrapFile(path, old, next, testLabel); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
		if !slices.Equal(steps, wantSteps) {
			t.Errorf("%s: steps %v, want %v", what, steps, wantSteps)
		}
		onlyFile(t, path)
	}

	reset()
	run("a rewrap", nil, "file", "rename", "folder")
	run("a second run", nil, "folder")
	dirErr = errDisk
	run("a second run, the folder's flush fails", errDisk, "folder")
	reset()
	run("the folder's flush fails", errDisk, "file", "rename", "folder")
	dirErr = nil
	run("the run after it", nil, "folder")
	reset()
	fileErr = errDisk
	run("the file's flush fails", errDisk, "file")
	if !bytes.Equal(read(t, path), enc) {
		t.Error("the file changed though the new one could not be flushed")
	}

	syncFile, syncDir = realFile, realDir
	if err := syncDir(filepath.Dir(path)); err != nil {
		t.Errorf("flushing a real folder: %v", err)
	}
	if err := syncDir(path + ".none"); err == nil && runtime.GOOS != "windows" {
		t.Error("flushing a folder that isn't there: no error")
	}
}

// Without any lock, a second rewrap that runs just before the first one's
// rename damages nothing: each has its own temporary file.
func TestRewrapTwiceAtOnceWithoutLock(t *testing.T) {
	old, next := testSecret(), otherMaster()
	plain := testText(plainChunk + 7)
	path := filepath.Join(t.TempDir(), "state.db.enc")
	if err := os.WriteFile(path, encryptFile(t, plain, old, testLabel), 0o600); err != nil {
		t.Fatal(err)
	}
	realLock := lockDir
	defer func() { rename, lockDir = os.Rename, realLock }()
	lockDir = func(string) (func(), error) { return nil, nil }
	rename = func(from, to string) error {
		rename = os.Rename
		if err := RewrapFile(path, old, next, testLabel); err != nil {
			t.Errorf("the second rewrap: %v", err)
		}
		return os.Rename(from, to)
	}
	if err := RewrapFile(path, old, next, testLabel); err != nil {
		t.Errorf("the first rewrap: %v", err)
	}
	var out bytes.Buffer
	if err := DecryptFile(&out, bytes.NewReader(read(t, path)), next, testLabel); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Errorf("the file is damaged: %v", err)
	}
	onlyFile(t, path)
}

// While one rewrap holds the folder's lock another fails at once and
// touches nothing, also not the first one's temporary file. The next holder
// removes what a killed one left, but not a folder with such a name.
func TestRewrapLocksTheFolder(t *testing.T) {
	old, next := testSecret(), otherMaster()
	plain := testText(plainChunk + 7)
	path := filepath.Join(t.TempDir(), "state.db.enc")
	enc := encryptFile(t, plain, old, testLabel)
	leftover, folder := path+".rewrap-123", path+".rewrap-folder"
	for p, b := range map[string][]byte{path: enc, leftover: []byte("partial")} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(folder, "full"), 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if unlock == nil {
		t.Skip("no folder locks on ", runtime.GOOS)
	}
	err = RewrapFile(path, old, next, testLabel)
	if err == nil || !strings.Contains(err.Error(), "another rewrap is running") {
		t.Errorf("with the lock held: %v", err)
	}
	if !bytes.Equal(read(t, path), enc) || string(read(t, leftover)) != "partial" {
		t.Error("the refused rewrap touched the folder")
	}
	unlock()

	if err := RewrapFile(path, old, next, testLabel); err != nil {
		t.Fatalf("with the lock free: %v", err)
	}
	var out bytes.Buffer
	if err := DecryptFile(&out, bytes.NewReader(read(t, path)), next, testLabel); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Errorf("the file is damaged: %v", err)
	}
	if _, err := os.Stat(filepath.Join(folder, "full")); err != nil {
		t.Errorf("the folder named like a leftover: %v", err)
	}
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	onlyFile(t, path)
}

func TestRewrapRefusesALink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "real"), filepath.Join(dir, "link")
	enc := encryptFile(t, []byte("text"), testSecret(), testLabel)
	if err := os.WriteFile(target, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks here: ", err)
	}
	if err := RewrapFile(link, testSecret(), otherMaster(), testLabel); err == nil {
		t.Error("RewrapFile followed a link")
	}
	if !bytes.Equal(read(t, target), enc) {
		t.Error("the link's target changed")
	}
}
