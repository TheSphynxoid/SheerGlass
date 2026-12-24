//go:build unix

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// linkedOutside is a folder holding name, a hard link to a file outside it
// that holds want: what the folder's owner can plant where root erases.
func linkedOutside(t *testing.T, name, want string) (dir, victim string) {
	t.Helper()
	tmp := t.TempDir()
	victim = filepath.Join(tmp, "victim")
	if err := os.WriteFile(victim, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(tmp, "folder")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	return dir, victim
}

func wantUntouched(t *testing.T, victim, want string) {
	t.Helper()
	if b, err := os.ReadFile(victim); err != nil || string(b) != want {
		t.Errorf("the linked file holds %q (%v), want %q", b, err, want)
	}
}

// Erase removes a name that is a hard link without writing through it, and
// says so: the other name's file is left as it was.
func TestEraseNeverWritesThroughAHardLink(t *testing.T) {
	const want = "root's own file"
	dir, victim := linkedOutside(t, ".master.key.removing", want)
	err := Erase(filepath.Join(dir, ".master.key.removing"))
	if !errors.Is(err, ErrNotOverwritten) {
		t.Errorf("err = %v, want ErrNotOverwritten", err)
	}
	if _, serr := os.Lstat(filepath.Join(dir, ".master.key.removing")); !errors.Is(serr, os.ErrNotExist) {
		t.Errorf("the name is still there: %v", serr)
	}
	wantUntouched(t, victim, want)
}

// EraseAll removes the folder even where a file can't be overwritten, and says
// that it couldn't.
func TestEraseAllRemovesWhatItCannotOverwrite(t *testing.T) {
	const want = "root's own file"
	dir, victim := linkedOutside(t, "state.db", want)
	if err := os.WriteFile(filepath.Join(dir, "other"), []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := EraseAll(dir)
	if !errors.Is(err, ErrNotOverwritten) {
		t.Errorf("err = %v, want ErrNotOverwritten", err)
	}
	if _, serr := os.Lstat(dir); !errors.Is(serr, os.ErrNotExist) {
		t.Errorf("the folder is still there: %v", serr)
	}
	wantUntouched(t, victim, want)
}

// Chown never acts on a file with another name, and PlainFile refuses one.
func TestChownAndPlainFileRefuseAHardLink(t *testing.T) {
	dir, _ := linkedOutside(t, "master.key.undo", "x")
	p := filepath.Join(dir, "master.key.undo")
	if err := Chown(p, os.Getuid(), os.Getgid()); !errors.Is(err, ErrLinked) {
		t.Errorf("Chown = %v, want ErrLinked", err)
	}
	if err := PlainFile(p); !errors.Is(err, ErrLinked) {
		t.Errorf("PlainFile = %v, want ErrLinked", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if err := PlainFile(link); !errors.Is(err, ErrNotRegular) {
		t.Errorf("PlainFile of a link = %v, want ErrNotRegular", err)
	}
}

// EraseAtMost never writes a file larger than its bound: it is removed, and
// what it held is as it was (read through a descriptor kept open). A file at
// most the bound is overwritten as Erase does.
func TestEraseAtMostNeverWritesPastItsBound(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	want := make([]byte, 64<<10)
	for i := range want {
		want[i] = 'x'
	}
	if err := os.WriteFile(big, want, 0o600); err != nil {
		t.Fatal(err)
	}
	kept, err := os.Open(big)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.EraseAtMost("big", 32); !errors.Is(err, ErrNotOverwritten) {
		t.Errorf("err = %v, want ErrNotOverwritten", err)
	}
	if _, err := os.Lstat(big); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the name is still there: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := kept.ReadAt(got, 0); err != nil || string(got) != string(want) {
		t.Errorf("the file larger than its bound was written (%v)", err)
	}

	small := filepath.Join(dir, "small")
	if err := os.WriteFile(small, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	keptSmall, err := os.Open(small)
	if err != nil {
		t.Fatal(err)
	}
	defer keptSmall.Close()
	if err := d.EraseAtMost("small", 32); err != nil {
		t.Errorf("a file of its bound: %v", err)
	}
	got = make([]byte, 32)
	if _, err := keptSmall.ReadAt(got, 0); err != nil || string(got) != string(make([]byte, 32)) {
		t.Errorf("a file of its bound was not zeroed: %q (%v)", got, err)
	}
}
