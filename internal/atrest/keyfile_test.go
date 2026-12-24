package atrest

import (
	"bytes"
	"errors"
	"testing"
)

func TestKeyFile(t *testing.T) {
	key, under, other := bytes.Repeat([]byte{1}, KeySize), bytes.Repeat([]byte{2}, KeySize), bytes.Repeat([]byte{3}, KeySize)
	b, err := SealKeyFile(key, under, "state")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, key) {
		t.Fatal("the key is in the file as it is")
	}
	id, err := KeyFileUnder(b)
	want, _ := MasterKey(under)
	if err != nil || id != want.ID() {
		t.Fatalf("under %v, %v", id, err)
	}
	if got, err := OpenKeyFile(b, under, "state"); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("opened %v", err)
	}
	for name, try := range map[string]func() ([]byte, error){
		"another key":     func() ([]byte, error) { return OpenKeyFile(b, other, "state") },
		"another purpose": func() ([]byte, error) { return OpenKeyFile(b, under, "upgrade-backup/0000000000000000") },
		"cut":             func() ([]byte, error) { return OpenKeyFile(b[:len(b)-1], under, "state") },
		"no key file":     func() ([]byte, error) { return OpenKeyFile(key, under, "state") },
	} {
		if _, err := try(); !errors.Is(err, ErrCannotOpen) {
			t.Errorf("%s: %v", name, err)
		}
	}
	newer := bytes.Clone(b)
	newer[3] = 2
	if _, err := OpenKeyFile(newer, under, "state"); !errors.Is(err, ErrNewerVersion) {
		t.Errorf("newer: %v", err)
	}
}

func TestFileKeyID(t *testing.T) {
	master := bytes.Repeat([]byte{7}, KeySize)
	var enc bytes.Buffer
	if err := EncryptFile(&enc, bytes.NewReader([]byte("text")), master, "l"); err != nil {
		t.Fatal(err)
	}
	k, _ := MasterKey(master)
	if id, err := FileKeyID(bytes.NewReader(enc.Bytes())); err != nil || id != k.ID() {
		t.Fatalf("%v, %v", id, err)
	}
	if _, err := FileKeyID(bytes.NewReader([]byte("SQLite format 3"))); !errors.Is(err, ErrCannotOpen) {
		t.Errorf("not encrypted: %v", err)
	}
}
