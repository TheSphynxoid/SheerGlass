package secrets

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// While a rotation of the master key is unfinished, both keys are loaded; a
// next key that can't be read stops the start, and says what to run.
func TestLoadMasterKeyWithNext(t *testing.T) {
	dir := t.TempDir()
	cur, next := bytes.Repeat([]byte{1}, KeySize), bytes.Repeat([]byte{2}, KeySize)
	if err := WriteMasterKey(filepath.Join(dir, MasterKeyFile), cur); err != nil {
		t.Fatal(err)
	}
	if c, n, err := LoadMasterKey(dir); err != nil || !bytes.Equal(c, cur) || n != nil {
		t.Fatalf("without next: %v", err)
	}
	if err := WriteNextMasterKey(dir, next, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteNextMasterKey(dir, cur, nil); err == nil {
		t.Error("a second next key was written over the first")
	}
	if c, n, err := LoadMasterKey(dir); err != nil || !bytes.Equal(c, cur) || !bytes.Equal(n, next) {
		t.Fatalf("with next: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, NextMasterKeyFile+".tmp")); !os.IsNotExist(err) {
		t.Error("the temporary file is left")
	}
	if err := os.WriteFile(filepath.Join(dir, NextMasterKeyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadMasterKey(dir); err == nil || !strings.Contains(err.Error(), "rotate-keys --master") {
		t.Errorf("a damaged next key: %v", err)
	}
}

// A key of 32 zero bytes is what an overwrite that was stopped leaves: it is
// never taken for a key.
func TestReadMasterKeyRefusesZeros(t *testing.T) {
	p := filepath.Join(t.TempDir(), MasterKeyFile)
	if err := os.WriteFile(p, make([]byte, KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMasterKey(p); err == nil || !strings.Contains(err.Error(), "zero") {
		t.Errorf("err = %v", err)
	}
}
