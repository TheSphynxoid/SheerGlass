package main

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

// backupFolder makes an upgrade's backup as its form is described, not with the
// code that makes real ones.
func backupFolder(t *testing.T, dir, body string, master []byte) {
	t.Helper()
	key, err := atrest.MasterKey(master)
	if err != nil {
		t.Fatal(err)
	}
	const label = "upgrade-backup/0123456789abcdef"
	var enc bytes.Buffer
	if err := atrest.EncryptFile(&enc, strings.NewReader(body), master, label+"/state.db.enc"); err != nil {
		t.Fatal(err)
	}
	m, _ := json.Marshal(map[string]any{"format": 2, "key_id": key.ID().String(), "label": label, "db": true, "from": "v0.18.0", "db_time": "2026-12-16T10:00:00Z"})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string][]byte{"state.db.enc": enc.Bytes(), "manifest.v2.json": m} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func recoveryKey(master []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(master)
}

func TestDecryptBackup(t *testing.T) {
	b := newBox(t)
	master, err := secrets.LoadMasterKey(filepath.Join(b.dir, "state", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	const body = "the database"
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "a folder of another name")
	backupFolder(t, dir, body, master)
	var said bytes.Buffer
	decrypt := func(args ...string) error {
		said.Reset()
		return run(append([]string{"decrypt-backup"}, args...), &said)
	}
	noFile := func(p string) {
		t.Helper()
		ents, err := os.ReadDir(filepath.Dir(p))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if e.Name() == filepath.Base(p) || strings.HasPrefix(e.Name(), ".") {
				t.Errorf("%s is left", e.Name())
			}
		}
	}
	noKey := func(err error) {
		t.Helper()
		all := strings.ReplaceAll(said.String(), "-", "")
		if err != nil {
			all += strings.ReplaceAll(err.Error(), "-", "")
		}
		if strings.Contains(all, string(master)) || strings.Contains(all, recoveryKey(master)) {
			t.Error("a key is in the output")
		}
	}

	out := filepath.Join(tmp, "with-master-key")
	err = decrypt(dir, "--out", out, "-config", b.cfg)
	noKey(err)
	if got, _ := os.ReadFile(out); err != nil || string(got) != body || !strings.Contains(said.String(), "v0.18.0") {
		t.Fatalf("%v, %q\n%s", err, got, said.String())
	}
	if fi, err := os.Stat(out); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	err = decrypt("-config", b.cfg, "--out", out, dir)
	if got, _ := os.ReadFile(out); err == nil || !strings.Contains(err.Error(), "already exists") || string(got) != body {
		t.Errorf("over an existing file: %v, %q", err, got)
	}

	old := stdin
	t.Cleanup(func() { stdin = old })
	stdin = strings.NewReader(recoveryKey(master) + "\n")
	out = filepath.Join(tmp, "with-recovery-key")
	err = decrypt(dir, "--out", out, "--recovery-key-stdin", "-config", filepath.Join(tmp, "none"))
	noKey(err)
	if got, _ := os.ReadFile(out); err != nil || string(got) != body {
		t.Errorf("%v, %q", err, got)
	}

	out = filepath.Join(tmp, "never")
	stdin = strings.NewReader(recoveryKey(bytes.Repeat([]byte{9}, 32)) + "\n")
	if err := decrypt(dir, "--out", out, "--recovery-key-stdin"); err == nil || !strings.Contains(err.Error(), "not the key") {
		t.Errorf("another key: %v", err)
	}
	noFile(out)

	enc, err := os.ReadFile(filepath.Join(dir, "state.db.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.db.enc"), enc[:len(enc)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := decrypt(dir, "--out", out, "-config", b.cfg); err == nil {
		t.Error("a damaged file was opened")
	}
	noFile(out)
	if err := os.Remove(filepath.Join(dir, "manifest.v2.json")); err != nil {
		t.Fatal(err)
	}
	if err := decrypt(dir, "--out", out, "-config", b.cfg); err == nil || !strings.Contains(err.Error(), "label") {
		t.Errorf("without a manifest: %v", err)
	}
	noFile(out)
	for _, args := range [][]string{{}, {dir}, {"--out", out}, {dir, dir, "--out", out}} {
		if err := decrypt(args...); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%q: %v", args, err)
		}
	}
}
