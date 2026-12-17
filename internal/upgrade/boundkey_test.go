package upgrade

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// fileCreds is systemd-creds whose credential is the key itself, as root
// would open it.
type fileCreds struct{}

func (fileCreds) Version(context.Context) (int, error) { return 257, nil }
func (fileCreds) Encrypt(_ context.Context, _ string, plain []byte, out string) error {
	return os.WriteFile(out, plain, 0o600)
}
func (fileCreds) Decrypt(_ context.Context, _ string, p string) ([]byte, error) {
	return os.ReadFile(p)
}
func (fileCreds) HasTPM(context.Context) masterkey.TPMSupport { return masterkey.TPMSupport{OK: true} }

// bindLive binds the box's key: the credential, the drop-in and the marker,
// and no master.key.
func (b *box) bindLive(t *testing.T) {
	t.Helper()
	etc := t.TempDir()
	oldCred, oldDir, oldEnv := masterkey.CredPath, masterkey.DropInDir, KeyEnv
	t.Cleanup(func() { masterkey.CredPath, masterkey.DropInDir, KeyEnv = oldCred, oldDir, oldEnv })
	masterkey.CredPath, masterkey.DropInDir = filepath.Join(etc, "master.cred"), filepath.Join(etc, "sheerglassd.service.d")
	KeyEnv = func() masterkey.Env { return masterkey.Env{Root: true, Creds: fileCreds{}} }
	must(t, os.WriteFile(masterkey.CredPath, fixtureMaster, 0o600))
	must(t, os.MkdirAll(masterkey.DropInDir, 0o755))
	must(t, os.WriteFile(masterkey.DropIn(), []byte(masterkey.DropInContent(masterkey.CredPath)), 0o644))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(b.paths.MasterKey), masterkey.BoundFile), []byte("bound\n"), 0o600))
	must(t, os.Remove(b.paths.MasterKey))
}

// The upgrade opens a bound key; a rollback to a release before v0.20.0
// writes master.key back, removes the drop-in and says so.
func TestRollbackWithABoundKey(t *testing.T) {
	b := oldBox(t)
	b.bindLive(t)
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	must(t, u.Run(context.Background()))
	if _, err := os.Stat(b.paths.MasterKey); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the upgrade wrote master.key: %v", err)
	}
	dir := b.dirs()[0]
	m, err := readManifest(dir)
	must(t, err)
	m.From = "v0.19.1"
	must(t, writeManifest(dir, m))
	u = b.upgrader(true, false)
	u.Log = &log
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	if !bytes.Equal(b.read(b.paths.MasterKey), fixtureMaster) {
		t.Error("master.key wasn't written back")
	}
	for _, p := range []string{masterkey.DropIn(), filepath.Join(filepath.Dir(b.paths.MasterKey), masterkey.BoundFile)} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s is left", p)
		}
	}
	if !strings.Contains(log.String(), "bind-key") {
		t.Errorf("it didn't say so:\n%s", log.String())
	}
	if err := store.CheckKey(context.Background(), b.paths.StateDB, store.Options{Master: fixtureMaster}); err != nil {
		t.Error(err)
	}
}
