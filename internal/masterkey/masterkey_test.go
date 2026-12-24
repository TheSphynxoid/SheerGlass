package masterkey

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

var (
	madeUpKey  = bytes.Repeat([]byte{0x11}, secrets.KeySize)
	madeUpNext = bytes.Repeat([]byte{0x22}, secrets.KeySize)
)

// fakeCreds is systemd-creds whose "TPM" is a fixed mask.
type fakeCreds struct {
	decrypts int
	fail     error
}

func (f *fakeCreds) Version(context.Context) (int, error) { return 257, nil }
func (f *fakeCreds) Encrypt(_ context.Context, _ string, plain []byte, out string) error {
	return os.WriteFile(out, append([]byte("fake-cred:"), mask(plain)...), 0o600)
}
func (f *fakeCreds) Decrypt(_ context.Context, _ string, path string) ([]byte, error) {
	f.decrypts++
	if f.fail != nil {
		return nil, f.fail
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return mask(bytes.TrimPrefix(b, []byte("fake-cred:"))), nil
}
func (f *fakeCreds) HasTPM(context.Context) TPMSupport { return TPMSupport{OK: true} }

// What systemd-creds has-tpm2 says is read, also its partial answer on a
// machine whose systemd lacks the tpm2-tss libraries (Ubuntu 24.04's cloud
// image, seen in the TPM trial).
func TestParseHasTPM(t *testing.T) {
	for out, want := range map[string]TPMSupport{
		"yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n":     {OK: true},
		"partial\n+firmware\n+driver\n+system\n+subsystem\n-libraries\n": {Lacks: []string{"libraries"}},
		"partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n": {Lacks: []string{"firmware"}},
		"no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n":      {Lacks: []string{"firmware", "driver", "system", "subsystem", "libraries"}},
		"": {},
	} {
		got := ParseHasTPM([]byte(out))
		if got.OK != want.OK || !slices.Equal(got.Lacks, want.Lacks) {
			t.Errorf("%q: %+v, want %+v", out, got, want)
		}
	}
	if !(TPMSupport{Lacks: []string{"firmware", "libraries"}}).LacksLibraries() || (TPMSupport{Lacks: []string{"firmware"}}).LacksLibraries() {
		t.Error("LacksLibraries")
	}
}

func mask(b []byte) []byte {
	out := bytes.Clone(b)
	for i := range out {
		out[i] ^= 0x5c
	}
	return out
}

func setPaths(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	oldCred, oldDir := CredPath, DropInDir
	t.Cleanup(func() { CredPath, DropInDir = oldCred, oldDir })
	CredPath, DropInDir = filepath.Join(dir, "master.cred"), filepath.Join(dir, "sheerglassd.service.d")
}

func TestLoad(t *testing.T) {
	// A CI runner may itself run under systemd, which sets INVOCATION_ID
	// for everything it starts: each case below sets it when it means to.
	t.Setenv("INVOCATION_ID", "")
	setPaths(t)
	state := t.TempDir()
	creds := &fakeCreds{}
	keyPath := filepath.Join(state, secrets.MasterKeyFile)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(keyPath, madeUpKey, 0o600))
	k, err := Env{Creds: creds}.Load(state)
	if err != nil || !bytes.Equal(k.Current, madeUpKey) || k.From != FromFile || k.Next != nil {
		t.Fatalf("the file: %+v, %v", k.From, err)
	}
	must(os.WriteFile(filepath.Join(state, secrets.NextMasterKeyFile), madeUpNext, 0o600))
	if k, err = (Env{Creds: creds}).Load(state); err != nil || !bytes.Equal(k.Next, madeUpNext) {
		t.Fatalf("with next: %v", err)
	}
	must(os.Remove(filepath.Join(state, secrets.NextMasterKeyFile)))

	// Bound: the file goes, the credential stays.
	must(creds.Encrypt(context.Background(), CredName, madeUpKey, CredPath))
	must(os.WriteFile(filepath.Join(state, BoundFile), []byte("bound\n"), 0o600))
	must(os.Remove(keyPath))
	if k, err = (Env{Root: true, Creds: creds}).Load(state); err != nil || !bytes.Equal(k.Current, madeUpKey) || k.From != FromTPM {
		t.Fatalf("root opens the credential: %+v, %v", k.From, err)
	}
	if _, err = (Env{Creds: creds}).Load(state); !errors.Is(err, ErrBound) || !strings.Contains(err.Error(), "as root") {
		t.Errorf("another user: %v", err)
	}
	creds.fail = errors.New("the TPM was replaced")
	if _, err = (Env{Root: true, Creds: creds}).Load(state); !errors.Is(err, ErrBound) || !strings.Contains(err.Error(), "bind-key --undo") {
		t.Errorf("a TPM that doesn't open it: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), string(madeUpKey)) {
		t.Error("the key is in the error")
	}
}

// The server: systemd's credential, whatever its mode; without it, and
// without master.key, it refuses, names the cause it can tell and the way
// back, and makes nothing.
func TestServerNeedsItsKey(t *testing.T) {
	setPaths(t)
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, BoundFile), []byte("bound\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	creds := &fakeCreds{}
	t.Setenv("INVOCATION_ID", "made-up")
	before, _ := os.ReadDir(state)
	_, err := Env{Creds: creds}.Load(state)
	if !errors.Is(err, ErrBound) || !strings.Contains(err.Error(), DropIn()) || !strings.Contains(err.Error(), "250") ||
		!strings.Contains(err.Error(), "bind-key --undo") {
		t.Errorf("err = %v", err)
	}
	if after, _ := os.ReadDir(state); len(after) != len(before) {
		t.Error("a file was made")
	}
	if creds.decrypts != 0 {
		t.Error("the server tried the TPM itself")
	}
}

// A credential is read whatever its mode and owner: 0400 of the service's
// user and 0440 of root are both systemd's.
func TestCredentialFileModes(t *testing.T) {
	setPaths(t)
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, BoundFile), []byte("bound\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o400, 0o440} {
		creds := t.TempDir()
		if err := os.WriteFile(filepath.Join(creds, CredName), madeUpKey, mode); err != nil {
			t.Fatal(err)
		}
		k, err := Env{CredentialsDir: creds, Creds: &fakeCreds{}}.Load(state)
		if err != nil || !bytes.Equal(k.Current, madeUpKey) || k.From != FromTPM {
			t.Errorf("mode %v: %+v, %v", mode, k.From, err)
		}
	}
	// Not bound: a credential is a credential.
	creds := t.TempDir()
	if err := os.WriteFile(filepath.Join(creds, CredName), madeUpKey, 0o400); err != nil {
		t.Fatal(err)
	}
	if k, err := (Env{CredentialsDir: creds, Creds: &fakeCreds{}}).Load(t.TempDir()); err != nil || k.From != FromCredential {
		t.Errorf("not bound: %+v, %v", k.From, err)
	}
}

func TestSource(t *testing.T) {
	dir := t.TempDir()
	if err := WriteSource(dir, FromTPM, timeZero()); err != nil {
		t.Fatal(err)
	}
	s, err := ReadSource(dir)
	if err != nil || s.From != FromTPM {
		t.Errorf("%+v, %v", s, err)
	}
}

func timeZero() time.Time { return time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC) }

// oldCreds is a systemd too old to load encrypted credentials.
type oldCreds struct{ fakeCreds }

func (oldCreds) Version(context.Context) (int, error) { return 249, nil }

// A TPM 2.0 gives systemd's version; a TPM 1.2 or none gives 0.
func TestTPMSystemd(t *testing.T) {
	ctx := context.Background()
	class := t.TempDir()
	if tpmSystemd(ctx, class, &fakeCreds{}) != 0 {
		t.Error("no TPM: ready")
	}
	dev := filepath.Join(class, "tpm0")
	if err := os.MkdirAll(dev, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dev, "tpm_version_major"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tpmSystemd(ctx, class, &fakeCreds{}) != 0 {
		t.Error("a TPM 1.2: ready")
	}
	if err := os.WriteFile(filepath.Join(dev, "tpm_version_major"), []byte("2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tpmSystemd(ctx, class, &fakeCreds{}) != 257 {
		t.Error("a TPM 2.0, systemd 257: not 257")
	}
	if tpmSystemd(ctx, class, &oldCreds{}) != 249 {
		t.Error("systemd 249: not told")
	}
	if tpmSystemd(ctx, filepath.Join(class, "none"), &fakeCreds{}) != 0 {
		t.Error("no class folder: ready")
	}
}
