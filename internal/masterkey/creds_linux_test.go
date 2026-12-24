package masterkey

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// With SG_REAL_TPM=1, on a machine (or a container with a software TPM) that
// has systemd-creds: the version is read, and a key encrypted with the TPM
// alone (no PCRs) opens to the same bytes, or, on systemd 252 to 254, the
// open fails, which is what bind-key refuses.
func TestSystemCredsRealTPM(t *testing.T) {
	if os.Getenv("SG_REAL_TPM") != "1" {
		t.Skip("set SG_REAL_TPM=1 where systemd-creds and a TPM are")
	}
	ctx := context.Background()
	ver, err := SystemCreds.Version(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("systemd %d, has-tpm2: %v", ver, SystemCreds.HasTPM(ctx))
	key := bytes.Repeat([]byte{0x42}, 32)
	out := filepath.Join(t.TempDir(), "master.cred")
	if err := SystemCreds.Encrypt(ctx, CredName, key, out); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	b, _ := os.ReadFile(out)
	if bytes.Contains(b, key) {
		t.Fatal("the credential holds the key as it is")
	}
	got, err := SystemCreds.Decrypt(ctx, CredName, out)
	t.Logf("decrypt: same %v, %v", bytes.Equal(got, key), err)
	if os.Getenv("SG_REAL_TPM_EXPECT") == "fail" {
		if err == nil && bytes.Equal(got, key) {
			t.Error("this systemd opened what it encrypted; expected it not to")
		}
		return
	}
	if err != nil || !bytes.Equal(got, key) {
		t.Errorf("it doesn't open to the same bytes: %v", err)
	}
}
