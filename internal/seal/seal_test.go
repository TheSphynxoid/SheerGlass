package seal

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	secretValue = "hunter2-very-secret-value"
	envName     = "DATABASE_PASSWORD"
)

func mustKey(t *testing.T) *KeyPair {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ring(k *KeyPair) *KeyRing { return &KeyRing{Current: k} }

func TestSealRoundTrip(t *testing.T) {
	k := mustKey(t)
	s, err := Seal(k.Public, envName, secretValue)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(s) || !strings.HasPrefix(s, "sgs1."+k.KeyID()+".") {
		t.Fatalf("wire form = %q", s)
	}
	if strings.Contains(s, secretValue) {
		t.Fatal("sealed value contains the plaintext")
	}
	got, err := ring(k).Open(envName, s)
	if err != nil || got != secretValue {
		t.Fatalf("Open = %q, %v", got, err)
	}
	// Empty values and values holding NUL round-trip too.
	for _, v := range []string{"", "a\x00b"} {
		s, err := Seal(k.Public, envName, v)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ring(k).Open(envName, s); err != nil || got != v {
			t.Fatalf("Open(%q) = %q, %v", v, got, err)
		}
	}
}

func TestSealIsRandomised(t *testing.T) {
	k := mustKey(t)
	a, _ := Seal(k.Public, envName, secretValue)
	b, _ := Seal(k.Public, envName, secretValue)
	if a == b {
		t.Fatal("two seals of one value are identical")
	}
}

func TestKeyIDIsPrefixOfSHA256(t *testing.T) {
	// Fixed vector: sha256 of 32 zero bytes starts 66687aadf862bd77.
	var pub PublicKey
	if got := KeyID(pub); got != "66687aadf862bd77" {
		t.Fatalf("KeyID = %s", got)
	}
}

func TestOpenRefusesWrongName(t *testing.T) {
	k := mustKey(t)
	s, _ := Seal(k.Public, envName, secretValue)
	if _, err := ring(k).Open("OTHER_NAME", s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenRefusesWrongKeyID(t *testing.T) {
	k, other := mustKey(t), mustKey(t)
	s, _ := Seal(k.Public, envName, secretValue)
	if _, err := ring(other).Open(envName, s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("err = %v", err)
	}
	// Rewriting the keyid to the other key's id must not open it either.
	parts := strings.SplitN(s, ".", 3)
	forged := parts[0] + "." + other.KeyID() + "." + parts[2]
	if _, err := ring(other).Open(envName, forged); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("forged keyid err = %v", err)
	}
}

func TestOpenRefusesTamperedCiphertext(t *testing.T) {
	k := mustKey(t)
	s, _ := Seal(k.Public, envName, secretValue)
	parts := strings.SplitN(s, ".", 3)
	raw, _ := base64.RawURLEncoding.DecodeString(parts[2])
	raw[len(raw)-1] ^= 1
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := ring(k).Open(envName, tampered); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenRefusesMalformed(t *testing.T) {
	k := mustKey(t)
	for _, s := range []string{"", "plain", "sgs1.", "sgs1.x", "sgs1.x.y", "sgs1." + k.KeyID() + ".!!!", "sgs1." + k.KeyID() + ".", "sgs2." + k.KeyID() + ".AAAA"} {
		if _, err := ring(k).Open(envName, s); !errors.Is(err, ErrCannotOpen) {
			t.Errorf("Open(%q) err = %v", s, err)
		}
	}
}

func TestKeyRingOpensByKeyID(t *testing.T) {
	cur, next, prev := mustKey(t), mustKey(t), mustKey(t)
	r := &KeyRing{Current: cur, Next: next, Prev: prev}
	for _, k := range []*KeyPair{cur, next, prev} {
		s, _ := Seal(k.Public, envName, secretValue)
		if got, err := r.Open(envName, s); err != nil || got != secretValue {
			t.Fatalf("key %s: %q, %v", k.KeyID(), got, err)
		}
	}
	var empty KeyRing
	s, _ := Seal(cur.Public, envName, secretValue)
	if _, err := empty.Open(envName, s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("empty ring err = %v", err)
	}
}

func TestSealRefusesBadInputWithoutEcho(t *testing.T) {
	var zero PublicKey
	if _, err := Seal(zero, envName, secretValue); err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("zero key err = %v", err)
	}
	k := mustKey(t)
	if _, err := Seal(k.Public, "BAD\x00NAME", secretValue); err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("NUL name err = %v", err)
	}
}

func TestErrorsNeverContainValue(t *testing.T) {
	k, other := mustKey(t), mustKey(t)
	s, _ := Seal(k.Public, envName, secretValue)
	parts := strings.SplitN(s, ".", 3)
	raw, _ := base64.RawURLEncoding.DecodeString(parts[2])
	raw[0] ^= 1
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(raw)
	var errs []error
	for _, c := range []struct {
		r *KeyRing
		n string
		s string
	}{{ring(k), "X", s}, {ring(other), envName, s}, {ring(k), envName, tampered}, {ring(k), envName, "junk"}} {
		_, err := c.r.Open(c.n, c.s)
		errs = append(errs, err)
	}
	_, err := Seal(PublicKey{}, envName, secretValue)
	errs = append(errs, err)
	dir := t.TempDir()
	p := filepath.Join(dir, "node.key")
	os.WriteFile(p, []byte(secretValue), 0o600)
	_, err = Load(p)
	errs = append(errs, err)
	_, err = DecodePublic(secretValue)
	errs = append(errs, err)
	for _, err := range errs {
		if err == nil {
			t.Fatal("expected an error")
		}
		msg := err.Error()
		for _, bad := range []string{secretValue, parts[2], s, tampered} {
			if strings.Contains(msg, bad) {
				t.Errorf("error %q contains secret material", msg)
			}
		}
	}
}

func TestPublicEncodeDecode(t *testing.T) {
	k := mustKey(t)
	got, err := DecodePublic(EncodePublic(k.Public))
	if err != nil || got != k.Public {
		t.Fatalf("round trip: %v, %v", got, err)
	}
	if _, err := DecodePublic(base64.StdEncoding.EncodeToString(make([]byte, 31))); err == nil {
		t.Error("short key accepted")
	}
	if _, err := DecodePublic(base64.StdEncoding.EncodeToString(make([]byte, 33))); err == nil {
		t.Error("long key accepted")
	}
	if _, err := DecodePublic("not base64!"); err == nil {
		t.Error("garbage accepted")
	}
}

func TestDecodePublicRejectsZeroKey(t *testing.T) {
	if _, err := DecodePublic(base64.StdEncoding.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("all-zero key accepted")
	}
}

func TestKeyFileRoundTripAndLoadOrCreate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "node.key")
	k, created, err := LoadOrCreate(p)
	if err != nil || !created {
		t.Fatalf("LoadOrCreate: created=%v err=%v", created, err)
	}
	again, created, err := LoadOrCreate(p)
	if err != nil || created || again.Public != k.Public {
		t.Fatalf("second LoadOrCreate: created=%v err=%v", created, err)
	}
	loaded, err := Load(p)
	if err != nil || loaded.Public != k.Public {
		t.Fatalf("Load: %v", err)
	}
	s, _ := Seal(k.Public, envName, secretValue)
	if got, err := ring(loaded).Open(envName, s); err != nil || got != secretValue {
		t.Fatalf("loaded key cannot open: %v", err)
	}
	if b, _ := os.ReadFile(p); len(b) != 32 {
		t.Fatalf("key file is %d bytes", len(b))
	}
}

func TestKeyFileMode0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes")
	}
	p := filepath.Join(t.TempDir(), "node.key")
	if _, _, err := LoadOrCreate(p); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, %v", st.Mode(), err)
	}
}

func TestLoadRefusesShortKeyFile(t *testing.T) {
	dir := t.TempDir()
	for name, b := range map[string][]byte{"short": make([]byte, 31), "long": make([]byte, 33), "empty": nil, "zero": make([]byte, 32)} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, b, 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("%s key file accepted", name)
		}
		if _, _, err := LoadOrCreate(p); err == nil {
			t.Errorf("%s key file accepted by LoadOrCreate (must not overwrite)", name)
		}
	}
}

// A value sealed once with a fixed key must keep opening: the wire form is a
// compatibility promise between releases.
func TestKnownVector(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vec.key")
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i + 1)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if k.KeyID() != "aaa8fff703b50b22" {
		t.Fatalf("keyid = %s", k.KeyID())
	}
	const sealed = "sgs1.aaa8fff703b50b22.TvHtXdI36aJ-WwYsmfNdqhHtrOEmENFKxOfqc-JalXZowHwaVbbm0Eyyj7Bcez6r0PqO2e9M3XpjPLw2GMZUaysIEq8A"
	if got, err := ring(k).Open("DB_PASSWORD", sealed); err != nil || got != "p4ss word" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := ring(k).Open("OTHER", sealed); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("wrong name err = %v", err)
	}
}
