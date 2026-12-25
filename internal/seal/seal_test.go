package seal

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	secretValue = "hunter2-very-secret-value"
	envName     = "DATABASE_PASSWORD"
	ctr         = "sg-app-api"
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
	s, err := Seal(k.Public, ctr, envName, secretValue)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(s) || !strings.HasPrefix(s, "sgs1."+k.KeyID()+".") {
		t.Fatalf("wire form = %q", s)
	}
	if strings.Contains(s, secretValue) {
		t.Fatal("sealed value contains the plaintext")
	}
	got, err := ring(k).Open(ctr, envName, s)
	if err != nil || got != secretValue {
		t.Fatalf("Open = %q, %v", got, err)
	}
	// Empty values and values holding NUL round-trip too.
	for _, v := range []string{"", "a\x00b"} {
		s, err := Seal(k.Public, ctr, envName, v)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ring(k).Open(ctr, envName, s); err != nil || got != v {
			t.Fatalf("Open(%q) = %q, %v", v, got, err)
		}
	}
}

func TestSealIsRandomised(t *testing.T) {
	k := mustKey(t)
	a, _ := Seal(k.Public, ctr, envName, secretValue)
	b, _ := Seal(k.Public, ctr, envName, secretValue)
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
	s, _ := Seal(k.Public, ctr, envName, secretValue)
	if _, err := ring(k).Open(ctr, "OTHER_NAME", s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenRefusesWrongKeyID(t *testing.T) {
	k, other := mustKey(t), mustKey(t)
	s, _ := Seal(k.Public, ctr, envName, secretValue)
	if _, err := ring(other).Open(ctr, envName, s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("err = %v", err)
	}
	// Rewriting the keyid to the other key's id must not open it either.
	parts := strings.SplitN(s, ".", 3)
	forged := parts[0] + "." + other.KeyID() + "." + parts[2]
	if _, err := ring(other).Open(ctr, envName, forged); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("forged keyid err = %v", err)
	}
}

func TestOpenRefusesTamperedCiphertext(t *testing.T) {
	k := mustKey(t)
	s, _ := Seal(k.Public, ctr, envName, secretValue)
	parts := strings.SplitN(s, ".", 3)
	raw, _ := base64.RawURLEncoding.DecodeString(parts[2])
	raw[len(raw)-1] ^= 1
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := ring(k).Open(ctr, envName, tampered); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenRefusesMalformed(t *testing.T) {
	k := mustKey(t)
	for _, s := range []string{"", "plain", "sgs1.", "sgs1.x", "sgs1.x.y", "sgs1." + k.KeyID() + ".!!!", "sgs1." + k.KeyID() + ".", "sgs2." + k.KeyID() + ".AAAA"} {
		if _, err := ring(k).Open(ctr, envName, s); !errors.Is(err, ErrCannotOpen) {
			t.Errorf("Open(%q) err = %v", s, err)
		}
	}
}

func TestKeyRingOpensByKeyID(t *testing.T) {
	cur, next, prev := mustKey(t), mustKey(t), mustKey(t)
	r := &KeyRing{Current: cur, Next: next, Prev: prev}
	for _, k := range []*KeyPair{cur, next, prev} {
		s, _ := Seal(k.Public, ctr, envName, secretValue)
		if got, err := r.Open(ctr, envName, s); err != nil || got != secretValue {
			t.Fatalf("key %s: %q, %v", k.KeyID(), got, err)
		}
	}
	var empty KeyRing
	s, _ := Seal(cur.Public, ctr, envName, secretValue)
	if _, err := empty.Open(ctr, envName, s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("empty ring err = %v", err)
	}
}

func TestSealRefusesBadInputWithoutEcho(t *testing.T) {
	var zero PublicKey
	if _, err := Seal(zero, ctr, envName, secretValue); err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("zero key err = %v", err)
	}
	k := mustKey(t)
	if _, err := Seal(k.Public, ctr, "BAD\x00NAME", secretValue); err == nil || strings.Contains(err.Error(), secretValue) {
		t.Fatalf("NUL name err = %v", err)
	}
}

func TestErrorsNeverContainValue(t *testing.T) {
	k, other := mustKey(t), mustKey(t)
	s, _ := Seal(k.Public, ctr, envName, secretValue)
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
		_, err := c.r.Open(ctr, c.n, c.s)
		errs = append(errs, err)
	}
	_, err := Seal(PublicKey{}, ctr, envName, secretValue)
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
	s, _ := Seal(k.Public, ctr, envName, secretValue)
	if got, err := ring(loaded).Open(ctr, envName, s); err != nil || got != secretValue {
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
	const sealed = "sgs1.aaa8fff703b50b22.cGIBBpc916I8Au1pJP1tKZ40L4UPYis4aP0xEN7X0Ffys4J7a0LVucu8hlEsHQ69gUfVyY16L1f6K1_vdQtMRUyuoQ93ncUn9qZAw0dqNWw"
	if got, err := ring(k).Open("sg-app-api", "DB_PASSWORD", sealed); err != nil || got != "p4ss word" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := ring(k).Open(ctr, "OTHER", sealed); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("wrong name err = %v", err)
	}
}

func TestOpenRefusesWrongContainer(t *testing.T) {
	k := mustKey(t)
	s, _ := Seal(k.Public, ctr, envName, secretValue)
	if _, err := ring(k).Open("sg-app-web", envName, s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("moved between containers: err = %v", err)
	}
	// "a\x00b" in the name must not be confusable with container a, name b.
	if _, err := Seal(k.Public, "a\x00b", "c", "v"); err == nil {
		t.Fatal("NUL in container accepted")
	}
	if _, err := ring(k).Open("a\x00b", "c", s); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("NUL container err = %v", err)
	}
}

func TestOpenIsStrict(t *testing.T) {
	k := mustKey(t)
	s, _ := Seal(k.Public, ctr, envName, secretValue)
	parts := strings.SplitN(s, ".", 3)
	// Uppercase key id, padding, non-canonical trailing bits and oversize
	// input are all refused.
	for _, bad := range []string{
		parts[0] + "." + strings.ToUpper(parts[1]) + "." + parts[2],
		parts[0] + "." + parts[1] + "." + parts[2] + "=",
		parts[0] + "." + parts[1][:15] + "." + parts[2],
		parts[0] + "." + parts[1] + "." + strings.Repeat("A", 300<<10),
	} {
		if _, err := ring(k).Open(ctr, envName, bad); !errors.Is(err, ErrCannotOpen) {
			t.Errorf("accepted %.40q: %v", bad, err)
		}
	}
	// Non-canonical encoding: flip an unused trailing bit of the last char.
	enc := parts[2]
	alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alpha, enc[len(enc)-1])
	if len(enc)%4 != 0 { // trailing bits exist
		alt := enc[:len(enc)-1] + string(alpha[last^1])
		if _, err := ring(k).Open(ctr, envName, parts[0]+"."+parts[1]+"."+alt); !errors.Is(err, ErrCannotOpen) {
			t.Errorf("non-canonical base64 accepted: %v", err)
		}
	}
}

func TestDecodePublicRejectsLowOrderPoints(t *testing.T) {
	one := make([]byte, 32)
	one[0] = 1 // u = 1, order 4
	minusOne := make([]byte, 32)
	minusOne[0] = 0xec // u = p-1, order 4
	for i := 1; i < 31; i++ {
		minusOne[i] = 0xff
	}
	minusOne[31] = 0x7f
	for _, b := range [][]byte{one, minusOne} {
		if _, err := DecodePublic(base64.StdEncoding.EncodeToString(b)); err == nil {
			t.Errorf("low-order point %x accepted", b[:2])
		}
	}
	if _, err := DecodePublic(EncodePublic(mustKey(t).Public)); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRefusesLooseKeyFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes")
	}
	p := filepath.Join(t.TempDir(), "node.key")
	k := mustKey(t)
	if err := Save(p, k); err != nil {
		t.Fatal(err)
	}
	for _, m := range []os.FileMode{0o640, 0o604, 0o644} {
		os.Chmod(p, m)
		_, err := Load(p)
		if err == nil || !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "0"+strconvOct(m)) {
			t.Errorf("mode %v: err = %v", m, err)
		}
	}
	os.Chmod(p, 0o600)
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
}

func strconvOct(m os.FileMode) string { return fmt.Sprintf("%o", m) }

func TestFixedNamesAreDistinct(t *testing.T) {
	if RegistryPasswordName == BackupPasswordName || RegistryContainer == BackupContainer {
		t.Fatal("fixed binding names collide")
	}
}

// weakKeys are encodings no honest node holds: u=0, u=1, u=p-1, u=p+1 (the
// non-canonical spelling of 1) and a key with the top bit set (the same point
// as one without it, under a different key id).
func weakKeys(t *testing.T) map[string]PublicKey {
	t.Helper()
	out := map[string]PublicKey{}
	var k PublicKey
	out["u=0"] = k
	k = PublicKey{}
	k[0] = 1
	out["u=1"] = k
	k = PublicKey{}
	k[0] = 0xec
	for i := 1; i < 31; i++ {
		k[i] = 0xff
	}
	k[31] = 0x7f
	out["u=p-1"] = k
	k[0] = 0xee // p+1
	out["u=p+1"] = k
	k = mustKey(t).Public
	k[31] |= 0x80
	out["top bit set"] = k
	return out
}

func TestSealRefusesWeakKeys(t *testing.T) {
	for name, k := range weakKeys(t) {
		if _, err := Seal(k, ctr, envName, secretValue); err == nil {
			t.Errorf("Seal accepted %s", name)
		} else if strings.Contains(err.Error(), secretValue) {
			t.Errorf("error for %s holds the value", name)
		}
		if _, err := DecodePublic(EncodePublic(k)); err == nil {
			t.Errorf("DecodePublic accepted %s", name)
		}
	}
}

// SealedLen is the length of what Seal answers, for any value's length.
func TestSealedLen(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 2, 3, 47, 48, 1000, 64 << 10} {
		v, err := Seal(k.Public, "sg-acme-shop-web", "TOKEN", strings.Repeat("v", n))
		if err != nil {
			t.Fatal(err)
		}
		if got := SealedLen("sg-acme-shop-web", "TOKEN", n); got != len(v) {
			t.Errorf("SealedLen of %d bytes = %d, Seal answers %d", n, got, len(v))
		}
	}
}
