package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSignVerify(t *testing.T) {
	pubA, _ := genKey(t)
	pubB, privB := genKey(t)
	msg := []byte("hello release")
	sig := Sign(privB, msg)
	if !strings.HasSuffix(string(sig), "\n") {
		t.Fatal("signature must end with newline")
	}
	if err := VerifyAny([]ed25519.PublicKey{pubA, pubB}, msg, sig); err != nil {
		t.Fatalf("good signature refused: %v", err)
	}
	bad := append([]byte(nil), msg...)
	bad[0] ^= 1
	if VerifyAny([]ed25519.PublicKey{pubA, pubB}, bad, sig) == nil {
		t.Fatal("flipped message accepted")
	}
	flipped := []byte(string(sig))
	if flipped[3] == 'A' {
		flipped[3] = 'B'
	} else {
		flipped[3] = 'A'
	}
	if VerifyAny([]ed25519.PublicKey{pubB}, msg, flipped) == nil {
		t.Fatal("flipped signature accepted")
	}
	if VerifyAny([]ed25519.PublicKey{pubB}, msg, sig[:20]) == nil {
		t.Fatal("truncated signature accepted")
	}
	if VerifyAny([]ed25519.PublicKey{pubA}, msg, sig) == nil {
		t.Fatal("signer absent from key list accepted")
	}
	if VerifyAny(nil, msg, sig) == nil {
		t.Fatal("empty key list accepted")
	}
}

func TestKeyEncoding(t *testing.T) {
	pub, priv := genKey(t)
	pubs, err := ParsePublicKeys([]byte("# comment\n\n" + EncodePublicKey(pub) + "\n"))
	if err != nil || len(pubs) != 1 || !pubs[0].Equal(pub) {
		t.Fatalf("public round trip: %v", err)
	}
	p, err := ParsePrivateKey([]byte(EncodePrivateKey(priv) + "\n"))
	if err != nil || !p.Equal(priv) {
		t.Fatalf("private round trip: %v", err)
	}
	if _, err := ParsePublicKeys([]byte("notbase64!!\n")); err == nil {
		t.Fatal("garbage public key accepted")
	}
	if _, err := ParsePublicKeys([]byte(EncodePrivateKey(priv))); err == nil {
		t.Fatal("private key accepted as public")
	}
	if _, err := ParsePrivateKey([]byte(EncodePublicKey(pub))); err == nil {
		t.Fatal("public key accepted as private")
	}
}

func TestVerifyReleaseChain(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	_, otherPriv := genKey(t)
	sigPub, sigPriv := genKey(t)
	bundle := []byte(EncodePublicKey(sigPub) + "\n")
	sums := Sums{"a": strings.Repeat("a", 64)}.Bytes()
	roots := []ed25519.PublicKey{rootPub}

	got, err := VerifyRelease(roots, bundle, Sign(rootPriv, bundle), sums, Sign(sigPriv, sums))
	if err != nil || got["a"] != strings.Repeat("a", 64) {
		t.Fatalf("good chain: %v %v", got, err)
	}
	if _, err := VerifyRelease(roots, bundle, Sign(otherPriv, bundle), sums, Sign(sigPriv, sums)); err == nil {
		t.Fatal("bundle signed by non-root accepted")
	}
	_, strangerPriv := genKey(t)
	if _, err := VerifyRelease(roots, bundle, Sign(rootPriv, bundle), sums, Sign(strangerPriv, sums)); err == nil {
		t.Fatal("sums signed by key outside bundle accepted")
	}
	if _, err := VerifyRelease(roots, bundle, Sign(rootPriv, bundle), sums, Sign(rootPriv, sums)); err == nil {
		t.Fatal("sums signed by root directly accepted")
	}
}

func TestOneLineFormats(t *testing.T) {
	pub, priv := genKey(t)
	sig := string(Sign(priv, []byte("m")))
	split := sig[:20] + "\n" + sig[20:]
	if VerifyAny([]ed25519.PublicKey{pub}, []byte("m"), []byte(split)) == nil {
		t.Fatal("two-line signature accepted")
	}
	pk := EncodePrivateKey(priv)
	if _, err := ParsePrivateKey([]byte(pk[:30] + "\n" + pk[30:] + "\n")); err == nil {
		t.Fatal("two-line private key accepted")
	}
	if _, err := ParsePrivateKey([]byte(pk + "\n\n")); err == nil {
		t.Fatal("extra newline accepted")
	}
}
