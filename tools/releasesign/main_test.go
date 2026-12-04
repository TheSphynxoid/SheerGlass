package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

func TestVerifyDir(t *testing.T) {
	root, rootPriv, _ := ed25519.GenerateKey(nil)
	sk, skPriv, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	put := func(n, c string) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("sheerglassd-linux-amd64", "bin")
	bundle := release.EncodePublicKey(sk) + "\n"
	put("signing-keys.pub", bundle)
	if err := os.WriteFile(filepath.Join(dir, "signing-keys.pub.sig"), release.Sign(rootPriv, []byte(bundle)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTool(t, nil, "dist", "--version", "v0.5.0", "--commit", strings.Repeat("a", 40), "--schema", "3", "--dir", dir); err != nil {
		t.Fatal(err)
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), release.Sign(skPriv, sums), 0o644); err != nil {
		t.Fatal(err)
	}
	roots := []ed25519.PublicKey{root}
	if err := verifyDir(dir, roots, "v0.5.0", ""); err != nil {
		t.Fatalf("good dist: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if err := verifyDir(dir, []ed25519.PublicKey{other}, "v0.5.0", ""); err == nil {
		t.Fatal("wrong root accepted")
	}
	put("sheerglassd-linux-amd64", "tampered")
	if err := verifyDir(dir, roots, "v0.5.0", ""); err == nil {
		t.Fatal("tampered binary accepted")
	}
	put("sheerglassd-linux-amd64", "bin")
	put("extra", "x")
	if err := verifyDir(dir, roots, "v0.5.0", ""); err == nil {
		t.Fatal("unlisted file accepted")
	}
	os.Remove(filepath.Join(dir, "extra"))
	if err := verifyDir(dir, roots, "v0.5.1", ""); err == nil {
		t.Fatal("wrong version accepted")
	}
	if err := verifyDir(dir, roots, "v0.5.0", strings.Repeat("b", 40)); err == nil {
		t.Fatal("wrong commit accepted")
	}
	if err := verifyDir(dir, roots, "v0.5.0", strings.Repeat("a", 40)); err != nil {
		t.Fatalf("right commit: %v", err)
	}
	os.Remove(filepath.Join(dir, "sheerglassd-linux-amd64"))
	if err := verifyDir(dir, roots, "v0.5.0", ""); err == nil {
		t.Fatal("a listed file missing from the directory was accepted")
	}
}

func runTool(t *testing.T, env map[string]string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	err := run(args, func(k string) string { return env[k] }, &out, &errb)
	return out.String(), errb.String(), err
}

func TestReleasesignDist(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"sheerglassd-linux-amd64", "sheerglass-linux-arm64", "signing-keys.pub"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c := strings.Repeat("b", 40)
	if _, _, err := runTool(t, nil, "dist", "--version", "v0.5.0", "--commit", c, "--schema", "14", "--dir", dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := release.ParseSums(b)
	if err != nil || len(s) != 4 {
		t.Fatalf("sums: %v %v", s, err)
	}
	if string(s.Bytes()) != string(b) {
		t.Fatal("SHA256SUMS not sorted")
	}
	for _, n := range []string{"release.json", "sheerglassd-linux-amd64", "sheerglass-linux-arm64", "signing-keys.pub"} {
		if _, ok := s[n]; !ok {
			t.Errorf("missing %s", n)
		}
	}
	mb, _ := os.ReadFile(filepath.Join(dir, "release.json"))
	if m, err := release.ParseManifest(mb); err != nil || m.Schema != 14 {
		t.Fatalf("manifest: %v", err)
	}
	// A name outside the pattern is refused.
	if err := os.WriteFile(filepath.Join(dir, "Bad Name"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTool(t, nil, "dist", "--version", "v0.5.0", "--commit", c, "--schema", "14", "--dir", dir); err == nil {
		t.Fatal("bad file name accepted")
	}
}

func TestReleasesignSignReadsOnlyEnv(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "k")
	out, errs, err := runTool(t, nil, "keygen", prefix)
	if err != nil {
		t.Fatal(err)
	}
	keyb, _ := os.ReadFile(prefix + ".key")
	priv := strings.TrimSpace(string(keyb))
	if strings.Contains(out+errs, priv) {
		t.Fatal("keygen printed the private key")
	}
	pubb, _ := os.ReadFile(prefix + ".pub")
	if !strings.Contains(out, strings.TrimSpace(string(pubb))) {
		t.Fatal("keygen did not print the public key")
	}
	fi, err := os.Stat(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if !isWindows() && fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("private key mode %v", fi.Mode())
	}
	file := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(file, []byte("data\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runTool(t, nil, "sign", "--key-env", "RELEASE_SIGNING_KEY", file); err == nil {
		t.Fatal("sign without env var succeeded")
	}
	// Garbage in the env var: error must not echo it.
	_, errs, err = runTool(t, map[string]string{"RELEASE_SIGNING_KEY": "SECRETGARBAGE"}, "sign", "--key-env", "RELEASE_SIGNING_KEY", file)
	if err == nil || strings.Contains(err.Error()+errs, "SECRETGARBAGE") {
		t.Fatalf("garbage key: %v", err)
	}
	out, errs, err = runTool(t, map[string]string{"RELEASE_SIGNING_KEY": priv}, "sign", "--key-env", "RELEASE_SIGNING_KEY", file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out+errs, priv) {
		t.Fatal("sign printed the private key")
	}
	sig, err := os.ReadFile(file + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	pubs, _ := release.ParsePublicKeys(pubb)
	if err := release.VerifyAny(pubs, []byte("data\n"), sig); err != nil {
		t.Fatal(err)
	}
	// The key is never taken from a flag.
	if _, _, err := runTool(t, nil, "sign", "--key", priv, file); err == nil {
		t.Fatal("--key flag accepted")
	}
}

func TestReleasesignSignKeys(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if _, _, err := runTool(t, nil, "keygen", root); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "signing-keys.pub")
	if err := os.WriteFile(bundle, []byte("# bundle\n"+strings.TrimSpace(readFile(t, root+".pub"))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTool(t, nil, "sign-keys", "--root-key", root+".key", bundle); err != nil {
		t.Fatal(err)
	}
	pubs, _ := release.ParsePublicKeys([]byte(readFile(t, root+".pub")))
	if err := release.VerifyAny(pubs, []byte(readFile(t, bundle)), []byte(readFile(t, bundle+".sig"))); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func isWindows() bool { return os.PathSeparator == '\\' }

func TestKeygenCleansUpOnFailure(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(prefix+".key", []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTool(t, nil, "keygen", prefix); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	if _, err := os.Stat(prefix + ".pub"); err == nil {
		t.Fatal(".pub left behind")
	}
	if readFile(t, prefix+".key") != "existing" {
		t.Fatal("existing key changed")
	}
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestPatchRule(t *testing.T) {
	dir := t.TempDir()
	mig := filepath.Join(dir, "internal", "store", "migrations")
	if err := os.MkdirAll(mig, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(mig, name), []byte("select 1;"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(msg string) {
		gitIn(t, dir, "add", "-A")
		gitIn(t, dir, "commit", "-m", msg)
	}
	gitIn(t, dir, "init", "-q")
	write("0001_a.sql")
	commit("one")
	gitIn(t, dir, "tag", "v1.2.0")
	if err := os.WriteFile(filepath.Join(dir, "x.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	commit("fix")
	gitIn(t, dir, "tag", "v1.2.1")
	write("0002_b.sql")
	commit("migration")
	gitIn(t, dir, "tag", "v1.2.2")
	gitIn(t, dir, "tag", "v1.3.0")

	check := func(tag string) error {
		_, _, err := runTool(t, nil, "patch-rule", "--dir", dir, "--tag", tag)
		return err
	}
	if err := check("v1.2.1"); err != nil {
		t.Fatalf("patch without migration: %v", err)
	}
	if err := check("v1.2.2"); err == nil || !strings.Contains(err.Error(), "a patch release may not carry a database migration") {
		t.Fatalf("patch with migration: %v", err)
	}
	if err := check("v1.3.0"); err != nil {
		t.Fatalf("minor with migration: %v", err)
	}
	if err := check("v1.2.0"); err != nil {
		t.Fatalf("x.y.0: %v", err)
	}
	if err := check("v1.4.1"); err == nil {
		t.Fatal("patch with no vX.Y.0 tag accepted")
	}
	if err := check("v1.2"); err == nil {
		t.Fatal("bad tag accepted")
	}
}
