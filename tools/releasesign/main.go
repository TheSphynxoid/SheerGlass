// Command releasesign is the release tool used by CI and the key ceremony. It
// is not shipped. It never prints a private key: keygen prints only the public
// key, and sign reads the private key from an environment variable.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "releasesign:", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: releasesign keygen|sign-keys|dist|sign|verify|patch-rule|branch-rule|notice-rule|notice-notes|is-latest|advisory|advisory-check ...")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "keygen":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: keygen <out-prefix>")
		}
		return keygen(fs.Arg(0), stdout)
	case "sign-keys":
		rootKey := fs.String("root-key", "", "root private key file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *rootKey == "" || fs.NArg() != 1 {
			return errors.New("usage: sign-keys --root-key <file> <signing-keys.pub>")
		}
		kb, err := os.ReadFile(*rootKey)
		if err != nil {
			return errors.New("cannot read the root key file")
		}
		return signFile(kb, fs.Arg(0))
	case "dist":
		version := fs.String("version", "", "release version vX.Y.Z")
		commit := fs.String("commit", "", "git commit (40 hex)")
		schema := fs.Int("schema", 0, "database schema version")
		dir := fs.String("dir", "", "dist directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *dir == "" {
			return errors.New("usage: dist --version vX.Y.Z --commit <sha> --schema N --dir <dist>")
		}
		return dist(*dir, *version, *commit, *schema)
	case "sign":
		keyEnv := fs.String("key-env", "", "name of the environment variable holding the private key")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *keyEnv == "" || fs.NArg() != 1 {
			return errors.New("usage: sign --key-env NAME <file>")
		}
		v := getenv(*keyEnv)
		if v == "" {
			return fmt.Errorf("environment variable %s is empty or unset", *keyEnv)
		}
		return signFile([]byte(v), fs.Arg(0))
	case "verify":
		dir := fs.String("dir", "", "dist directory")
		version := fs.String("version", "", "expected release version vX.Y.Z")
		commit := fs.String("commit", "", "expected git commit (optional)")
		old := fs.Bool("allow-no-notice", false, "accept a release without "+noticeAsset+" (one from before v0.19.0)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *dir == "" || *version == "" {
			return errors.New("usage: verify --dir <dist> --version vX.Y.Z [--commit <sha>] [--allow-no-notice]")
		}
		roots := release.DefaultRootKeys()
		if len(roots) == 0 {
			return errors.New("no root keys are built in (internal/release/rootkeys.txt is empty)")
		}
		return verifyDir(*dir, roots, *version, *commit, *old)
	case "advisory", "advisory-check":
		id := fs.String("id", "", "the fix's id in "+noticeFile)
		dir := fs.String("dir", ".", "git checkout whose "+noticeFile+" to read")
		var what, step, github, releases *string
		if args[0] == "advisory" {
			what = fs.String("print", "request", "request, publish, text, repo, ghsa or fixed")
		} else {
			step = fs.String("for", "", "new, lists, draft, publish or check")
			github = fs.String("github", "", "file with GitHub's answer")
			releases = fs.String("releases", "", "folder with the fixed releases")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *id == "" {
			return fmt.Errorf("usage: %s --id SG-YYYY-NNN [--dir <repo>] ... (see scripts/advisory.sh)", args[0])
		}
		if args[0] == "advisory" {
			return printAdvisory(*dir, *id, *what, stdout)
		}
		return checkAdvisory(*dir, *id, *step, *github, *releases, stdout, stderr)
	case "patch-rule", "branch-rule", "notice-rule", "notice-notes", "is-latest":
		tag := fs.String("tag", "", "release tag vX.Y.Z")
		dir := fs.String("dir", ".", "git checkout to inspect")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 || *tag == "" {
			return fmt.Errorf("usage: %s --tag vX.Y.Z [--dir <repo>]", args[0])
		}
		if !release.ValidVersion(*tag) {
			return fmt.Errorf("%q is not a release tag vMAJOR.MINOR.PATCH", *tag)
		}
		return tagCommand(args[0], *dir, *tag, getenv, stdout, stderr)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func keygen(prefix string, stdout io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pubLine := release.EncodePublicKey(pub)
	if err := writeNew(prefix+".pub", []byte(pubLine+"\n"), 0o644); err != nil {
		return err
	}
	if err := writeNew(prefix+".key", []byte(release.EncodePrivateKey(priv)+"\n"), 0o600); err != nil {
		os.Remove(prefix + ".pub")
		return err
	}
	fmt.Fprintln(stdout, pubLine)
	return nil
}

func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// signFile signs the contents of file with the private key text keyText and
// writes file+".sig". Errors never include keyText.
func signFile(keyText []byte, file string) error {
	priv, err := release.ParsePrivateKey(keyText)
	if err != nil {
		return err
	}
	msg, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return os.WriteFile(file+".sig", release.Sign(priv, msg), 0o644)
}

func dist(dir, version, commit string, schema int) error {
	m := release.Manifest{Version: version, Commit: commit, Schema: schema}
	mb, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err := release.ParseManifest(mb); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "release.json"), mb, 0o644); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	sums := release.Sums{}
	for _, e := range entries {
		name := e.Name()
		if name == "SHA256SUMS" || name == "SHA256SUMS.sig" {
			continue
		}
		if !e.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		if !release.ValidName(name) {
			return fmt.Errorf("file name %q is outside the allowed pattern", name)
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		sums[name] = hex.EncodeToString(h.Sum(nil))
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), sums.Bytes(), 0o644)
}

// patchRule refuses a patch release (vX.Y.Z with Z > 0) that changes the
// database migrations since vX.Y.0, so a patch never needs a schema change.
func patchRule(dir, tag string) error {
	i := strings.LastIndex(tag, ".")
	patch, err := strconv.Atoi(tag[i+1:])
	if err != nil {
		return fmt.Errorf("%q is not a release tag vMAJOR.MINOR.PATCH", tag)
	}
	if patch == 0 {
		return nil
	}
	base := tag[:i] + ".0"
	cmd := exec.Command("git", "diff", "--quiet", base, tag, "--", "internal/store/migrations")
	cmd.Dir = dir
	err = cmd.Run()
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return fmt.Errorf("a patch release may not carry a database migration (%s changes internal/store/migrations since %s)", tag, base)
	}
	return fmt.Errorf("git diff %s %s: %w", base, tag, err)
}

// verifyDir checks a signed dist directory the way a box will: the bundle is
// signed by a root key, SHA256SUMS by a bundle key, every file matches its sum
// (and no file is unlisted), and release.json parses. The security notice
// must be there and parse too; with noNotice it may be missing.
func verifyDir(dir string, roots []ed25519.PublicKey, version, commit string, noNotice bool) error {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	var files [4][]byte
	for i, n := range []string{"signing-keys.pub", "signing-keys.pub.sig", "SHA256SUMS", "SHA256SUMS.sig"} {
		b, err := read(n)
		if err != nil {
			return err
		}
		files[i] = b
	}
	sums, err := release.VerifyRelease(roots, files[0], files[1], files[2], files[3])
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	seen := 0
	for _, e := range entries {
		name := e.Name()
		if name == "SHA256SUMS" || name == "SHA256SUMS.sig" {
			continue
		}
		want, ok := sums[name]
		if !ok {
			return fmt.Errorf("%s is not listed in SHA256SUMS", name)
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != want {
			return fmt.Errorf("%s does not match SHA256SUMS", name)
		}
		seen++
	}
	if seen != len(sums) {
		return errors.New("SHA256SUMS lists a file that is not in the directory")
	}
	mb, err := read("release.json")
	if err != nil {
		return err
	}
	m, err := release.ParseManifest(mb)
	if err != nil {
		return err
	}
	if m.Version != version {
		return fmt.Errorf("release.json version is %s, expected %s", m.Version, version)
	}
	if commit != "" && m.Commit != commit {
		return fmt.Errorf("release.json commit is %s, expected %s", m.Commit, commit)
	}
	// Every file in the directory is listed and matches by now.
	nb, err := read(noticeAsset)
	if errors.Is(err, os.ErrNotExist) && noNotice {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = release.ParseNotice(nb)
	return err
}
