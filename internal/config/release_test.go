package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

func testKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return release.EncodePublicKey(pub)
}

func TestLoadRelease(t *testing.T) {
	k := testKey(t)
	// Defaults: only the keys given.
	r, err := LoadRelease(write(t, "root_keys:\n  - "+k+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Repo != release.DefaultRepo || r.APIURL != DefaultReleaseAPIURL || r.TokenFile != "" || len(r.RootKeys) != 1 {
		t.Fatalf("defaults = %+v", r)
	}
	keys, err := r.Keys()
	if err != nil || len(keys) != 1 || release.EncodePublicKey(keys[0]) != k {
		t.Fatalf("keys = %v %v", keys, err)
	}
	r, err = LoadRelease(write(t, "repo: me/fork\napi_url: http://127.0.0.1:9999\ntoken_file: /etc/sheerglass/release.token\nroot_keys: ["+k+", "+testKey(t)+"]\n"))
	if err != nil || r.Repo != "me/fork" || r.APIURL != "http://127.0.0.1:9999" || r.TokenFile != "/etc/sheerglass/release.token" || len(r.RootKeys) != 2 {
		t.Fatalf("set = %+v %v", r, err)
	}

	for name, body := range map[string]string{
		"empty file":        "",
		"no keys":           "repo: me/x\n",
		"empty key list":    "root_keys: []\n",
		"bad key":           "root_keys: [notakey]\n",
		"short key":         "root_keys: [" + k[:20] + "]\n",
		"private-size key":  "root_keys: [" + strings.Repeat("A", 86) + "==]\n",
		"comment as key":    "root_keys: ['# " + k + "']\n",
		"unknown field":     "root_keys: [" + k + "]\nroot_key: [" + k + "]\n",
		"http api":          "api_url: http://api.github.com\nroot_keys: [" + k + "]\n",
		"ftp api":           "api_url: ftp://api.github.com\nroot_keys: [" + k + "]\n",
		"no host":           "api_url: https://\nroot_keys: [" + k + "]\n",
		"userinfo in api":   "api_url: https://user:secret@api.github.com\nroot_keys: [" + k + "]\n",
		"bad repo":          "repo: ../../x\nroot_keys: [" + k + "]\n",
		"repo without name": "repo: owner\nroot_keys: [" + k + "]\n",
		"relative token":    "token_file: release.token\nroot_keys: [" + k + "]\n",
	} {
		r, err := LoadRelease(write(t, body))
		if err == nil {
			t.Errorf("%s: accepted: %+v", name, r)
			continue
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: error carries the URL's password: %v", name, err)
		}
	}
	if _, err := LoadRelease(write(t, "root_keys: [x]\n") + ".missing"); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestDefaultReleaseLoadsBack(t *testing.T) {
	b, err := DefaultReleaseYAML()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "\n# token_file: /etc/sheerglass/release.token\n") {
		t.Fatalf("no commented token_file line:\n%s", s)
	}
	r, err := LoadRelease(write(t, s))
	if err != nil {
		t.Fatalf("the defaults do not load: %v\n%s", err, s)
	}
	if r.Repo != release.DefaultRepo || r.APIURL != DefaultReleaseAPIURL || r.TokenFile != "" {
		t.Fatalf("defaults = %+v", r)
	}
	want := release.DefaultRootKeys()
	keys, err := r.Keys()
	if err != nil || len(keys) != len(want) || len(want) == 0 {
		t.Fatalf("keys = %d, want %d (%v)", len(keys), len(want), err)
	}
	for i := range want {
		if !keys[i].Equal(want[i]) {
			t.Fatalf("key %d differs", i)
		}
	}
}

// A YAML error quotes part of the offending value; a token pasted into the
// wrong key must not reach the error.
func TestLoadReleaseErrorsCarryNoValues(t *testing.T) {
	const tok = "ghp_SECRETtoken0123456789"
	k := testKey(t)
	for name, c := range map[string]struct{ body, want string }{
		"token as root_keys":   {"root_keys: " + tok + "\n", "line 1"},
		"token as repo list":   {"repo: [" + tok + "]\nroot_keys: [" + k + "]\n", "line 1"},
		"token as unknown key": {"root_keys: [" + k + "]\n" + tok + ": x\n", "unknown key at line 2"},
		"token in bad syntax":  {"root_keys: [" + k + "]\ntoken_file: \"" + tok + "\n", "invalid YAML"},
	} {
		_, err := LoadRelease(write(t, c.body))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "ghp_") || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: error carries the value: %v", name, err)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestLoadReleaseRefusesDotRepoParts(t *testing.T) {
	k := testKey(t)
	for _, repo := range []string{"./x", "../x", "x/.", "x/..", "./.."} {
		if _, err := LoadRelease(write(t, "repo: \""+repo+"\"\nroot_keys: ["+k+"]\n")); err == nil {
			t.Errorf("repo %q accepted", repo)
		}
	}
	if _, err := LoadRelease(write(t, "repo: a.b/c..d\nroot_keys: ["+k+"]\n")); err != nil {
		t.Errorf("dots inside a name refused: %v", err)
	}
}
