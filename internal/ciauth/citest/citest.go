// Package citest is a fake GitHub Actions OIDC issuer, for the tests of
// packages that drive a CI deploy from outside internal/api (the CLI's).
// It serves the recorded discovery document and a JWKS of a key made in
// the test (never committed), and mints tokens with the recorded push
// token's claims. Only tests import it.
package citest

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
)

// The recorded push token's repository, owner and commit (invented ids,
// ../testdata/claims-push.json).
const (
	RepoID     = "51000001"
	OwnerID    = "41000001"
	Repository = "acme/shop"
	SHA        = "3f9a1c7e5b2d8f0a4c6e9b1d3f5a7c9e2b4d6f80"
	Workflow   = ".github/workflows/deploy.yml"
	kid        = "citest-key-1"
)

var (
	keyOnce sync.Once
	key     *rsa.PrivateKey
	keyErr  error
)

// testdata is the path of a file of ../testdata (internal/ciauth's), found
// from this source file so any package's tests can read it.
func testdata(t testing.TB, name string) []byte {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("citest: no caller information")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Issuer is GitHub Actions' OIDC issuer as a fake, over TLS.
type Issuer struct {
	srv *httptest.Server
	jti atomic.Int64
}

// NewIssuer starts the fake issuer; it stops when the test ends.
func NewIssuer(t testing.TB) *Issuer {
	t.Helper()
	keyOnce.Do(func() { key, keyErr = rsa.GenerateKey(rand.Reader, 2048) })
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	disc := testdata(t, "github-openid-configuration.json")
	iss := &Issuer{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(bytes.ReplaceAll(disc, []byte(ciauth.GitHubIssuer+"/.well-known/jwks"), []byte(iss.srv.URL+"/.well-known/jwks")))
	})
	mux.HandleFunc("GET /.well-known/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	iss.srv = httptest.NewTLSServer(mux)
	t.Cleanup(iss.srv.Close)
	return iss
}

// Issuers is the issuer table that points GitHub's iss at the fake
// (api.Options.CIIssuers).
func (i *Issuer) Issuers() map[string]string {
	return map[string]string{ciauth.GitHubIssuer: i.srv.URL}
}

// Client is an HTTP client that trusts the fake (api.Options.CIHTTP).
func (i *Issuer) Client() *http.Client { return i.srv.Client() }

// Mint is a token of the fake: the recorded push token's claims with a
// fresh jti, aud, iat at now, nbf 30 s before and exp five minutes on,
// and claims laid over them (a nil value removes the claim).
func (i *Issuer) Mint(t testing.TB, now time.Time, aud string, claims map[string]any) string {
	t.Helper()
	var cl map[string]any
	if err := json.Unmarshal(testdata(t, "claims-push.json"), &cl); err != nil {
		t.Fatal(err)
	}
	n := now.Unix()
	cl["jti"] = "citest-jti-" + strconv.FormatInt(i.jti.Add(1), 10)
	cl["iat"], cl["nbf"], cl["exp"] = n, n-30, n+300
	cl["aud"] = aud
	maps.Copy(cl, claims)
	for k, v := range claims {
		if v == nil {
			delete(cl, k)
		}
	}
	seg := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := seg(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid}) + "." + seg(cl)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
