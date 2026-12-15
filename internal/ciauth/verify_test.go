package ciauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

const testAudience = "https://box.example.net/ci"

// The fixture's iat; the fake clock starts 30 s after it.
const fixtureIAT = 1797000600

var (
	keysOnce         sync.Once
	keyA, keyB, weak *rsa.PrivateKey
)

// testKeys generates the test's RSA keys once per process: two of 2048
// bits and one of 1024 (under the floor, so ignored when published).
func testKeys(t *testing.T) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		for _, k := range []struct {
			to   **rsa.PrivateKey
			bits int
		}{{&keyA, 2048}, {&keyB, 2048}, {&weak, 1024}} {
			if *k.to, err = rsa.GenerateKey(rand.Reader, k.bits); err != nil {
				panic(err)
			}
		}
	})
}

// fakeIssuer serves GitHub's discovery document (the recorded shape, with
// its URLs rewritten to the fake) and a JWKS of the keys published on it.
type fakeIssuer struct {
	srv       *httptest.Server
	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	discovery []byte
	discHits  atomic.Int64
	jwksHits  atomic.Int64
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{keys: map[string]*rsa.PublicKey{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.discHits.Add(1)
		f.mu.Lock()
		doc := f.discovery
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write(doc)
	})
	mux.HandleFunc("GET /.well-known/jwks", func(w http.ResponseWriter, r *http.Request) {
		f.jwksHits.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		var set struct {
			Keys []map[string]string `json:"keys"`
		}
		for kid, k := range f.keys {
			set.Keys = append(set.Keys, map[string]string{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(set)
	})
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	raw, err := os.ReadFile("testdata/github-openid-configuration.json")
	if err != nil {
		t.Fatal(err)
	}
	f.setDiscovery(bytes.ReplaceAll(raw, []byte(GitHubIssuer), []byte(f.srv.URL)))
	return f
}

func (f *fakeIssuer) setDiscovery(doc []byte) {
	f.mu.Lock()
	f.discovery = doc
	f.mu.Unlock()
}

func (f *fakeIssuer) publish(kid string, k *rsa.PublicKey) {
	f.mu.Lock()
	f.keys[kid] = k
	f.mu.Unlock()
}

func (f *fakeIssuer) fetches() int64 { return f.discHits.Load() + f.jwksHits.Load() }

// verifier is a Verifier on the fake issuer for GitHub's issuer, and the
// fake clock it reads.
func (f *fakeIssuer) verifier() (*Verifier, *clock.Fake) {
	clk := clock.NewFake(time.Unix(fixtureIAT+30, 0).UTC())
	return NewVerifier(map[string]string{GitHubIssuer: f.srv.URL}, f.srv.Client(), clk), clk
}

// fixtureClaims reads the recorded push claim set, numbers kept as written.
func fixtureClaims(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/claims-push.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var c map[string]any
	if err := d.Decode(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

// claimsAt is the fixture with its times moved to iat (nbf 10 minutes
// before, exp 5 minutes after, as GitHub issues them).
func claimsAt(t *testing.T, iat time.Time) map[string]any {
	c := fixtureClaims(t)
	c["iat"] = iat.Unix()
	c["nbf"] = iat.Add(-10 * time.Minute).Unix()
	c["exp"] = iat.Add(5 * time.Minute).Unix()
	return c
}

func header(kid string) map[string]any {
	return map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid, "x5t": "ignored"}
}

func seg(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// sign makes a compact JWS of claims under header, RS256 with key.
func sign(t *testing.T, key *rsa.PrivateKey, hdr, claims map[string]any) string {
	t.Helper()
	input := seg(t, hdr) + "." + seg(t, claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func refusalCheck(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Check
	}
	return ""
}

// assertTokenAbsent fails if err's text carries any part of raw.
func assertTokenAbsent(t *testing.T, err error, raw string) {
	t.Helper()
	if err == nil {
		return
	}
	texts := []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)}
	for _, part := range append(strings.Split(raw, "."), raw) {
		if len(part) < 8 {
			continue
		}
		for _, s := range texts {
			if strings.Contains(s, part) {
				t.Errorf("error %q carries part of the token", s)
			}
		}
	}
}

func TestVerifyGood(t *testing.T) {
	testKeys(t)
	f := newFakeIssuer(t)
	f.publish("k1", &keyA.PublicKey)
	v, _ := f.verifier()
	raw := sign(t, keyA, header("k1"), fixtureClaims(t))

	got, err := v.Verify(context.Background(), raw, testAudience)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want := Claims{
		Issuer:            GitHubIssuer,
		Subject:           "repo:acme/shop:environment:production",
		Audience:          testAudience,
		JTI:               "6f1c2a7e-3b9d-4c51-8e2f-0a7d5b3c9e14",
		IssuedAt:          time.Unix(1797000600, 0),
		NotBefore:         time.Unix(1797000000, 0),
		Expiry:            time.Unix(1797000900, 0),
		Ref:               "refs/heads/main",
		RefType:           "branch",
		SHA:               "3f9a1c7e5b2d8f0a4c6e9b1d3f5a7c9e2b4d6f80",
		Repository:        "acme/shop",
		RepositoryID:      "51000001",
		RepositoryOwner:   "acme",
		RepositoryOwnerID: "41000001",
		WorkflowRef:       "acme/shop/.github/workflows/deploy.yml@refs/heads/main",
		JobWorkflowRef:    "acme/shop/.github/workflows/deploy.yml@refs/heads/main",
		JobWorkflowSHA:    "3f9a1c7e5b2d8f0a4c6e9b1d3f5a7c9e2b4d6f80",
		Environment:       "production",
		EventName:         "push",
		RunID:             "9100000001",
		RunAttempt:        "1",
		RunnerEnvironment: "github-hosted",
		Actor:             "octo-dev",
		ActorID:           "61000001",
	}
	for name, p := range map[string][2]time.Time{
		"IssuedAt": {got.IssuedAt, want.IssuedAt}, "NotBefore": {got.NotBefore, want.NotBefore}, "Expiry": {got.Expiry, want.Expiry},
	} {
		if !p[0].Equal(p[1]) {
			t.Errorf("%s = %v, want %v", name, p[0], p[1])
		}
	}
	got.IssuedAt, got.NotBefore, got.Expiry = time.Time{}, time.Time{}, time.Time{}
	want.IssuedAt, want.NotBefore, want.Expiry = time.Time{}, time.Time{}, time.Time{}
	if got != want {
		t.Errorf("claims:\n got %+v\nwant %+v", got, want)
	}

	// Concurrent checks share the cache (run under -race).
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := v.Verify(context.Background(), raw, testAudience); err != nil {
				t.Errorf("concurrent Verify: %v", err)
			}
		})
	}
	wg.Wait()
	if n := f.jwksHits.Load(); n != 1 {
		t.Errorf("JWKS fetched %d times, want 1", n)
	}
}

func TestVerifyNumericClaims(t *testing.T) {
	testKeys(t)
	f := newFakeIssuer(t)
	f.publish("k1", &keyA.PublicKey)
	v, _ := f.verifier()
	c := fixtureClaims(t)
	c["repository_id"] = json.Number("51000001")
	c["run_attempt"] = 2
	got, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), c), testAudience)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.RepositoryID != "51000001" || got.RunAttempt != "2" {
		t.Errorf("RepositoryID %q RunAttempt %q, want 51000001 and 2", got.RepositoryID, got.RunAttempt)
	}
	c["repository_id"] = 5.1e7 + 0.5
	_, err = v.Verify(context.Background(), sign(t, keyA, header("k1"), c), testAudience)
	if refusalCheck(err) != "claims" {
		t.Errorf("a fractional repository_id: err = %v, want claims", err)
	}
}

func TestRefusalChecks(t *testing.T) {
	testKeys(t)
	now := time.Unix(fixtureIAT+30, 0)
	good := func(t *testing.T) (map[string]any, map[string]any) { return header("k1"), claimsAt(t, now) }
	rows := []struct {
		name    string
		check   string
		noFetch bool
		token   func(t *testing.T) string
		aud     string
	}{
		{name: "size", check: "size", noFetch: true, token: func(t *testing.T) string { return strings.Repeat("a", MaxJWT+1) }},
		{name: "alg HS256", check: "alg", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			h["alg"] = "HS256"
			return sign(t, keyA, h, c)
		}},
		{name: "alg none", check: "alg", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			h["alg"] = "none"
			return seg(t, h) + "." + seg(t, c) + "."
		}},
		{name: "alg RS512", check: "alg", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			h["alg"] = "RS512"
			return sign(t, keyA, h, c)
		}},
		{name: "typ at+jwt", check: "alg", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			h["typ"] = "at+jwt"
			return sign(t, keyA, h, c)
		}},
		{name: "crit header", check: "alg", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			h["crit"] = []string{"b64"}
			return sign(t, keyA, h, c)
		}},
		{name: "two segments", check: "alg", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			return seg(t, h) + "." + seg(t, c)
		}},
		{name: "no kid", check: "kid", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			delete(h, "kid")
			return sign(t, keyA, h, c)
		}},
		{name: "unknown issuer", check: "issuer", noFetch: true, token: func(t *testing.T) string {
			h, c := good(t)
			c["iss"] = "https://evil.example.net"
			return sign(t, keyA, h, c)
		}},
		{name: "unknown kid", check: "keys", token: func(t *testing.T) string {
			h, c := good(t)
			h["kid"] = "k9"
			return sign(t, keyA, h, c)
		}},
		{name: "key under 2048 bits", check: "keys", token: func(t *testing.T) string {
			h, c := good(t)
			h["kid"] = "weak"
			return sign(t, weak, h, c)
		}},
		{name: "bad signature", check: "signature", token: func(t *testing.T) string {
			h, c := good(t)
			return sign(t, keyB, h, c)
		}},
		{name: "changed payload", check: "signature", token: func(t *testing.T) string {
			h, c := good(t)
			raw := sign(t, keyA, h, c)
			c["repository"] = "acme/other"
			parts := strings.Split(raw, ".")
			return parts[0] + "." + seg(t, c) + "." + parts[2]
		}},
		{name: "other audience", check: "audience", token: func(t *testing.T) string {
			h, c := good(t)
			c["aud"] = "https://other.example.net/ci"
			return sign(t, keyA, h, c)
		}},
		{name: "audience array", check: "audience", token: func(t *testing.T) string {
			h, c := good(t)
			c["aud"] = []string{testAudience}
			return sign(t, keyA, h, c)
		}},
		{name: "GitHub's default audience", check: "audience", token: func(t *testing.T) string {
			h, c := good(t)
			c["aud"] = "https://github.com/acme"
			return sign(t, keyA, h, c)
		}},
		{name: "no audience configured", check: "audience", aud: "-", token: func(t *testing.T) string {
			h, c := good(t)
			c["aud"] = ""
			return sign(t, keyA, h, c)
		}},
		{name: "expired", check: "time", token: func(t *testing.T) string {
			h, c := good(t)
			c["iat"] = now.Add(-5 * time.Minute).Unix()
			c["exp"] = now.Add(-time.Second).Unix()
			return sign(t, keyA, h, c)
		}},
		{name: "lifetime 16 minutes", check: "time", token: func(t *testing.T) string {
			h, c := good(t)
			c["iat"] = now.Add(-time.Minute).Unix()
			c["exp"] = now.Add(15 * time.Minute).Unix()
			return sign(t, keyA, h, c)
		}},
		{name: "no exp", check: "time", token: func(t *testing.T) string {
			h, c := good(t)
			delete(c, "exp")
			return sign(t, keyA, h, c)
		}},
		{name: "no iat", check: "time", token: func(t *testing.T) string {
			h, c := good(t)
			delete(c, "iat")
			return sign(t, keyA, h, c)
		}},
		{name: "no jti", check: "claims", token: func(t *testing.T) string {
			h, c := good(t)
			delete(c, "jti")
			return sign(t, keyA, h, c)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			f := newFakeIssuer(t)
			f.publish("k1", &keyA.PublicKey)
			f.publish("weak", &weak.PublicKey)
			v, _ := f.verifier()
			aud := testAudience
			if row.aud == "-" {
				aud = ""
			}
			raw := row.token(t)
			_, err := v.Verify(context.Background(), raw, aud)
			if got := refusalCheck(err); got != row.check {
				t.Fatalf("err = %v, want a refusal at %s", err, row.check)
			}
			if want := "ci: refused at " + row.check; err.Error() != want {
				t.Errorf("Error() = %q, want %q", err.Error(), want)
			}
			if row.noFetch && f.fetches() != 0 {
				t.Errorf("%d fetches before the issuer was trusted, want 0", f.fetches())
			}
			assertTokenAbsent(t, err, raw)
		})
	}
}

func TestClockSkewWindow(t *testing.T) {
	testKeys(t)
	f := newFakeIssuer(t)
	f.publish("k1", &keyA.PublicKey)
	v, clk := f.verifier()
	now := clk.Now()
	verify := func(c map[string]any) error {
		_, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), c), testAudience)
		return err
	}

	if err := verify(claimsAt(t, now.Add(30*time.Second))); err != nil {
		t.Errorf("iat 30 s ahead: %v, want verified", err)
	}
	if err := verify(claimsAt(t, now.Add(90*time.Second))); refusalCheck(err) != "time" {
		t.Errorf("iat 90 s ahead: err = %v, want time", err)
	}
	c := claimsAt(t, now)
	c["nbf"] = now.Add(59 * time.Second).Unix()
	if err := verify(c); err != nil {
		t.Errorf("nbf 59 s ahead: %v, want verified", err)
	}
	c["nbf"] = now.Add(61 * time.Second).Unix()
	if err := verify(c); refusalCheck(err) != "time" {
		t.Errorf("nbf 61 s ahead: err = %v, want time", err)
	}
}

func TestKeyRotationRefetchOncePerMinute(t *testing.T) {
	testKeys(t)

	t.Run("a flood of unknown kids", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.publish("k1", &keyA.PublicKey)
		v, clk := f.verifier()
		if _, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), claimsAt(t, clk.Now())), testAudience); err != nil {
			t.Fatalf("first Verify: %v", err)
		}
		clk.Advance(61 * time.Second)
		c := claimsAt(t, clk.Now())
		for i := range 1000 {
			if i%100 == 0 {
				clk.Advance(5 * time.Second) // all within one minute
			}
			kid := fmt.Sprintf("random-%d-%x", i, i*7919)
			_, err := v.Verify(context.Background(), sign(t, keyA, header(kid), c), testAudience)
			if refusalCheck(err) != "keys" {
				t.Fatalf("token %d with kid %s: err = %v, want keys", i, kid, err)
			}
		}
		if n := f.jwksHits.Load(); n != 2 {
			t.Errorf("JWKS fetched %d times, want 2 (the first and one refetch)", n)
		}
	})

	t.Run("a new real key", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.publish("k1", &keyA.PublicKey)
		v, clk := f.verifier()
		if _, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), claimsAt(t, clk.Now())), testAudience); err != nil {
			t.Fatalf("first Verify: %v", err)
		}
		f.publish("k2", &keyB.PublicKey)
		clk.Advance(61 * time.Second)
		if _, err := v.Verify(context.Background(), sign(t, keyB, header("k2"), claimsAt(t, clk.Now())), testAudience); err != nil {
			t.Errorf("token with the new kid 61 s later: %v, want verified", err)
		}
		if n := f.jwksHits.Load(); n != 2 {
			t.Errorf("JWKS fetched %d times, want 2", n)
		}
	})

	t.Run("a new key within the minute waits", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.publish("k1", &keyA.PublicKey)
		v, clk := f.verifier()
		if _, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), claimsAt(t, clk.Now())), testAudience); err != nil {
			t.Fatalf("first Verify: %v", err)
		}
		f.publish("k2", &keyB.PublicKey)
		clk.Advance(30 * time.Second)
		raw := sign(t, keyB, header("k2"), claimsAt(t, clk.Now()))
		if _, err := v.Verify(context.Background(), raw, testAudience); refusalCheck(err) != "keys" {
			t.Errorf("new kid 30 s after a fetch: err = %v, want keys", err)
		}
		clk.Advance(31 * time.Second)
		if _, err := v.Verify(context.Background(), raw, testAudience); err != nil {
			t.Errorf("new kid 61 s after a fetch: %v, want verified", err)
		}
	})

	t.Run("the cache lasts an hour", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.publish("k1", &keyA.PublicKey)
		v, clk := f.verifier()
		verify := func() {
			t.Helper()
			if _, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), claimsAt(t, clk.Now())), testAudience); err != nil {
				t.Fatalf("Verify at %v: %v", clk.Now(), err)
			}
		}
		verify()
		clk.Advance(59 * time.Minute)
		verify()
		if n := f.fetches(); n != 2 {
			t.Errorf("fetches at +59 m: %d, want 2 (discovery and JWKS once)", n)
		}
		clk.Advance(time.Minute + time.Second)
		verify()
		if d, j := f.discHits.Load(), f.jwksHits.Load(); d != 2 || j != 2 {
			t.Errorf("after an hour: discovery %d, JWKS %d fetches, want 2 and 2", d, j)
		}
	})
}

func TestJWKSURIOnIssuerHost(t *testing.T) {
	testKeys(t)
	var otherHits atomic.Int64
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
	}))
	defer other.Close()

	for name, jwksURI := range map[string]string{
		"another host": other.URL + "/.well-known/jwks",
		"plain http":   "", // filled below: the issuer's own host over http
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIssuer(t)
			f.publish("k1", &keyA.PublicKey)
			if jwksURI == "" {
				jwksURI = strings.Replace(f.srv.URL, "https://", "http://", 1) + "/.well-known/jwks"
			}
			f.setDiscovery([]byte(fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, f.srv.URL, jwksURI)))
			v, clk := f.verifier()
			_, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), claimsAt(t, clk.Now())), testAudience)
			if refusalCheck(err) != "keys" {
				t.Errorf("err = %v, want keys", err)
			}
			if n := otherHits.Load(); n != 0 {
				t.Errorf("the other host was fetched %d times", n)
			}
			if n := f.jwksHits.Load(); n != 0 {
				t.Errorf("JWKS fetched %d times over plain http", n)
			}
		})
	}

	t.Run("discovery names another issuer", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.publish("k1", &keyA.PublicKey)
		f.setDiscovery([]byte(fmt.Sprintf(`{"issuer":"https://evil.example.net","jwks_uri":%q}`, f.srv.URL+"/.well-known/jwks")))
		v, clk := f.verifier()
		_, err := v.Verify(context.Background(), sign(t, keyA, header("k1"), claimsAt(t, clk.Now())), testAudience)
		if refusalCheck(err) != "keys" {
			t.Errorf("err = %v, want keys", err)
		}
	})
}

func TestRefusalNeverCarriesToken(t *testing.T) {
	testKeys(t)
	f := newFakeIssuer(t)
	f.publish("k1", &keyA.PublicKey)
	v, clk := f.verifier()
	now := clk.Now()
	tamper := []func(h, c map[string]any){
		func(h, c map[string]any) { h["alg"] = "HS256" },
		func(h, c map[string]any) { delete(h, "kid") },
		func(h, c map[string]any) { c["iss"] = "https://evil.example.net" },
		func(h, c map[string]any) { h["kid"] = "nope" },
		func(h, c map[string]any) { c["aud"] = "https://other.example.net/ci" },
		func(h, c map[string]any) { c["exp"] = now.Add(-time.Hour).Unix() },
		func(h, c map[string]any) { delete(c, "jti") },
	}
	for i, change := range tamper {
		h, c := header("k1"), claimsAt(t, now)
		change(h, c)
		raw := sign(t, keyA, h, c)
		_, err := v.Verify(context.Background(), raw, testAudience)
		var r *Refusal
		if !errors.As(err, &r) {
			t.Fatalf("case %d: err = %v, want a *Refusal", i, err)
		}
		if err.Error() != "ci: refused at "+r.Check {
			t.Errorf("case %d: Error() = %q", i, err.Error())
		}
		assertTokenAbsent(t, err, raw)
	}
	// A bad signature: the signature segment itself must not appear either.
	raw := sign(t, keyB, header("k1"), claimsAt(t, now))
	_, err := v.Verify(context.Background(), raw, testAudience)
	if refusalCheck(err) != "signature" {
		t.Fatalf("err = %v, want signature", err)
	}
	assertTokenAbsent(t, err, raw)
}

func TestProvenance(t *testing.T) {
	c := Claims{
		Issuer: GitHubIssuer, Repository: "acme/shop", RepositoryID: "51000001", Ref: "refs/heads/main",
		SHA: "3f9a1c7e5b2d8f0a4c6e9b1d3f5a7c9e2b4d6f80", WorkflowRef: "acme/shop/.github/workflows/deploy.yml@refs/heads/main",
		JobWorkflowRef: "acme/shop/.github/workflows/deploy.yml@refs/heads/main", Environment: "production",
		EventName: "push", RunID: "9100000001", RunAttempt: "2", RunnerEnvironment: "github-hosted",
		Actor: "octo-dev", ActorID: "61000001", JTI: "secret-ish", Audience: testAudience,
	}
	p := c.Provenance("deploy-shop")
	want := Provenance{
		Rule: "deploy-shop", Issuer: GitHubIssuer, Repository: "acme/shop", RepositoryID: "51000001",
		Ref: "refs/heads/main", SHA: c.SHA, WorkflowRef: c.WorkflowRef, JobWorkflowRef: c.JobWorkflowRef,
		Environment: "production", EventName: "push", RunID: "9100000001", RunAttempt: "2",
		RunnerEnvironment: "github-hosted", Actor: "octo-dev", ActorID: "61000001",
	}
	if p != want {
		t.Errorf("Provenance:\n got %+v\nwant %+v", p, want)
	}
	if got, want := p.RunURL(), "https://github.com/acme/shop/actions/runs/9100000001/attempts/2"; got != want {
		t.Errorf("RunURL = %q, want %q", got, want)
	}
	if got := (Provenance{Repository: "acme/shop"}).RunURL(); got != "" {
		t.Errorf("RunURL with no run = %q, want empty", got)
	}
}
