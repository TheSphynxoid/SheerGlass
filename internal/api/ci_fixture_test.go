package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The CI fixture's public hostname, and so its tokens' audience.
const (
	ciBoxHost     = "box.example.net"
	ciBoxAudience = "https://" + ciBoxHost + "/ci"
	// The recorded token's repository (invented ids, claims-push.json).
	ciRepoID  = "51000001"
	ciOwnerID = "41000001"
	ciKid     = "ci-key-1"
)

var (
	ciKeysOnce        sync.Once
	ciKey, ciOtherKey *rsa.PrivateKey
)

// ciTestKeys generates the CI tests' RSA keys once per process (never
// committed).
func ciTestKeys() {
	ciKeysOnce.Do(func() {
		var err error
		if ciKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if ciOtherKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
}

// ciIssuer is GitHub Actions' OIDC issuer as a fake: the recorded
// discovery document (its jwks_uri pointed at the fake) and a JWKS of
// ciKey under ciKid. JWKS fetches are counted.
type ciIssuer struct {
	srv      *httptest.Server
	jwksHits atomic.Int64
}

func newCIIssuer(t *testing.T) *ciIssuer {
	t.Helper()
	ciTestKeys()
	iss := &ciIssuer{}
	raw, err := os.ReadFile("../ciauth/testdata/github-openid-configuration.json")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(bytes.ReplaceAll(raw, []byte(ciauth.GitHubIssuer+"/.well-known/jwks"), []byte(iss.srv.URL+"/.well-known/jwks")))
	})
	mux.HandleFunc("GET /.well-known/jwks", func(w http.ResponseWriter, r *http.Request) {
		iss.jwksHits.Add(1)
		k := ciKey.PublicKey
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": ciKid, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}}})
	})
	iss.srv = httptest.NewTLSServer(mux)
	t.Cleanup(iss.srv.Close)
	return iss
}

// ciFixture is a server whose CI deploys are verified against a fake
// issuer: public.mode direct with public.hostname box.example.net (so the
// audience is https://box.example.net/ci), the apps shop (a build service
// web) and blog, and the service's clock under the test's hand.
type ciFixture struct {
	f      *fixture
	clock  *testClock
	svc    *Service
	iss    *ciIssuer
	wake   chan struct{} // Options.CIWake
	sc     *store.Scoped // the organisation's, every app
	shopID string
	blogID string
	jti    atomic.Int64
}

// ciShopSpec is the app shop: one build service, web.
const ciShopSpec = `name: shop
services:
  web:
    build:
      context: .
    env:
      MODE: live
`

// ciDigest is a digest of 64 lowercase hex digits made from seed.
func ciDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ciShopImage is the default source's image of shop's web, by digest.
func ciShopImage(seed string) string { return "ghcr.io/example/shop-web@" + ciDigest(seed) }

func newCIFixture(t *testing.T, settings map[string]any) *ciFixture {
	t.Helper()
	ctx := context.Background()
	iss := newCIIssuer(t)
	clock := &testClock{t: time.Unix(1797000630, 0).UTC()}
	wake := make(chan struct{}, 1)
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Now = clock.Now
		c.CIWake = wake
		c.CIIssuers = map[string]string{ciauth.GitHubIssuer: iss.srv.URL}
		c.CIHTTP = iss.srv.Client()
		c.Settings["public.mode"] = "direct" // tunnel would need Cloudflare on; the audience is the same
		c.Settings["public.hostname"] = ciBoxHost
		for k, v := range settings {
			c.Settings[k] = v
		}
	})
	if _, err := f.owner.Deploy(ctx, "shop", ciShopSpec, map[string]string{"web": ciShopImage("v1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	c := &ciFixture{f: f, clock: clock, svc: f.srv.Service(), iss: iss, wake: wake, sc: allApps(f.st, org)}
	var err error
	if c.shopID, err = c.sc.AppIDByName(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	if c.blogID, err = c.sc.AppIDByName(ctx, "blog"); err != nil {
		t.Fatal(err)
	}
	return c
}

// rule stores a trust rule in the fixture's organisation, as edit leaves
// it: by default deploy-shop, pinned to the recorded repository, main,
// .github/workflows/deploy.yml, environment production, the app shop,
// mode images.
func (c *ciFixture) rule(t *testing.T, name string, edit func(*store.CIRule)) store.CIRule {
	t.Helper()
	return c.ruleIn(t, c.sc, name, []string{c.shopID}, edit)
}

func (c *ciFixture) ruleIn(t *testing.T, sc *store.Scoped, name string, apps []string, edit func(*store.CIRule)) store.CIRule {
	t.Helper()
	now := c.clock.Now()
	r := ciauth.WithDefaults(store.CIRule{
		ID: "cr-" + name, Name: name, Repository: "acme/shop", RepositoryID: ciRepoID, OwnerID: ciOwnerID,
		Refs: []string{"refs/heads/main"}, Workflow: ".github/workflows/deploy.yml", Environment: "production",
		AppIDs: apps, Enabled: true, CreatedBy: "dana", CreatedAt: now, UpdatedAt: now,
	})
	if edit != nil {
		edit(&r)
	}
	if err := ciauth.ValidateRule(r); err != nil {
		t.Fatalf("rule %s: %v", name, err)
	}
	out, err := sc.PutCIRule(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// mintCI is a token of the fake issuer: the recorded push token's claims,
// with a fresh jti, iat at the fixture's clock and exp five minutes on,
// and claims laid over them (a nil value removes the claim).
func (c *ciFixture) mintCI(t *testing.T, claims map[string]any) string {
	t.Helper()
	return c.mintWith(t, ciKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": ciKid}, claims)
}

func (c *ciFixture) mintWith(t *testing.T, key *rsa.PrivateKey, hdr, claims map[string]any) string {
	t.Helper()
	raw, err := os.ReadFile("../ciauth/testdata/claims-push.json")
	if err != nil {
		t.Fatal(err)
	}
	var cl map[string]any
	if err := json.Unmarshal(raw, &cl); err != nil {
		t.Fatal(err)
	}
	now := c.clock.Now().Unix()
	cl["jti"] = "jti-" + strings.Repeat("0", 4) + big.NewInt(c.jti.Add(1)).String()
	cl["iat"], cl["nbf"], cl["exp"] = now, now-30, now+300
	cl["aud"] = ciBoxAudience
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
	input := seg(hdr) + "." + seg(cl)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// shopReq is a deploy of shop's web by digest, in the fixture's
// organisation.
func shopReq(seed string) CIDeployRequest {
	return CIDeployRequest{Org: org, App: "shop", Images: map[string]string{"web": ciShopImage(seed)}}
}

// ciAnswer is one answer of POST /v1/ci/deploy.
type ciAnswer struct {
	status int
	header http.Header
	body   []byte
}

func (a ciAnswer) errorBody(t *testing.T) ErrorBody {
	t.Helper()
	var e ErrorBody
	if err := json.Unmarshal(a.body, &e); err != nil {
		t.Fatalf("answer %d %s: %v", a.status, a.body, err)
	}
	return e
}

func (a ciAnswer) accepted(t *testing.T) CIDeployResponse {
	t.Helper()
	if a.status != http.StatusOK {
		t.Fatalf("answer %d %s, want 200", a.status, a.body)
	}
	var out CIDeployResponse
	if err := json.Unmarshal(a.body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// post sends req to POST /v1/ci/deploy with tok as the bearer (none when
// ""), as a runner does.
func (c *ciFixture) post(t *testing.T, tok string, req any) ciAnswer {
	t.Helper()
	return c.postWith(t, tok, req, nil)
}

// postWith is post with the request headers hdr (an Approval, say).
func (c *ciFixture) postWith(t *testing.T, tok string, req any, hdr map[string]string) ciAnswer {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest(http.MethodPost, c.f.http.URL+"/v1/ci/deploy", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	cl := &http.Client{Transport: &http.Transport{}}
	defer cl.CloseIdleConnections()
	resp, err := cl.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return ciAnswer{status: resp.StatusCode, header: resp.Header, body: body}
}

// entries are the organisation's audit entries of action, oldest first.
func (c *ciFixture) entries(t *testing.T, orgID, action string) []audit.Entry {
	t.Helper()
	es, err := c.f.log.List(context.Background(), allApps(c.f.st, orgID), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}
