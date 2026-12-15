// Package ciauth decides whether a GitHub Actions run may deploy: it
// verifies the run's OIDC token (RS256 only, against a fixed issuer table,
// with cached keys) and matches its claims against an organisation's trust
// rules. It uses the standard library alone, so no library default can
// loosen the check (no "none", no HMAC, no audience list).
package ciauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// GitHubIssuer is GitHub Actions' OIDC issuer, the only one trusted.
const GitHubIssuer = "https://token.actions.githubusercontent.com"

const (
	// MaxJWT is the longest token looked at.
	MaxJWT = 16 << 10
	// Skew is how far ahead of the box's clock iat and nbf may be.
	Skew = 60 * time.Second
	// MaxLifetime is the longest exp − iat accepted (GitHub's is 5 minutes).
	MaxLifetime = 15 * time.Minute

	// keyTTL is how long fetched keys are used before they are fetched again.
	keyTTL = time.Hour
	// refetchEvery is the least time between two fetches of an issuer's
	// keys, whatever kids arrive: a flood of unknown kids costs one fetch.
	refetchEvery = time.Minute
	// fetchTimeout bounds one discovery or JWKS fetch.
	fetchTimeout = 5 * time.Second
	// maxDoc caps a discovery document or a JWKS.
	maxDoc = 1 << 20
	// minRSABits is the smallest modulus a key may have; smaller keys are
	// ignored.
	minRSABits = 2048
)

// DefaultIssuers is the production issuer table: GitHub's issuer, whose
// discovery document is under the issuer itself.
func DefaultIssuers() map[string]string { return map[string]string{GitHubIssuer: GitHubIssuer} }

// Refusal is a token refused at one check: size, alg, kid, issuer, keys,
// signature, audience, time or claims. Its text names only the check,
// never any part of the token.
type Refusal struct {
	Check string
	// cause is why the keys could not be had (a fetch error), for the
	// server's log. It never carries the token.
	cause error
}

func (r *Refusal) Error() string { return "ci: refused at " + r.Check }

// Unwrap is the key fetch's error behind a keys refusal, if any.
func (r *Refusal) Unwrap() error { return r.cause }

func refuse(check string) (Claims, error) { return Claims{}, &Refusal{Check: check} }

// Verifier checks OIDC tokens against its issuer table. It is safe for
// concurrent use.
type Verifier struct {
	issuers map[string]string // iss -> base URL of its discovery document
	hc      *http.Client
	clk     clock.Clock

	mu     sync.Mutex // guards caches; never held across a fetch
	caches map[string]*keyCache
}

// keyCache is one issuer's keys.
type keyCache struct {
	jwksURI string
	keys    map[string]*rsa.PublicKey // kid -> key; nil before the first fetch
	fetched time.Time                 // the last successful fetch
	tried   time.Time                 // the last attempt, successful or not
	lastErr error                     // the last attempt's error
	// inflight is closed when the fetch under way ends; nil when none is.
	// One fetch runs at a time; callers that need one wait for it.
	inflight chan struct{}
}

// NewVerifier checks tokens of the issuers in issuers, which maps each
// iss to the base URL of its discovery document (the iss itself in
// production: DefaultIssuers). It fetches with hc (nil: a plain client)
// and never follows a redirect, and reads the time from clk.
func NewVerifier(issuers map[string]string, hc *http.Client, clk clock.Clock) *Verifier {
	is := make(map[string]string, len(issuers))
	for iss, base := range issuers {
		is[iss] = strings.TrimSuffix(base, "/")
	}
	c := &http.Client{}
	if hc != nil {
		cp := *hc
		c = &cp
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if clk == nil {
		clk = clock.Real
	}
	return &Verifier{issuers: is, hc: c, clk: clk, caches: map[string]*keyCache{}}
}

var b64 = base64.RawURLEncoding.Strict()

// Verify checks raw, a compact JWS, in the check order: size; the JOSE
// header (alg exactly RS256, typ absent or JWT, no crit, a kid); iss in
// the issuer table (an unknown one fetches nothing); the issuer's key for
// kid; the signature; aud, a single string exactly audience; the times;
// jti. Nothing in the payload but iss is read before the signature. Every
// refusal is a *Refusal; audience "" refuses every token.
func (v *Verifier) Verify(ctx context.Context, raw, audience string) (Claims, error) {
	if len(raw) > MaxJWT {
		return refuse("size")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return refuse("alg")
	}
	hdr, err := b64.DecodeString(parts[0])
	if err != nil {
		return refuse("alg")
	}
	kid, check := checkHeader(hdr)
	if check != "" {
		return refuse(check)
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return refuse("issuer")
	}
	iss, ok := issuerOf(payload)
	if !ok {
		return refuse("issuer")
	}
	base, ok := v.issuers[iss]
	if !ok {
		return refuse("issuer")
	}
	key, err := v.key(ctx, iss, base, kid)
	if err != nil {
		return Claims{}, err
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return refuse("signature")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return refuse("signature")
	}

	var rc rawClaims
	if err := json.Unmarshal(payload, &rc); err != nil || string(rc.Iss) != iss {
		return refuse("claims")
	}
	aud, ok := rc.audience()
	if !ok || audience == "" || aud != audience {
		return refuse("audience")
	}
	now := v.clk.Now()
	switch {
	case !rc.Exp.set || !rc.Iat.set,
		!now.Before(rc.Exp.t),
		rc.Iat.t.After(now.Add(Skew)),
		rc.Nbf.set && rc.Nbf.t.After(now.Add(Skew)),
		!rc.Exp.t.After(rc.Iat.t),
		rc.Exp.t.Sub(rc.Iat.t) > MaxLifetime:
		return refuse("time")
	}
	if rc.JTI == "" {
		return refuse("claims")
	}
	return rc.claims(aud), nil
}

// checkHeader reads the JOSE header: it gives the kid, or the check that
// failed ("alg" for anything but alg RS256, typ absent or JWT and no crit;
// "kid" for a missing or empty kid).
func checkHeader(b []byte) (kid, check string) {
	var h map[string]json.RawMessage
	if err := json.Unmarshal(b, &h); err != nil {
		return "", "alg"
	}
	str := func(name string) (string, bool) {
		raw, ok := h[name]
		if !ok {
			return "", false
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return "", true // present, not a string: never equal to a wanted value
		}
		return s, true
	}
	if alg, _ := str("alg"); alg != "RS256" {
		return "", "alg"
	}
	if typ, ok := str("typ"); ok && typ != "JWT" {
		return "", "alg"
	}
	if _, ok := h["crit"]; ok {
		return "", "alg"
	}
	kid, _ = str("kid")
	if kid == "" {
		return "", "kid"
	}
	return kid, ""
}

// key is iss's key for kid. Keys are fetched when there are none or they
// are an hour old, and again for an unknown kid, but never twice within
// refetchEvery. A kid the fresh cache holds is answered at once, even
// while a fetch is under way; a caller that needs a fetch while one runs
// waits for it rather than starting another. A failed fetch keeps the
// keys still inside their hour. Every failure is a keys refusal.
func (v *Verifier) key(ctx context.Context, iss, base, kid string) (*rsa.PublicKey, error) {
	waited := false
	for {
		v.mu.Lock()
		c := v.caches[iss]
		if c == nil {
			c = &keyCache{}
			v.caches[iss] = c
		}
		now := v.clk.Now()
		stale := c.keys == nil || now.Sub(c.fetched) >= keyTTL
		if !stale {
			if k := c.keys[kid]; k != nil {
				v.mu.Unlock()
				return k, nil
			}
		}
		if ch := c.inflight; ch != nil {
			v.mu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return nil, &Refusal{Check: "keys", cause: ctx.Err()}
			}
			waited = true
			continue
		}
		// A caller that waited for a fetch uses its outcome: the fetch it
		// waited for was the one refetchEvery allows.
		if waited || (!c.tried.IsZero() && now.Sub(c.tried) < refetchEvery) {
			err := c.lastErr
			v.mu.Unlock()
			return nil, &Refusal{Check: "keys", cause: err}
		}
		ch := make(chan struct{})
		c.inflight, c.tried = ch, now
		jwksURI, discovery := c.jwksURI, stale || c.jwksURI == ""
		v.mu.Unlock()

		keys, jwksURI, err := v.fetch(ctx, iss, base, jwksURI, discovery)

		v.mu.Lock()
		c.lastErr = err
		if err == nil {
			c.keys, c.jwksURI, c.fetched = keys, jwksURI, now
		} else if c.keys != nil && now.Sub(c.fetched) >= keyTTL {
			c.keys = nil // past their hour: a failed refresh fails closed
		}
		c.inflight = nil
		close(ch)
		v.mu.Unlock()
		waited = true
	}
}

// fetch reads iss's keys, the discovery document first when discovery is
// set. It does not end with the caller's context (others may wait on it),
// only at fetchTimeout.
func (v *Verifier) fetch(ctx context.Context, iss, base, jwksURI string, discovery bool) (map[string]*rsa.PublicKey, string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	return v.fetchKeys(ctx, iss, base, jwksURI, discovery)
}

// fetchKeys reads the JWKS at jwksURI, or, with discovery, at the
// jwks_uri of base's discovery document, whose issuer must be iss exactly
// and whose jwks_uri must be on base's https host (port included).
func (v *Verifier) fetchKeys(ctx context.Context, iss, base, jwksURI string, discovery bool) (map[string]*rsa.PublicKey, string, error) {
	if discovery {
		bu, err := url.Parse(base)
		if err != nil || bu.Scheme != "https" || bu.Host == "" {
			return nil, "", errors.New("ciauth: an issuer's discovery base is not an https URL")
		}
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := v.getJSON(ctx, base+"/.well-known/openid-configuration", &doc); err != nil {
			return nil, "", err
		}
		if doc.Issuer != iss {
			return nil, "", fmt.Errorf("ciauth: the discovery document of %s names another issuer", base)
		}
		ju, err := url.Parse(doc.JWKSURI)
		if err != nil || ju.Scheme != "https" || ju.Host != bu.Host || ju.User != nil {
			return nil, "", fmt.Errorf("ciauth: the discovery document of %s puts its keys off the issuer's https host", base)
		}
		jwksURI = ju.String()
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := v.getJSON(ctx, jwksURI, &set); err != nil {
		return nil, "", err
	}
	keys := map[string]*rsa.PublicKey{}
	dup := map[string]bool{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		pub, ok := rsaKey(k.N, k.E)
		if !ok {
			continue
		}
		if _, seen := keys[k.Kid]; seen {
			dup[k.Kid] = true
		}
		keys[k.Kid] = pub
	}
	for kid := range dup { // a kid named twice is ambiguous: neither is used
		delete(keys, kid)
	}
	return keys, jwksURI, nil
}

// rsaKey is the RSA key of a JWK's n and e (base64url), if it is one of
// at least minRSABits bits with a sane exponent.
func rsaKey(n64, e64 string) (*rsa.PublicKey, bool) {
	nb, err := b64.DecodeString(n64)
	if err != nil {
		return nil, false
	}
	eb, err := b64.DecodeString(e64)
	if err != nil || len(eb) == 0 || len(eb) > 4 {
		return nil, false
	}
	n := new(big.Int).SetBytes(nb)
	e := new(big.Int).SetBytes(eb).Int64()
	if n.BitLen() < minRSABits || e < 3 || e > 1<<31-1 || e%2 == 0 {
		return nil, false
	}
	return &rsa.PublicKey{N: n, E: int(e)}, true
}

// getJSON fetches u (200 only, at most maxDoc bytes) into into.
func (v *Verifier) getJSON(ctx context.Context, u string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ciauth: GET %s: %s", u, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoc+1))
	if err != nil {
		return err
	}
	if len(body) > maxDoc {
		return fmt.Errorf("ciauth: GET %s: more than %d bytes", u, maxDoc)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("ciauth: GET %s: %w", u, err)
	}
	return nil
}
