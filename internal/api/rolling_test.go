package api

import (
	"context"
	"encoding/json"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

// rollingSpec is app a: web with the U1 fields set, and b with env (the
// value of X given) and a vault secret.
func rollingSpec(x string) string {
	return `name: a
services:
  web:
    image: nginx:1.27
    update: stop-first
    stop_grace: 45s
    health:
      path: /h
      port: 80
  b:
    image: busybox:1
    env:
      X: "` + x + `"
    secrets: [TOKEN]
`
}

const rollingSecret = "rolling-secret-sentinel-value"

// rollingFixture is app a deployed on the fixture's node, which is keyed;
// it returns the node's key and the stored generation.
func rollingFixture(t *testing.T) (*fixture, *seal.KeyPair, int64) {
	t.Helper()
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "a", "TOKEN", rollingSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	k := f.keyNode(t)
	if _, err := f.owner.Deploy(ctx, "a", rollingSpec("1"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "a")
	_, g := f.storedBody(t)
	return f, k, g
}

// poll polls the node's assignment after generation after, with the seal
// capability and, when rolling, the rolling one.
func (f *fixture) poll(t *testing.T, after int64, rolling bool) (int, *model.Assignment, string) {
	t.Helper()
	path := "/v1/nodes/" + f.nodeID + "/assignment?after=" + strconv.FormatInt(after, 10)
	if rolling {
		path += "&" + rollingCapability + "=1"
	}
	code, body := f.nodeCall(t, http.MethodGet, path, true)
	if code != http.StatusOK {
		return code, nil, body
	}
	var a model.Assignment
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatal(err)
	}
	return code, &a, body
}

// noU1Fields fails when body carries any field U1 added.
func noU1Fields(t *testing.T, body string) {
	t.Helper()
	for _, s := range []string{`"build_version"`, `"prior_hash"`, `"update"`, `"stop_grace"`, `"ipv4_alt"`, `"unaddressed"`, resolve.LabelBuildVersion} {
		if strings.Contains(body, s) {
			t.Errorf("assignment holds %s", s)
		}
	}
}

// fragmentHashes maps each container of app's fragment on the node to its
// config hash.
func fragmentHashes(t *testing.T, f *fixture, app string) map[string]string {
	t.Helper()
	var raw string
	if err := storetest.Read(t, f.st).QueryRowContext(context.Background(), `SELECT fragment FROM app_fragments WHERE org_id=? AND app=? AND node_id=?`,
		org, app, f.nodeID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var a model.Assignment
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	return configHashes(&a)
}

func TestLegacyNodeGetsNoU1Fields(t *testing.T) {
	f, k, _ := rollingFixture(t)
	code, a, body := f.poll(t, 0, false)
	if code != http.StatusOK {
		t.Fatalf("poll: %d %s", code, body)
	}
	noU1Fields(t, body)
	noneIn(t, "served assignment", body, []string{rollingSecret})
	frag := fragmentHashes(t, f, "a")
	c, ok := container(openedCopy(t, a, k), objName(t, f.st, org, "a", "web"))
	if !ok {
		t.Fatalf("no web container in %v", containerNames(a))
	}
	if frag[c.Name] == "" || c.ConfigHash != keyedOf(t, f.st, frag[c.Name]) {
		t.Errorf("web config hash %q, fragment's %q", c.ConfigHash, frag[c.Name])
	}
}

// rollOn polls with the rolling capability at g and returns what it answers.
func rollOn(t *testing.T, f *fixture, g int64) *model.Assignment {
	t.Helper()
	code, a, body := f.poll(t, g, true)
	if code != http.StatusOK {
		t.Fatalf("rolling poll: %d %s", code, body)
	}
	noneIn(t, "served assignment", body, []string{rollingSecret})
	return a
}

func TestRollingPollRecomposesOnce(t *testing.T) {
	f, k, g := rollingFixture(t)
	before := configHashes(storedPlain(t, f))
	a := rollOn(t, f, g)
	if a.Generation != g+1 {
		t.Fatalf("generation %d, want %d", a.Generation, g+1)
	}
	opened := openedCopy(t, a, k)
	if len(opened.Containers) == 0 {
		t.Fatal("no containers")
	}
	for _, c := range opened.Containers {
		if c.BuildVersion != 1 {
			t.Errorf("%s: build version %d", c.Name, c.BuildVersion)
		}
		d, err := resolve.DeployHash(c)
		if err != nil {
			t.Fatal(err)
		}
		if d = keyedOf(t, f.st, d); c.ConfigHash != d {
			t.Errorf("%s: config hash %q, deploy hash %q", c.Name, c.ConfigHash, d)
		}
		if c.Labels[resolve.LabelConfigHash] != d {
			t.Errorf("%s: config hash label %q", c.Name, c.Labels[resolve.LabelConfigHash])
		}
		if c.PriorHash == "" || c.PriorHash != before[c.Name] {
			t.Errorf("%s: prior hash %q, generation %d's %q", c.Name, c.PriorHash, g, before[c.Name])
		}
	}
	if web, _ := container(opened, objName(t, f.st, org, "a", "web")); web.Update != "stop-first" || web.StopGrace == 0 {
		t.Errorf("web: update %q stop grace %v", web.Update, web.StopGrace)
	}
	if code, _, body := f.poll(t, g+1, true); code != http.StatusNoContent {
		t.Fatalf("second rolling poll: %d %s", code, body)
	}
	es, err := f.srv.service.RecomposeStale(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 0 {
		t.Errorf("recompose after rolling: %+v", es)
	}
	if _, g2 := f.storedBody(t); g2 != g+1 {
		t.Errorf("generation %d after a recompose with nothing changed, want %d", g2, g+1)
	}
	if got := configHashes(storedPlain(t, f)); !maps.Equal(got, configHashes(opened)) {
		t.Errorf("config hashes moved on a recompose: %v -> %v", configHashes(opened), got)
	}
}

func TestRollingFlagClearsForOlderAgent(t *testing.T) {
	f, k, g := rollingFixture(t)
	rollOn(t, f, g)
	code, a, body := f.poll(t, g+1, false)
	if code != http.StatusOK {
		t.Fatalf("poll without rolling: %d %s", code, body)
	}
	if a.Generation != g+2 {
		t.Errorf("generation %d, want %d", a.Generation, g+2)
	}
	noU1Fields(t, body)
	frag := fragmentHashes(t, f, "a")
	for _, c := range openedCopy(t, a, k).Containers {
		if h, ok := frag[c.Name]; ok && c.ConfigHash != keyedOf(t, f.st, h) {
			t.Errorf("%s: config hash %q, fragment's %q", c.Name, c.ConfigHash, h)
		}
	}
}

func TestDeployOnRollingNodeCarriesPriorHash(t *testing.T) {
	f, k, g := rollingFixture(t)
	first := openedCopy(t, rollOn(t, f, g), k)
	if _, err := f.owner.Deploy(context.Background(), "a", rollingSpec("2"), nil); err != nil {
		t.Fatal(err)
	}
	code, a, body := f.poll(t, g+1, true)
	if code != http.StatusOK {
		t.Fatalf("poll after deploy: %d %s", code, body)
	}
	now := openedCopy(t, a, k)
	web0, _ := container(first, objName(t, f.st, org, "a", "web"))
	web1, _ := container(now, objName(t, f.st, org, "a", "web"))
	if web1.PriorHash == "" || web1.PriorHash != web0.PriorHash {
		t.Errorf("web prior hash %q, was %q", web1.PriorHash, web0.PriorHash)
	}
	if web1.ConfigHash != web0.ConfigHash {
		t.Errorf("web config hash moved: %q -> %q", web0.ConfigHash, web1.ConfigHash)
	}
	b0, _ := container(first, objName(t, f.st, org, "a", "b"))
	b1, ok := container(now, objName(t, f.st, org, "a", "b"))
	if !ok {
		t.Fatalf("no b container in %v", containerNames(now))
	}
	if b1.PriorHash != "" {
		t.Errorf("b prior hash %q, want none", b1.PriorHash)
	}
	if b1.ConfigHash == b0.ConfigHash {
		t.Error("b's config hash did not move with its env")
	}
}

func TestRollingAuditsOnce(t *testing.T) {
	f, _, g := rollingFixture(t)
	rollOn(t, f, g)
	if code, _, body := f.poll(t, g+1, true); code != http.StatusNoContent {
		t.Fatalf("second rolling poll: %d %s", code, body)
	}
	if n := f.platformCount(t, "node.rolling"); n != 1 {
		t.Fatalf("%d node.rolling entries, want 1", n)
	}
	e, _ := findEntry(f.platformActions(t), "node.rolling")
	if e.Data["on"] != true || e.Target != f.nodeID {
		t.Errorf("entry: target %q data %v", e.Target, e.Data)
	}
}

// The ingress node's connector gets its second slot only once the node's
// agent can roll; a legacy node's has none, and Caddy then trusts only the
// first. The token is never asserted on or printed.
func TestIngressRollingNodeGetsTwoSlots(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	f.keyNode(t)
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	_, g := f.storedBody(t)
	code, legacy, _ := f.poll(t, 0, false)
	if code != http.StatusOK {
		t.Fatalf("legacy poll: %d", code)
	}
	cfd, ok := container(legacy, ingress.CloudflaredName)
	if !ok {
		t.Fatalf("no sg-cloudflared in %v", containerNames(legacy))
	}
	if cfd.IPv4Alt != nil || cfd.Health != nil {
		t.Errorf("legacy connector: alt %v health %+v", cfd.IPv4Alt, cfd.Health)
	}
	caddy, _ := container(legacy, ingress.CaddyName)
	if got := trustedProxies(t, caddy); !slices.Equal(got, []string{"10.254.254.2/32"}) {
		t.Errorf("a legacy node's Caddy trusts %q", got)
	}
	code, rolled, _ := f.poll(t, g, true)
	if code != http.StatusOK {
		t.Fatalf("rolling poll: %d", code)
	}
	cfd, _ = container(rolled, ingress.CloudflaredName)
	if !maps.Equal(cfd.IPv4Alt, map[string]string{ingress.EdgeNetwork: "10.254.254.5"}) ||
		!maps.Equal(cfd.IPv4, map[string]string{ingress.EdgeNetwork: "10.254.254.2"}) {
		t.Errorf("rolling connector: IPv4 %v alt %v", cfd.IPv4, cfd.IPv4Alt)
	}
	if cfd.Health == nil || cfd.Health.HTTPPath != "/ready" || cfd.Health.Port != ingress.ConnectorMetricsPort || cfd.StopGrace != 35*time.Second {
		t.Errorf("rolling connector: health %+v stop grace %v", cfd.Health, cfd.StopGrace)
	}
	if !cfd.Unaddressed || legacyUnaddressed(legacy) {
		t.Errorf("unaddressed: rolling %v, legacy %v", cfd.Unaddressed, legacyUnaddressed(legacy))
	}
	caddy, _ = container(rolled, ingress.CaddyName)
	if got := trustedProxies(t, caddy); !slices.Equal(got, []string{"10.254.254.2/32", "10.254.254.5/32"}) {
		t.Errorf("a rolling node's Caddy trusts %q", got)
	}
}

// legacyUnaddressed reports whether a's connector is Unaddressed.
func legacyUnaddressed(a *model.Assignment) bool {
	c, _ := container(a, ingress.CloudflaredName)
	return c.Unaddressed
}

// trustedProxies decodes Caddy's trusted_proxies.ranges from its config.
func trustedProxies(t *testing.T, caddy model.Container) []string {
	t.Helper()
	if len(caddy.Files) != 1 {
		t.Fatalf("caddy files: %d", len(caddy.Files))
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					TrustedProxies struct {
						Ranges []string `json:"ranges"`
					} `json:"trusted_proxies"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(caddy.Files[0].Content, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Apps.HTTP.Servers) != 1 {
		t.Fatalf("caddy servers: %d", len(cfg.Apps.HTTP.Servers))
	}
	for _, s := range cfg.Apps.HTTP.Servers {
		return s.TrustedProxies.Ranges
	}
	return nil
}

// A failed node.rolling audit append does not fail the poll that made the
// change: the flag is stored and the node is recomposed all the same.
func TestRollingPollSurvivesAFailedAudit(t *testing.T) {
	f, _, g := rollingFixture(t)
	store.TriggersForTest(t, f.st)
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(),
		`CREATE TRIGGER audit_down BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'audit down'); END`); err != nil {
		t.Fatal(err)
	}
	code, a, body := f.poll(t, g, true)
	if code != http.StatusOK {
		t.Fatalf("rolling poll with the audit down: %d %s", code, body)
	}
	if a.Generation <= g {
		t.Errorf("generation %d, want above %d (recomposed)", a.Generation, g)
	}
	if on, err := f.st.NodeRolling(context.Background(), f.nodeID); err != nil || !on {
		t.Errorf("rolling flag %v (%v), want set", on, err)
	}
}

// The trigger is state-based: a stored rolling flag whose recompose never
// happened (two failures in a row) is caught at the next poll by the
// assignment's form, both ways.
func TestRollingPollRecomposesAnAssignmentOfTheWrongForm(t *testing.T) {
	f, k, g := rollingFixture(t)
	ctx := context.Background()
	if _, err := f.st.SetNodeRolling(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	code, a, body := f.poll(t, g, true)
	if code != http.StatusOK || a.Generation != g+1 {
		t.Fatalf("rolling poll over a legacy assignment: %d %s", code, body)
	}
	for _, c := range openedCopy(t, a, k).Containers {
		if c.BuildVersion != 1 {
			t.Errorf("%s: build version %d, want stamped", c.Name, c.BuildVersion)
		}
	}
	if code, _, body := f.poll(t, g+1, true); code != http.StatusNoContent {
		t.Fatalf("a poll of the right form recomposed: %d %s", code, body)
	}

	if _, err := f.st.SetNodeRolling(ctx, f.nodeID, false); err != nil {
		t.Fatal(err)
	}
	code, _, body = f.poll(t, g+1, false)
	if code != http.StatusOK {
		t.Fatalf("legacy poll over a stamped assignment: %d %s", code, body)
	}
	noU1Fields(t, body)
}
