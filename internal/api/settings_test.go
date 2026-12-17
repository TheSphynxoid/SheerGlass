package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// settingsRequest makes a SettingsRequest of values (setting key to a Go
// value, encoded as JSON).
func settingsRequest(t *testing.T, values map[string]any) SettingsRequest {
	t.Helper()
	req := SettingsRequest{Values: map[string]json.RawMessage{}}
	for k, v := range values {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		req.Values[k] = b
	}
	return req
}

// saveSettings saves values as the owner through the CLI.
func saveSettings(t *testing.T, f *fixture, values map[string]any, dryRun bool) (SettingsResult, error) {
	t.Helper()
	return f.srv.Service().SaveSettings(context.Background(), OwnerActor(org, SourceCLI), settingsRequest(t, values), dryRun)
}

func mustSaveSettings(t *testing.T, f *fixture, values map[string]any, dryRun bool) SettingsResult {
	t.Helper()
	res, err := saveSettings(t, f, values, dryRun)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// storedAssignment reads the box's assignment and generation straight from
// the store.
func storedAssignment(t *testing.T, f *fixture) (*model.Assignment, int64) {
	t.Helper()
	b, g, err := f.st.Assignment(context.Background(), f.nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return &model.Assignment{}, 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var a model.Assignment
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	return &a, g
}

func countAction(es []audit.Entry, action string) int {
	n := 0
	for _, e := range es {
		if e.Action == action {
			n++
		}
	}
	return n
}

func TestLiveDomainInInfo(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	res := mustSaveSettings(t, f, map[string]any{"domain": "apps.example.com"}, false)
	if res.Group != "general" || !slices.Equal(res.Effects, []string{"Takes effect now."}) || res.DryRun {
		t.Errorf("result = %+v", res)
	}
	info, err := f.owner.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Domain != "apps.example.com" || info.Registry != "ghcr.io/example" {
		t.Errorf("info = %+v, want the saved domain without a restart", info)
	}
}

func TestSizesApplyToNextDeploy(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, gen := storedAssignment(t, f)
	if api, _ := container(a, objName(t, f.st, org, "galerie", "api")); api.MemoryMB != 512 {
		t.Fatalf("api memory = %d before the save", api.MemoryMB)
	}
	// A saved sizes replaces the whole map.
	res := mustSaveSettings(t, f, map[string]any{"sizes": map[string]any{
		"small":  map[string]any{"cpus": 0.5, "memory_mb": 768},
		"medium": map[string]any{"cpus": 1, "memory_mb": 1024},
		"large":  map[string]any{"cpus": 2, "memory_mb": 4096},
	}}, false)
	want := []string{"Applies to deploys from now on; running apps keep their limits until redeployed."}
	if res.Group != "sizes" || !slices.Equal(res.Effects, want) {
		t.Errorf("result = %+v", res)
	}
	if _, g := storedAssignment(t, f); g != gen {
		t.Errorf("the save changed the generation: %d -> %d", gen, g)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, _ = storedAssignment(t, f)
	if api, _ := container(a, objName(t, f.st, org, "galerie", "api")); api.MemoryMB != 768 {
		t.Errorf("api memory = %d after the next deploy, want 768", api.MemoryMB)
	}
}

func TestIngressRecomposeRaisesGeneration(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, gen := storedAssignment(t, f)
	before, _ := container(a, ingress.CaddyName)
	changes := countAction(f.auditActions(t), settings.ActionChange)
	res := mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2.9"}, false)
	if res.Group != "ingress" || !slices.Equal(res.Effects, []string{"Recreates sg-caddy on box."}) || len(res.Warnings) != 0 {
		t.Errorf("result = %+v", res)
	}
	b, g := storedAssignment(t, f)
	if g != gen+1 {
		t.Errorf("generation %d -> %d, want +1", gen, g)
	}
	after, _ := container(b, ingress.CaddyName)
	if before.Image != "caddy:2" || after.Image != "caddy:2.9" || after.ConfigHash == before.ConfigHash {
		t.Errorf("sg-caddy %s (%s) -> %s (%s)", before.Image, before.ConfigHash, after.Image, after.ConfigHash)
	}
	// The app's containers are untouched.
	for _, c := range b.Containers {
		if c.Name == ingress.CaddyName {
			continue
		}
		if old, _ := container(a, c.Name); old.ConfigHash != c.ConfigHash {
			t.Errorf("%s changed", c.Name)
		}
	}
	// The node is woken: a poll at the old generation returns at once.
	got, err := f.node.Assignment(ctx, f.nodeID, gen)
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != g {
		t.Errorf("poll returned generation %d, want %d", got.Generation, g)
	}
	if n := countAction(f.auditActions(t), settings.ActionChange) - changes; n != 1 {
		t.Errorf("%d settings.change entries, want 1", n)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, gen := storedAssignment(t, f)
	auditBefore := len(f.auditActions(t))
	res := mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2.9"}, true)
	if res.Group != "ingress" || !res.DryRun || !slices.Equal(res.Effects, []string{"Recreates sg-caddy on box."}) {
		t.Errorf("result = %+v", res)
	}
	b, g := storedAssignment(t, f)
	if g != gen {
		t.Errorf("dry run changed the generation: %d -> %d", gen, g)
	}
	if c, _ := container(b, ingress.CaddyName); c.Image != "caddy:2" {
		t.Errorf("dry run changed sg-caddy to %s", c.Image)
	}
	_ = a
	_, rows, err := f.settings.Load(ctx, allApps(f.st, org))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rows["ingress.caddy_image"]; ok {
		t.Error("dry run stored a row")
	}
	if n := len(f.auditActions(t)); n != auditBefore {
		t.Errorf("dry run wrote %d audit entries", n-auditBefore)
	}
	snap, err := f.holder.For(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Ingress.CaddyImage != "caddy:2" {
		t.Errorf("dry run swapped the snapshot: caddy image %s", snap.Ingress.CaddyImage)
	}
}

func TestUnchangedRecomposeNoRaise(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	_, gen := storedAssignment(t, f)
	for _, dry := range []bool{true, false} {
		res := mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2"}, dry)
		if !slices.Equal(res.Effects, []string{"No containers change on box."}) {
			t.Errorf("dry run %v: effects = %q", dry, res.Effects)
		}
	}
	if _, g := storedAssignment(t, f); g != gen {
		t.Errorf("generation %d -> %d, want unchanged", gen, g)
	}
}

func TestTelemetryDryRunNamesRecreatedAppContainers(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, gen := storedAssignment(t, f)
	res := mustSaveSettings(t, f, map[string]any{
		"telemetry.enabled": true,
		"telemetry.images":  telemetryConf.Images,
	}, true)
	if res.Group != "telemetry" || len(res.Effects) == 0 {
		t.Fatalf("result = %+v", res)
	}
	text := res.Effects[0]
	for _, name := range []string{telemetry.OtelName, telemetry.VMName, telemetry.VLName} {
		if !strings.Contains(text, name) {
			t.Errorf("effects %q do not start %s", res.Effects, name)
		}
	}
	if !strings.Contains(text, "Starts ") || !strings.HasSuffix(text, "on box.") {
		t.Errorf("effect = %q", text)
	}
	recreates, _, _ := strings.Cut(text, " on box.")
	for _, c := range a.Containers {
		if strings.HasPrefix(c.Name, "sg-galerie-") && !strings.Contains(recreates, c.Name) {
			t.Errorf("effects %q do not recreate %s", res.Effects, c.Name)
		}
	}
	if !strings.HasPrefix(recreates, "Recreates ") {
		t.Errorf("effect does not start with the recreated containers: %q", text)
	}
	if !slices.Contains(res.Effects, "Apps on box get the telemetry env at their next deploy.") {
		t.Errorf("effects = %q", res.Effects)
	}
	if _, g := storedAssignment(t, f); g != gen {
		t.Errorf("dry run changed the generation")
	}
}

func TestSettingsSaveRacingDeployEndsWithNewSettings(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	paused, resume := make(chan struct{}), make(chan struct{})
	hook := func() {
		close(paused)
		<-resume
	}
	f.srv.Service().beforeDeployTx.Store(&hook)
	done := make(chan error, 1)
	go func() {
		_, err := f.owner.Deploy(ctx, "shop", shopSpec, nil)
		done <- err
	}()
	select {
	case <-paused:
	case err := <-done:
		t.Fatalf("deploy finished without pausing: %v", err)
	case <-time.After(testwait.Ceiling):
		t.Fatal("deploy never reached the hook")
	}
	mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2.9"}, false)
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	if c, _ := container(a, ingress.CaddyName); c.Image != "caddy:2.9" {
		t.Errorf("final sg-caddy image = %s, want caddy:2.9", c.Image)
	}
	if _, ok := container(a, objName(t, f.st, org, "shop", "web")); !ok {
		t.Errorf("shop not deployed: %v", containerNames(a))
	}
}

// A save that moves the ingress node between a deploy's checks and its
// transaction refuses the deploy with a message to retry.
func TestDeployRetriesWhenIngressNodeMoves(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	paused, resume := make(chan struct{}), make(chan struct{})
	hook := func() {
		close(paused)
		<-resume
	}
	f.srv.Service().beforeDeployTx.Store(&hook)
	done := make(chan error, 1)
	go func() {
		_, err := f.owner.Deploy(ctx, "shop", shopSpec, nil)
		done <- err
	}()
	<-paused
	mustSaveSettings(t, f, map[string]any{"ingress.node": "edge"}, false)
	close(resume)
	err := <-done
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "ingress node changed") || !strings.Contains(err.Error(), "deploy again") {
		t.Errorf("err = %v", err)
	}
	if _, ok := findEntry(f.auditActions(t), "deploy.start"); ok {
		t.Error("the refused deploy was started")
	}
}

func TestDeployRefusesWithoutDomainOrRegistry(t *testing.T) {
	for _, key := range []string{"domain", "registry"} {
		t.Run(key, func(t *testing.T) {
			f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Settings[key] = nil })
			ctx := context.Background()
			_, err := f.owner.Deploy(ctx, "blog", blogSpec, nil)
			wantStatus(t, err, http.StatusBadRequest)
			want := "setting " + key + " is not set in organisation default: sheerglass settings set " + key + "=<" + key + ">, or Settings › General"
			if !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want %q", err, want)
			}
			if e, ok := findEntry(f.auditActions(t), "deploy.failed"); !ok || !strings.Contains(e.Data["error"].(string), key) {
				t.Errorf("deploy.failed entry = %+v", e)
			}
			if _, g := storedAssignment(t, f); g != 0 {
				t.Errorf("refused deploy stored an assignment")
			}
		})
	}
}

func TestExposedDomainWithoutCloudflareWarns(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	two := strings.Replace(shopSpec, "      domain: shop.example.test\n",
		"      domain: shop.example.test\n  admin:\n    image: nginx:1.27\n    expose:\n      port: 8080\n      domain: admin.example.test\n", 1)
	res, err := f.owner.DeployResult(ctx, "shop", two, nil)
	if err != nil {
		t.Fatalf("an exposed domain with Cloudflare off must deploy: %v", err)
	}
	if len(res.Warnings) != 1 {
		t.Fatalf("warnings = %q, want one naming every domain", res.Warnings)
	}
	w := res.Warnings[0]
	for _, s := range []string{"app shop exposes ", "admin.example.test", "shop.example.test",
		" but Cloudflare is off: tunnel routes and DNS were not set (set cloudflare.enabled, cloudflare.account_id, cloudflare.zones and cloudflare.api_token)"} {
		if !strings.Contains(w, s) {
			t.Errorf("warning %q lacks %q", w, s)
		}
	}
	if strings.Contains(w, "sheerglassd.yaml") {
		t.Errorf("warning names the yaml: %q", w)
	}
	a, _ := storedAssignment(t, f)
	if _, ok := container(a, objName(t, f.st, org, "shop", "web")); !ok {
		t.Errorf("shop not deployed: %v", containerNames(a))
	}
}

// Saving Cloudflare settings reaches the next deploy without a restart: the
// client is built from the snapshot.
func TestCloudflareSettingsReachNextDeploy(t *testing.T) {
	cf := newFakeCloudflare()
	var built []string
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.NewCloudflare = func(c settings.Cloudflare, org string) ingress.Cloudflare {
			built = append(built, c.AccountID+"/"+org)
			return cf
		}
	})
	ctx := context.Background()
	mustSaveSettings(t, f, map[string]any{
		"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef",
		"cloudflare.zones":     []config.ZoneConf{{ID: "0123456789abcdef0123456789abcdef", Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}},
		"cloudflare.api_token": "cf-t0ken-value",
	}, false)
	res, err := f.owner.DeployResult(ctx, "shop", shopSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if !slices.Equal(built, []string{"0123456789abcdef0123456789abcdef/" + org}) {
		t.Errorf("clients built = %q", built)
	}
	if cf.cnames["shop.example.test"] == "" {
		t.Error("no DNS record set")
	}
}

func TestTelemetryTurnsOnWithoutRestart(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.srv.Service().Metrics(ctx, OwnerActor(org, SourceCLI), "galerie"); err == nil ||
		!strings.Contains(err.Error(), "sheerglass settings set telemetry.enabled=true") || strings.Contains(err.Error(), "sheerglassd.yaml") {
		t.Errorf("metrics with telemetry off: err = %v", err)
	}
	res := mustSaveSettings(t, f, map[string]any{"telemetry.enabled": true, "telemetry.images": telemetryConf.Images}, false)
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %q", res.Warnings)
	}
	a, _ := storedAssignment(t, f)
	if _, ok := container(a, telemetry.OtelName); !ok {
		t.Errorf("no sg-otel after turning telemetry on: %v", containerNames(a))
	}
	// The query client follows the snapshot: the store (nothing listens on
	// the default port here) is asked, not refused as off. (An app with
	// no containers recorded asks nothing.)
	deployGalerie(t, f)
	_, err := f.srv.Service().Metrics(ctx, OwnerActor(org, SourceCLI), "galerie")
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind == KindConflict {
		t.Errorf("metrics with telemetry on: err = %v, want the store asked", err)
	}
}

func TestServerSettingsBelongToDefaultOrg(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, key := range []string{"ingress.caddy_image", "telemetry.enabled"} {
		var v any = "caddy:2.9"
		if key == "telemetry.enabled" {
			v = false
		}
		_, err := f.srv.Service().SaveSettings(ctx, OwnerActor("acme", SourceCLI), settingsRequest(t, map[string]any{key: v}), false)
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindInvalid || !strings.Contains(se.Message, "server settings belong to the default org") {
			t.Errorf("%s from acme: err = %v", key, err)
		}
	}
	// Several server keys: the refusal names the first in sorted order,
	// every time.
	for range 5 {
		_, err := f.srv.Service().SaveSettings(ctx, OwnerActor("acme", SourceCLI), settingsRequest(t, map[string]any{
			"telemetry.vm_port": 18429, "ingress.local_port": 18081, "ingress.caddy_image": "caddy:2.9"}), false)
		if err == nil || !strings.HasPrefix(err.Error(), "ingress.caddy_image: server settings belong to the default org") {
			t.Fatalf("err = %v", err)
		}
	}
	// Org settings of another org are its own.
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor("acme", SourceCLI),
		settingsRequest(t, map[string]any{"domain": "acme.example.com"}), false); err != nil {
		t.Fatal(err)
	}
	snap, err := f.holder.For(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	def, err := f.holder.For(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Domain != "acme.example.com" || def.Domain != "example.com" {
		t.Errorf("domains: acme %q, default %q", snap.Domain, def.Domain)
	}
}

func TestSaveSettingsRefusals(t *testing.T) {
	f := newFixture(t, time.Second)
	for name, values := range map[string]map[string]any{
		"unknown":    {"nope": 1},
		"two groups": {"domain": "a.example.com", "ingress.caddy_image": "caddy:2.9"},
		"bad value":  {"ingress.local_port": 70000},
		"read-only":  {"backup.recovery_key_confirmed": true},
	} {
		_, err := saveSettings(t, f, values, false)
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindInvalid {
			t.Errorf("%s: err = %v, want KindInvalid", name, err)
		}
	}
	if _, err := f.srv.Service().SaveSettings(context.Background(), OwnerActor(org, SourceCLI), SettingsRequest{}, false); err == nil {
		t.Error("an empty save was accepted")
	}
}

// A secret never reaches the effects, warnings or errors.
func TestSaveSettingsNoSecretInResult(t *testing.T) {
	f := newFixture(t, time.Second)
	const tok = "cf-s3cret-t0ken"
	for _, dry := range []bool{true, false} {
		res, err := saveSettings(t, f, map[string]any{"cloudflare.api_token": tok}, dry)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(res)
		if strings.Contains(string(b), tok) {
			t.Errorf("result carries the token: %s", b)
		}
	}
	// A refused save that includes the token does not echo it.
	_, err := saveSettings(t, f, map[string]any{"cloudflare.api_token": tok, "cloudflare.enabled": "yes"}, false)
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Errorf("err = %v", err)
	}
}

func TestNodeEffectText(t *testing.T) {
	for _, tc := range []struct {
		e    NodeEffect
		want string
	}{
		{NodeEffect{Node: "box", Recreated: []string{"sg-caddy"}}, "Recreates sg-caddy on box."},
		{NodeEffect{Node: "box", Recreated: []string{"sg-caddy", "sg-cloudflared"}}, "Recreates sg-caddy and sg-cloudflared on box."},
		{NodeEffect{Node: "box", Recreated: []string{"a", "b", "c"}}, "Recreates a, b and c on box."},
		{NodeEffect{Node: "box", Started: []string{"sg-otel"}}, "Starts sg-otel on box."},
		{NodeEffect{Node: "box", Removed: []string{"sg-otel"}}, "Removes sg-otel on box."},
		{NodeEffect{Node: "box", Recreated: []string{"a"}, Removed: []string{"sg-otel"}}, "Recreates a on box. Removes sg-otel on box."},
		{NodeEffect{Node: "box", Updated: []string{"backup jobs"}}, "Updates backup jobs on box."},
		{NodeEffect{Node: "box"}, "No containers change on box."},
	} {
		if got := tc.e.Text(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.e, got, tc.want)
		}
	}
}

// A recompose that changes only backup jobs (a target's password rotated
// since the deploy) says so, in the dry run and the save alike.
func TestRecomposeNamesBackupJobChange(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: b2\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	_, gen := storedAssignment(t, f)
	if err := f.vault.Set(ctx, allApps(f.st, org), "_platform", "B2_RESTIC_PASSWORD", "r0tated-b2-password", "owner"); err != nil {
		t.Fatal(err)
	}
	want := []string{"Updates backup jobs on box."}
	dry := mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2"}, true)
	real := mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2"}, false)
	if !slices.Equal(dry.Effects, want) || !slices.Equal(real.Effects, want) {
		t.Errorf("effects: dry run %q, save %q; want %q", dry.Effects, real.Effects, want)
	}
	if strings.Contains(strings.Join(real.Effects, " "), "r0tated") {
		t.Error("effects carry the password")
	}
	if _, g := storedAssignment(t, f); g != gen+1 {
		t.Errorf("generation %d -> %d, want +1", gen, g)
	}
}

// registerNode registers another node named name and returns its id.
func registerNode(t *testing.T, f *fixture, name string) string {
	t.Helper()
	ctx := context.Background()
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{
		Name: name, Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 4, MemoryMB: 8192,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	return reg.NodeID
}

func nodeHas(t *testing.T, f *fixture, nodeID, name string) bool {
	t.Helper()
	b, _, err := f.st.Assignment(context.Background(), nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	var a model.Assignment
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	_, ok := container(&a, name)
	return ok
}

// Two saves moving the ingress node race: B reads the settings, A moves
// the node box -> laptop, then B moves it to nas. B recomposes from the
// snapshot it replaces (laptop), not the one it read first (box), so
// sg-caddy ends on nas alone.
func TestConcurrentIngressMovesLeaveNoStrandedCaddy(t *testing.T) {
	f := newFixture(t, time.Second)
	laptop, nas := registerNode(t, f, "laptop"), registerNode(t, f, "nas")
	mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2"}, false) // sg-caddy on box
	if !nodeHas(t, f, f.nodeID, ingress.CaddyName) {
		t.Fatal("no sg-caddy on box to start with")
	}
	svc := f.srv.Service()
	paused, resume := make(chan struct{}), make(chan struct{})
	hook := func() {
		svc.beforeSettingsSave.Store(nil) // only B pauses
		close(paused)
		<-resume
	}
	svc.beforeSettingsSave.Store(&hook)
	done := make(chan error, 1)
	go func() {
		_, err := saveSettings(t, f, map[string]any{"ingress.node": "nas"}, false) // B
		done <- err
	}()
	<-paused
	mustSaveSettings(t, f, map[string]any{"ingress.node": "laptop"}, false) // A
	if !nodeHas(t, f, laptop, ingress.CaddyName) || nodeHas(t, f, f.nodeID, ingress.CaddyName) {
		t.Fatal("A did not move sg-caddy to laptop")
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{f.nodeID: false, laptop: false, nas: true} {
		if got := nodeHas(t, f, id, ingress.CaddyName); got != want {
			t.Errorf("node %s has sg-caddy = %v, want %v", id, got, want)
		}
	}
}

// rescheduleRecorder is a fake Options.Reschedule: it records each call as
// "org schedule" and fails while fail is set.
type rescheduleRecorder struct {
	mu    sync.Mutex
	calls []string
	fail  error
}

func (r *rescheduleRecorder) reschedule(org, schedule string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, org+" "+schedule)
	return r.fail
}

func (r *rescheduleRecorder) setFail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail = err
}

func (r *rescheduleRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

// newRescheduleFixture is a backup fixture whose Reschedule is rec.
func newRescheduleFixture(t *testing.T, conf config.BackupConf, rec *rescheduleRecorder) *fixture {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Reschedule = rec.reschedule
		o.Settings["backup.schedule"] = conf.Schedule
		o.Settings["backup.targets"] = conf.Targets
		o.Settings["backup.self_target"] = conf.SelfTarget
	})
	if err := f.vault.Set(context.Background(), allApps(f.st, org), backup.PlatformApp, "B2_RESTIC_PASSWORD", b2Password, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRescheduleRestartsSelfBackup(t *testing.T) {
	rec := &rescheduleRecorder{}
	f := newRescheduleFixture(t, b2Conf, rec)
	dry := mustSaveSettings(t, f, map[string]any{"backup.schedule": "0 4 * * *"}, true)
	if len(rec.recorded()) != 0 {
		t.Fatalf("a dry run rescheduled: %q", rec.recorded())
	}
	res := mustSaveSettings(t, f, map[string]any{"backup.schedule": "0 4 * * *"}, false)
	if got := rec.recorded(); !slices.Equal(got, []string{org + " 0 4 * * *"}) {
		t.Errorf("reschedules = %q", got)
	}
	for _, r := range []SettingsResult{dry, res} {
		if r.Group != "backups" || len(r.Effects) == 0 || len(r.Warnings) != 0 {
			t.Fatalf("result = %+v", r)
		}
		e := r.Effects[0]
		if !strings.HasPrefix(e, "Next state backup ") || !strings.Contains(e, " 04:00 ") || !strings.HasSuffix(e, ".") {
			t.Errorf("first effect = %q, want the next state backup at 04:00 local time", e)
		}
	}
}

// A Backups save replans the jobs of every node holding a fragment: a
// target added back reaches the job that names it.
func TestTargetsChangeReplansJobs(t *testing.T) {
	rec := &rescheduleRecorder{}
	offsite := config.TargetConf{Name: "offsite", Repo: "sftp:backup@example.com:/srv/restic",
		PasswordSecret: "OFFSITE_RESTIC_PASSWORD", Offbox: true}
	f := newRescheduleFixture(t, b2Conf, rec)
	ctx := context.Background()
	without := slices.Clone(b2Conf.Targets)
	with := append(slices.Clone(b2Conf.Targets), offsite)
	if err := f.vault.Set(ctx, allApps(f.st, org), backup.PlatformApp, offsite.PasswordSecret, "0ffsite-p4ssword", "owner"); err != nil {
		t.Fatal(err)
	}
	mustSaveSettings(t, f, map[string]any{"backup.targets": with}, false)
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: offsite\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	// The target goes, then comes back.
	mustSaveSettings(t, f, map[string]any{"backup.targets": without}, false)
	a, gen := storedAssignment(t, f)
	if j, _ := jobOf(a, "media"); slices.ContainsFunc(j.Targets, func(t model.BackupTarget) bool { return t.Name == "offsite" }) {
		t.Fatalf("media job keeps offsite after its target went: %+v", j.Targets)
	}
	res := mustSaveSettings(t, f, map[string]any{"backup.targets": with}, false)
	if !slices.Contains(res.Effects, "Updates backup jobs on box.") {
		t.Errorf("effects = %q", res.Effects)
	}
	if strings.Contains(strings.Join(res.Effects, " "), "0ffsite-p4ssword") {
		t.Error("effects carry the password")
	}
	b, g := storedAssignment(t, f)
	if g != gen+1 {
		t.Errorf("generation %d -> %d, want +1", gen, g)
	}
	j, _ := jobOf(b, "media")
	if !slices.ContainsFunc(j.Targets, func(t model.BackupTarget) bool { return t.Name == "offsite" && t.Offbox }) {
		t.Errorf("media job targets = %+v, want offsite", j.Targets)
	}
}

// Each Cloudflare save rebuilds the client from the new values: the next
// deploy's DNS goes through the client of the new zone.
func TestCloudflareReconnectUsesNewZone(t *testing.T) {
	var mu sync.Mutex
	clients := map[string]*fakeCloudflare{}
	var zones []string
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.NewCloudflare = func(c settings.Cloudflare, _ string) ingress.Cloudflare {
			mu.Lock()
			defer mu.Unlock()
			zones = append(zones, c.Zones[0].ID)
			cf := newFakeCloudflare()
			clients[c.Zones[0].ID] = cf
			return cf
		}
	})
	ctx := context.Background()
	const zoneA, zoneB = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	res := mustSaveSettings(t, f, map[string]any{
		"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef",
		"cloudflare.zones":     []config.ZoneConf{{ID: zoneA, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}},
		"cloudflare.api_token": "cf-t0ken-value",
	}, false)
	want := []string{"Cloudflare calls use the new account and zone from now on."}
	if !slices.Equal(res.Effects, want) {
		t.Errorf("effects = %q, want %q", res.Effects, want)
	}
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	res = mustSaveSettings(t, f, map[string]any{"cloudflare.zones": []config.ZoneConf{{ID: zoneB, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}}}, false)
	if !slices.Equal(res.Effects, want) {
		t.Errorf("effects = %q, want %q", res.Effects, want)
	}
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotZones := slices.Clone(zones)
	b := clients[zoneB]
	mu.Unlock()
	if !slices.Equal(gotZones, []string{zoneA, zoneB}) {
		t.Errorf("clients built for zones %q", gotZones)
	}
	if b == nil || b.cnames["shop.example.test"] == "" {
		t.Error("the next deploy's DNS did not go through the new zone's client")
	}
	res = mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": false}, false)
	if !slices.Equal(res.Effects, []string{"Cloudflare is off."}) {
		t.Errorf("effects = %q", res.Effects)
	}
}

func warningsOf(ws []Warning, kind string) []Warning {
	var out []Warning
	for _, w := range ws {
		if w.Kind == kind {
			out = append(out, w)
		}
	}
	return out
}

// A save whose apply fails keeps the value and its audit entry, and the
// failure shows in Status until the group's next good apply.
func TestApplyFailureKeepsValueAndWarns(t *testing.T) {
	rec := &rescheduleRecorder{}
	f := newRescheduleFixture(t, b2Conf, rec)
	ctx := context.Background()
	rec.setFail(errors.New("loop gone"))
	changes := countAction(f.auditActions(t), settings.ActionChange)
	res, err := saveSettings(t, f, map[string]any{"backup.schedule": "0 4 * * *"}, false)
	if err != nil {
		t.Fatalf("a failed apply refused the save: %v", err)
	}
	if len(res.Warnings) == 0 {
		t.Errorf("result = %+v, want a warning", res)
	}
	_, rows, err := f.settings.Load(ctx, allApps(f.st, org))
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := rows["backup.schedule"]; !ok || string(r.Value) != `"0 4 * * *"` {
		t.Errorf("row = %+v (%v), want the saved schedule", r, ok)
	}
	if n := countAction(f.auditActions(t), settings.ActionChange) - changes; n != 1 {
		t.Errorf("%d settings.change entries, want 1", n)
	}
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ws := warningsOf(st.Warnings, "setting-apply")
	if len(ws) != 1 || ws[0].Key != "backup.schedule" || ws[0].Message == "" {
		t.Fatalf("setting-apply warnings = %+v", st.Warnings)
	}
	if strings.Contains(ws[0].Message, "loop gone") {
		t.Errorf("warning carries the internal error: %q", ws[0].Message)
	}
	// Another org sees none of it.
	other, err := f.srv.Service().Status(ctx, OwnerActor("acme", SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if len(warningsOf(other.Warnings, "setting-apply")) != 0 {
		t.Errorf("acme warnings = %+v", other.Warnings)
	}
	// A dry run leaves the warning; a good apply clears it.
	mustSaveSettings(t, f, map[string]any{"backup.schedule": "0 5 * * *"}, true)
	if st, _ := f.owner.Status(ctx); len(warningsOf(st.Warnings, "setting-apply")) != 1 {
		t.Errorf("a dry run cleared the warning: %+v", st.Warnings)
	}
	rec.setFail(nil)
	mustSaveSettings(t, f, map[string]any{"backup.schedule": "0 5 * * *"}, false)
	st, err = f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ws := warningsOf(st.Warnings, "setting-apply"); len(ws) != 0 {
		t.Errorf("warnings after a good apply = %+v", ws)
	}
}

// Status warns that the state is not backed up off-box and names each
// failed backup job.
func TestStatusWarnings(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: b2\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "media", Target: "b2",
		Kind: backup.KindBackup, Error: "repo locked", At: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ws := warningsOf(st.Warnings, "self-backup"); len(ws) != 1 || ws[0].Message != st.SelfBackup {
		t.Errorf("self-backup warnings = %+v (line %q)", ws, st.SelfBackup)
	}
	ws := warningsOf(st.Warnings, "backup-failed")
	if len(ws) != 1 || !strings.Contains(ws[0].Message, "galerie/media") || !strings.Contains(ws[0].Message, "repo locked") {
		t.Errorf("backup-failed warnings = %+v", ws)
	}
	if strings.Contains(toJSON(t, st.Warnings), b2Password) {
		t.Error("a warning carries a password")
	}
}

// With a self target configured, the state is not backed up off-box until
// a run succeeds, and again once that run is stale or a later one failed.
func TestStatusWarnsSelfBackupNeverRunOrStale(t *testing.T) {
	conf := b2Conf
	conf.SelfTarget = "b2"
	f := newBackupFixture(t, conf)
	ctx := context.Background()
	svc := f.srv.Service()
	selfWarnings := func(when string) []Warning {
		t.Helper()
		st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"never run": backup.SelfNever, "stale": backup.SelfStale, "fresh": backup.SelfProtected, "failed": backup.SelfFailed}[when]
		if st.SelfBackupState != want || st.SelfBackupTarget != "b2" {
			t.Errorf("%s: state %q target %q, want %q b2", when, st.SelfBackupState, st.SelfBackupTarget, want)
		}
		ws := warningsOf(st.Warnings, WarnSelfBackup)
		for _, w := range ws {
			if w.Message != st.SelfBackup {
				t.Errorf("%s: warning %q is not the self-backup line %q", when, w.Message, st.SelfBackup)
			}
		}
		return ws
	}
	if ws := selfWarnings("never run"); len(ws) != 1 || !strings.Contains(ws[0].Message, "has not run yet") {
		t.Errorf("never run: warnings = %+v", ws)
	}
	record := func(at time.Time, ok bool) {
		t.Helper()
		r := backup.Result{App: backup.SelfApp, Resource: backup.SelfResource, Target: "b2", Kind: backup.KindBackup, OK: ok, At: at}
		if !ok {
			r.Error = "repo locked"
		}
		if err := svc.RecordSelfBackup(ctx, org, r); err != nil {
			t.Fatal(err)
		}
	}
	record(time.Now().Add(-48*time.Hour), true)
	if ws := selfWarnings("stale"); len(ws) != 1 || !strings.Contains(ws[0].Message, "over a day ago") {
		t.Errorf("stale: warnings = %+v", ws)
	}
	record(time.Now(), true)
	if ws := selfWarnings("fresh"); len(ws) != 0 {
		t.Errorf("fresh: warnings = %+v", ws)
	}
	record(time.Now().Add(time.Minute), false)
	if ws := selfWarnings("failed"); len(ws) != 1 {
		t.Errorf("failed: warnings = %+v", ws)
	}
}

// A setting changed in the database without an apply (a save cut short by
// a crash) reaches the nodes at the next start; an unchanged start raises
// nothing.
func TestStartupRecomposesStaleNodes(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	idle := registerNode(t, f, "idle")
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	_, gen := storedAssignment(t, f)
	start := func() []NodeEffect {
		t.Helper()
		svc := NewService(Options{Store: f.st, Audit: f.log, Vault: f.vault, Data: fakeDriver{},
			Settings: settings.NewHolder(org, settingsLoad(f.settings, f.st)), SettingsStore: f.settings})
		es, err := svc.RecomposeStale(ctx, org)
		if err != nil {
			t.Fatal(err)
		}
		return es
	}
	if es := start(); len(es) != 0 {
		t.Errorf("an unchanged start recomposed %+v", es)
	}
	if _, g := storedAssignment(t, f); g != gen {
		t.Fatalf("an unchanged start raised the generation %d -> %d", gen, g)
	}
	if _, _, err := f.st.Assignment(ctx, idle); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an unchanged start gave the idle node an assignment: %v", err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT OR REPLACE INTO settings(org_id, key, value, updated_at, updated_by)
		VALUES(?, 'ingress.caddy_image', '"caddy:2.9"', 1, 'owner')`, org); err != nil {
		t.Fatal(err)
	}
	es := start()
	if len(es) != 1 || es[0].Text() != "Recreates sg-caddy on box." {
		t.Errorf("start recomposed %+v", es)
	}
	a, g := storedAssignment(t, f)
	if g != gen+1 {
		t.Errorf("generation %d -> %d, want +1", gen, g)
	}
	if c, _ := container(a, ingress.CaddyName); c.Image != "caddy:2.9" {
		t.Errorf("sg-caddy image = %s, want caddy:2.9", c.Image)
	}
	if es := start(); len(es) != 0 {
		t.Errorf("a second start recomposed %+v", es)
	}
	if _, g2 := storedAssignment(t, f); g2 != g {
		t.Errorf("a second start raised the generation %d -> %d", g, g2)
	}
}

// Upgrading to capped app logs must not restart every app: an app deployed
// before (containers with no log config) keeps its containers and hashes
// across a start, because a start recomposes from the stored fragments and
// never resolves the apps again. Only the next deploy applies the cap.
func TestServerStartDoesNotRecompose(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	// Make the stored fragments what a pre-upgrade deploy left: app
	// containers with no Log, hashed that way.
	rows, err := store.Unscoped(f.st, "test").QueryContext(ctx, `SELECT app, node_id, fragment FROM app_fragments WHERE org_id=?`, org)
	if err != nil {
		t.Fatal(err)
	}
	type frag struct{ app, node, body string }
	var frags []frag
	for rows.Next() {
		var fr frag
		if err := rows.Scan(&fr.app, &fr.node, &fr.body); err != nil {
			t.Fatal(err)
		}
		frags = append(frags, fr)
	}
	rows.Close()
	if len(frags) == 0 {
		t.Fatal("no fragments stored")
	}
	for _, fr := range frags {
		var a model.Assignment
		if err := json.Unmarshal([]byte(fr.body), &a); err != nil {
			t.Fatal(err)
		}
		for i := range a.Containers {
			a.Containers[i].Log = nil
			if err := resolve.SetConfigHash(&a.Containers[i]); err != nil {
				t.Fatal(err)
			}
		}
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=? AND node_id=?`,
			string(b), org, fr.app, fr.node); err != nil {
			t.Fatal(err)
		}
	}
	start := func() {
		t.Helper()
		svc := NewService(Options{Store: f.st, Audit: f.log, Vault: f.vault, Data: fakeDriver{},
			Settings: settings.NewHolder(org, settingsLoad(f.settings, f.st)), SettingsStore: f.settings})
		if _, err := svc.RecomposeStale(ctx, org); err != nil {
			t.Fatal(err)
		}
	}
	start() // brings the stored assignment to the pre-upgrade state
	before, gen := storedAssignment(t, f)
	for _, c := range before.Containers {
		if c.Labels[resolve.LabelApp] != resolve.PlatformApp && c.Log != nil {
			t.Fatalf("%s still has a log config: %+v", c.Name, c.Log)
		}
	}
	start()
	after, gen2 := storedAssignment(t, f)
	if gen2 != gen {
		t.Errorf("a start raised the generation %d -> %d", gen, gen2)
	}
	hashes := func(a *model.Assignment) map[string]string {
		m := map[string]string{}
		for _, c := range a.Containers {
			m[c.Name] = c.ConfigHash
		}
		return m
	}
	if !reflect.DeepEqual(hashes(before), hashes(after)) {
		t.Errorf("a start changed container hashes: %v -> %v", hashes(before), hashes(after))
	}
}

// A recompose that fails at start is a setting-apply warning in Status, not
// a stop; a later start whose recompose succeeds clears it.
func TestStartupRecomposeFailureWarns(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	// A spec that no longer parses fails compose (its backup jobs), not
	// Status.
	var good []byte
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT raw FROM specs WHERE org_id=? AND app='galerie'`, org).Scan(&good); err != nil {
		t.Fatal(err)
	}
	setSpec := func(v []byte) {
		t.Helper()
		if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE specs SET raw=? WHERE org_id=? AND app='galerie'`, v, org); err != nil {
			t.Fatal(err)
		}
	}
	setSpec([]byte("name: [broken"))
	svc := NewService(Options{Store: f.st, Audit: f.log, Vault: f.vault, Data: fakeDriver{},
		Settings: settings.NewHolder(org, settingsLoad(f.settings, f.st)), SettingsStore: f.settings})
	if _, err := svc.RecomposeStale(ctx, org); err == nil {
		t.Fatal("a broken fragment recomposed")
	}
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	ws := warningsOf(st.Warnings, WarnSettingApply)
	if len(ws) != 1 || ws[0].Key != "" || !strings.Contains(ws[0].Message, "at start") {
		t.Fatalf("setting-apply warnings = %+v", st.Warnings)
	}
	if strings.Contains(ws[0].Message, sessionSecret) || strings.Contains(ws[0].Message, "broken") {
		t.Errorf("warning carries internals: %q", ws[0].Message)
	}
	// A clean save of a recomposing group that does not reach the broken
	// node (telemetry is off: no node) leaves the warning.
	res, err := svc.SaveSettings(ctx, OwnerActor(org, SourceCLI), settingsRequest(t, map[string]any{"telemetry.vm_port": 18429}), false)
	if err != nil || len(res.Warnings) != 0 {
		t.Fatalf("telemetry save: %+v, %v", res, err)
	}
	if st, _ := svc.Status(ctx, OwnerActor(org, SourceCLI)); len(warningsOf(st.Warnings, WarnSettingApply)) != 1 {
		t.Errorf("a clean recomposing save cleared the startup warning: %+v", st.Warnings)
	}
	setSpec(good)
	if _, err := svc.RecomposeStale(ctx, org); err != nil {
		t.Fatal(err)
	}
	if st, _ := svc.Status(ctx, OwnerActor(org, SourceCLI)); len(warningsOf(st.Warnings, WarnSettingApply)) != 0 {
		t.Errorf("warnings after a good recompose = %+v", st.Warnings)
	}
}

// A reschedule that fails records the Backups group; a warning that is no
// failure (none today) would not, and a clean apply clears it.
func TestOnlyFailedAppliesRecorded(t *testing.T) {
	rec := &rescheduleRecorder{}
	f := newRescheduleFixture(t, b2Conf, rec)
	ctx := context.Background()
	// A clean apply of a group records nothing.
	mustSaveSettings(t, f, map[string]any{"backup.schedule": "0 4 * * *"}, false)
	if st, _ := f.owner.Status(ctx); len(warningsOf(st.Warnings, WarnSettingApply)) != 0 {
		t.Errorf("a clean apply recorded %+v", st.Warnings)
	}
	rec.setFail(errors.New("loop gone"))
	mustSaveSettings(t, f, map[string]any{"backup.schedule": "0 5 * * *"}, false)
	if st, _ := f.owner.Status(ctx); len(warningsOf(st.Warnings, WarnSettingApply)) != 1 {
		t.Errorf("a failed reschedule recorded %+v", st.Warnings)
	}
}

// The networks and volumes a container start or removal brings are not
// named again; backup jobs are.
func TestNodeEffectTextFoldsNetworksAndVolumes(t *testing.T) {
	for _, tc := range []struct {
		e    NodeEffect
		want string
	}{
		{NodeEffect{Node: "box", Started: []string{"sg-otel"}, Updated: []string{"networks", "volumes"}}, "Starts sg-otel on box."},
		{NodeEffect{Node: "box", Removed: []string{"sg-otel"}, Updated: []string{"backup jobs", "networks"}},
			"Removes sg-otel on box. Updates backup jobs on box."},
		{NodeEffect{Node: "box", Recreated: []string{"a"}, Updated: []string{"networks"}}, "Recreates a on box. Updates networks on box."},
		{NodeEffect{Node: "box", Updated: []string{"networks", "volumes"}}, "Updates networks and volumes on box."},
	} {
		if got := tc.e.Text(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.e, got, tc.want)
		}
	}
}

// rawGet fetches path as the owner and returns the status and raw body.
func rawGet(t *testing.T, f *fixture, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.owner.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func rawValues(t *testing.T, values map[string]any) map[string]json.RawMessage {
	t.Helper()
	return settingsRequest(t, values).Values
}

func findView(t *testing.T, r *SettingsResponse, key string) SettingView {
	t.Helper()
	for _, v := range r.Settings {
		if v.Key == key {
			return v
		}
	}
	t.Fatalf("no %s in the settings list", key)
	return SettingView{}
}

func TestSettingsListShowsSourceAndDefault(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	r, err := f.owner.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Settings) != len(settings.All()) {
		t.Errorf("%d settings, want %d", len(r.Settings), len(settings.All()))
	}
	v := findView(t, r, "ingress.local_port")
	if v.Source != "default" || string(v.Default) != "18080" || string(v.Value) != "18080" || v.Set || v.UpdatedBy != "" {
		t.Errorf("unset = %+v", v)
	}
	if v.Title == "" || v.Explain == "" || v.Group != "ingress" || v.Scope != "server" || v.Apply != "recompose" || v.Type != "int" {
		t.Errorf("metadata = %+v", v)
	}
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"ingress.local_port": 18081}), false); err != nil {
		t.Fatal(err)
	}
	one, err := f.owner.Setting(ctx, "ingress.local_port")
	if err != nil {
		t.Fatal(err)
	}
	if one.Source != "set" || one.UpdatedBy != "owner" || string(one.Value) != "18081" || string(one.Default) != "18080" || one.UpdatedAt.IsZero() {
		t.Errorf("set = %+v", one)
	}
	if _, err := f.owner.Setting(ctx, "nope"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("unknown key: err = %v", err)
	}
	if _, err := f.srv.Service().Setting(ctx, OwnerActor(org, SourceCLI), "nope"); kindOf(err) != KindNotFound {
		t.Errorf("unknown key kind: err = %v", err)
	}
}

func TestSettingsPutOneGroupOnly(t *testing.T) {
	f := newFixture(t, time.Second)
	_, err := f.owner.PutSettings(context.Background(), rawValues(t, map[string]any{
		"cloudflare.enabled": true, "ingress.local_port": 18081}), false)
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest || !strings.Contains(e.Message, "Cloudflare") || !strings.Contains(e.Message, "Ingress") {
		t.Fatalf("err = %v", err)
	}
}

func TestSettingsPutDryRun(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	res, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"domain": "dry.example.com"}), true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.DryRun || res.Group != "general" || len(res.Effects) == 0 {
		t.Errorf("dry run = %+v", res)
	}
	v, err := f.owner.Setting(ctx, "domain")
	if err != nil || string(v.Value) != `"example.com"` {
		t.Errorf("after dry run: %+v, %v", v, err)
	}
	res, err = f.owner.PutSettings(ctx, rawValues(t, map[string]any{"domain": "real.example.com"}), false)
	if err != nil || res.DryRun {
		t.Fatalf("save = %+v, %v", res, err)
	}
	if v, _ := f.owner.Setting(ctx, "domain"); string(v.Value) != `"real.example.com"` {
		t.Errorf("after save: %+v", v)
	}
}

func TestSettingsDryRunQueryRejectsGarbage(t *testing.T) {
	f := newFixture(t, time.Second)
	req, _ := http.NewRequest(http.MethodPut, f.http.URL+"/v1/settings?dry_run=maybe", strings.NewReader(`{"values":{"domain":"x.example.com"}}`))
	req.Header.Set("Authorization", "Bearer "+f.owner.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestSettingsNullResets(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.PutSettings(ctx, map[string]json.RawMessage{"ingress.local_port": json.RawMessage("18081")}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.PutSettings(ctx, map[string]json.RawMessage{"ingress.local_port": json.RawMessage("null")}, false); err != nil {
		t.Fatal(err)
	}
	v, err := f.owner.Setting(ctx, "ingress.local_port")
	if err != nil || v.Source != "default" || string(v.Value) != "18080" || v.Set {
		t.Errorf("after reset: %+v, %v", v, err)
	}
}

func TestSecretSettingNeverReturned(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	const tok = "cf-sEcr3t-t0ken-9f8e7d"
	body, err := json.Marshal(SettingsRequest{Values: rawValues(t, map[string]any{"cloudflare.api_token": tok})})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPut, f.http.URL+"/v1/settings", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+f.owner.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	put, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(put), tok) {
		t.Fatalf("PUT = %d (leaks token: %v)", resp.StatusCode, strings.Contains(string(put), tok))
	}
	for _, path := range []string{"/v1/settings", "/v1/settings/cloudflare.api_token"} {
		status, b := rawGet(t, f, path)
		if status != http.StatusOK || strings.Contains(b, tok) {
			t.Errorf("GET %s = %d (leaks token: %v)", path, status, strings.Contains(b, tok))
		}
	}
	v, err := f.owner.Setting(ctx, "cloudflare.api_token")
	if err != nil {
		t.Fatal(err)
	}
	if !v.Set || v.Source != "set" || string(v.Value) != "null" || v.UpdatedBy != "owner" || v.UpdatedAt.IsZero() || !v.Secret {
		t.Errorf("secret view = %+v", v)
	}
	// Unset secret.
	f2 := newFixture(t, time.Second)
	if v, _ := f2.owner.Setting(ctx, "cloudflare.api_token"); v.Set || v.Source != "default" || string(v.Value) != "null" {
		t.Errorf("unset secret = %+v", v)
	}
	// An invalid secret value is refused without echoing it.
	const bad = "cf-bad-0bj3ct-v4lue"
	_, err = f.owner.PutSettings(ctx, rawValues(t, map[string]any{"cloudflare.api_token": map[string]string{"x": bad}}), false)
	var pe *Error
	if !errors.As(err, &pe) || pe.Status != http.StatusBadRequest || strings.Contains(pe.Message, bad) {
		t.Errorf("err = %v", err)
	}
}

func TestReadOnlySettingRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	_, err := f.owner.PutSettings(context.Background(), rawValues(t, map[string]any{"backup.recovery_key_confirmed": true}), false)
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest || !strings.Contains(e.Message, "backup.recovery_key_confirmed") {
		t.Fatalf("err = %v", err)
	}
	v, err := f.owner.Setting(context.Background(), "backup.recovery_key_confirmed")
	if err != nil || !v.ReadOnly {
		t.Errorf("view = %+v, %v", v, err)
	}
}

func TestNodeTokenCannotPutSettings(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	var e *Error
	if _, err := f.node.PutSettings(ctx, rawValues(t, map[string]any{"domain": "x.example.com"}), false); !errors.As(err, &e) || e.Status != http.StatusForbidden {
		t.Errorf("PUT: err = %v", err)
	}
	if _, err := f.node.Settings(ctx); !errors.As(err, &e) || e.Status != http.StatusForbidden {
		t.Errorf("GET list: err = %v", err)
	}
	if _, err := f.node.Setting(ctx, "domain"); !errors.As(err, &e) || e.Status != http.StatusForbidden {
		t.Errorf("GET key: err = %v", err)
	}
}

func TestSettingsIgnoredKeysListed(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.IgnoredKeys = []string{"domain", "registry"} })
	r, err := f.owner.Settings(context.Background())
	if err != nil || !slices.Equal(r.Ignored, []string{"domain", "registry"}) {
		t.Errorf("ignored = %v, %v", r, err)
	}
	g := newFixture(t, time.Second)
	if r, _ := g.owner.Settings(context.Background()); len(r.Ignored) != 0 {
		t.Errorf("ignored = %v", r.Ignored)
	}
}

// A non-default org sees the default org's row of a server setting, and
// its own row of an org setting.
func TestSettingsServerScopeComesFromDefaultOrg(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"ingress.local_port": 18081}), false); err != nil {
		t.Fatal(err)
	}
	r, err := f.srv.Service().Settings(ctx, OwnerActor("other", SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	var port, domain SettingView
	for _, v := range r.Settings {
		switch v.Key {
		case "ingress.local_port":
			port = v
		case "domain":
			domain = v
		}
	}
	if port.Source != "set" || string(port.Value) != "18081" {
		t.Errorf("server setting in other org = %+v", port)
	}
	if domain.Source != "default" || domain.Set {
		t.Errorf("org setting in other org = %+v", domain)
	}
}

func TestSettingsWarningFromFailedApply(t *testing.T) {
	f := newFixture(t, time.Second)
	f.srv.Service().setApplyFailure(org, settings.GroupIngress, "the Ingress settings are saved but could not be applied now")
	r, err := f.owner.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if w := findView(t, r, "ingress.edge_subnet").Warning; !strings.Contains(w, "could not be applied") {
		t.Errorf("warning = %q", w)
	}
	if w := findView(t, r, "domain").Warning; w != "" {
		t.Errorf("general warning = %q", w)
	}
}

const recoveryKeyMessage = "Recovery key not confirmed as stored off this box"

func TestRecoveryKeyWarningUntilConfirmed(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ws := warningsOf(st.Warnings, WarnRecoveryKey)
	if len(ws) != 1 || ws[0].Message != recoveryKeyMessage || ws[0].Key != "backup.recovery_key_confirmed" {
		t.Fatalf("warnings before = %+v", st.Warnings)
	}
	if err := f.owner.ConfirmRecoveryKey(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = f.owner.Status(ctx)
	if ws := warningsOf(st.Warnings, WarnRecoveryKey); len(ws) != 0 {
		t.Errorf("warning after confirm: %+v", ws)
	}
	v, err := f.owner.Setting(ctx, "backup.recovery_key_confirmed")
	if err != nil || string(v.Value) != "true" || !v.Set {
		t.Errorf("setting = %+v, %v", v, err)
	}
	// Confirming twice succeeds both times.
	if err := f.owner.ConfirmRecoveryKey(ctx); err != nil {
		t.Errorf("second confirm: %v", err)
	}
}

func TestConfirmRecoveryKeyAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.owner.ConfirmRecoveryKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.ConfirmRecoveryKey(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.AuditList(ctx, AuditQuery{Action: "recovery_key.confirm"})
	if err != nil {
		t.Fatal(err)
	}
	// The second confirm changes nothing and writes no second entry.
	if len(res.Entries) != 1 || res.Entries[0].Source != "cli" || res.Entries[0].Actor != "owner" {
		t.Fatalf("entries = %+v", res.Entries)
	}
	if b, _ := json.Marshal(res.Entries[0].Data); strings.Contains(string(b), "key material") {
		t.Errorf("entry data = %s", b)
	}
	// A node token cannot confirm.
	var e *Error
	if err := f.node.ConfirmRecoveryKey(ctx); !errors.As(err, &e) || e.Status != http.StatusForbidden {
		t.Errorf("node confirm: err = %v", err)
	}
}

func TestRecoveryKeyNotSettable(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	_, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"backup.recovery_key_confirmed": true}), false)
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest || !strings.Contains(e.Message, "sheerglass recovery-key confirm") {
		t.Fatalf("err = %v", err)
	}
	if st, _ := f.owner.Status(ctx); len(warningsOf(st.Warnings, WarnRecoveryKey)) != 1 {
		t.Errorf("a refused save confirmed the key: %+v", st.Warnings)
	}
}

// Confirming is not a Backups save: it must not clear the failed-apply
// warning of a reschedule that failed.
func TestConfirmRecoveryKeyKeepsApplyFailure(t *testing.T) {
	rec := &rescheduleRecorder{}
	f := newRescheduleFixture(t, b2Conf, rec)
	ctx := context.Background()
	rec.setFail(errors.New("loop gone"))
	mustSaveSettings(t, f, map[string]any{"backup.schedule": "0 5 * * *"}, false)
	if st, _ := f.owner.Status(ctx); len(warningsOf(st.Warnings, WarnSettingApply)) != 1 {
		t.Fatalf("no failed apply to keep: %+v", st.Warnings)
	}
	if err := f.owner.ConfirmRecoveryKey(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ := f.owner.Status(ctx)
	if len(warningsOf(st.Warnings, WarnSettingApply)) != 1 || len(warningsOf(st.Warnings, WarnRecoveryKey)) != 0 {
		t.Errorf("warnings after confirm = %+v", st.Warnings)
	}
}

func TestRecoveryKeyDryRunRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	_, err := f.owner.PutSettings(context.Background(), rawValues(t, map[string]any{"backup.recovery_key_confirmed": true}), true)
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest || !strings.Contains(e.Message, "sheerglass recovery-key confirm") {
		t.Fatalf("dry run err = %v", err)
	}
}

// Moving ingress off a node that ran only the platform containers empties
// its assignment. Removing them is the save itself, so the server confirms
// it: the agent's remove-all guard accepts the assignment. The same holds
// for a recompose at start.
func TestRecomposeConfirmsRemovingOnlyPlatformContainers(t *testing.T) {
	for _, atStart := range []bool{false, true} {
		f := newFixture(t, time.Second)
		ctx := context.Background()
		laptop := registerNode(t, f, "laptop")
		mustSaveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2"}, false) // sg-caddy on box
		if !nodeHas(t, f, f.nodeID, ingress.CaddyName) {
			t.Fatal("no sg-caddy on box to start with")
		}
		if atStart {
			if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT OR REPLACE INTO settings(org_id, key, value, updated_at, updated_by)
				VALUES(?, 'ingress.node', '"laptop"', 1, 'owner')`, org); err != nil {
				t.Fatal(err)
			}
			svc := NewService(Options{Store: f.st, Audit: f.log, Vault: f.vault, Data: fakeDriver{},
				Settings: settings.NewHolder(org, settingsLoad(f.settings, f.st)), SettingsStore: f.settings})
			if _, err := svc.RecomposeStale(ctx, org); err != nil {
				t.Fatal(err)
			}
		} else {
			mustSaveSettings(t, f, map[string]any{"ingress.node": "laptop"}, false)
		}
		a, _ := storedAssignment(t, f)
		if len(a.Containers) != 0 {
			t.Fatalf("atStart=%v: box still runs %d containers", atStart, len(a.Containers))
		}
		if a.RefusesRemoveAll() {
			t.Errorf("atStart=%v: the agent refuses box's emptied assignment (confirm_remove_all unset)", atStart)
		}
		if !nodeHas(t, f, laptop, ingress.CaddyName) {
			t.Errorf("atStart=%v: sg-caddy did not move to laptop", atStart)
		}
	}
}

// Only platform containers are confirmed away: an app container that would
// go keeps the agent's guard.
func TestConfirmRemoveAllOnlyForPlatform(t *testing.T) {
	plat := model.Container{Name: ingress.CaddyName, Labels: map[string]string{resolve.LabelApp: resolve.PlatformApp}}
	app := model.Container{Name: "sg-galerie-web", Labels: map[string]string{resolve.LabelApp: "galerie"}}
	for _, c := range []struct {
		name     string
		old, now []model.Container
		want     bool
	}{
		{"only platform removed", []model.Container{plat}, nil, true},
		{"an app container removed", []model.Container{plat, app}, nil, false},
		{"nothing ran", nil, nil, false},
		{"containers remain", []model.Container{plat, app}, []model.Container{app}, false},
	} {
		a := &model.Assignment{Containers: c.now}
		confirmPlatformRemoval(&model.Assignment{Containers: c.old}, a)
		if a.ConfirmRemoveAll != c.want {
			t.Errorf("%s: confirm_remove_all = %v, want %v", c.name, a.ConfirmRemoveAll, c.want)
		}
	}
}

// A Backups save between a deploy's checks and its transaction refuses the
// deploy with a message to retry, so the deploy never composes the nodes
// it touches with the targets the save replaced.
func TestDeployRetriesWhenBackupTargetsChange(t *testing.T) {
	rec := &rescheduleRecorder{}
	f := newRescheduleFixture(t, b2Conf, rec)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: b2\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	paused, resume := make(chan struct{}), make(chan struct{})
	hook := func() {
		close(paused)
		<-resume
	}
	f.srv.Service().beforeDeployTx.Store(&hook)
	done := make(chan error, 1)
	go func() {
		_, err := f.owner.Deploy(ctx, "shop", shopSpec, nil)
		done <- err
	}()
	select {
	case <-paused:
	case err := <-done:
		t.Fatalf("deploy finished without pausing: %v", err)
	case <-time.After(testwait.Ceiling):
		t.Fatal("deploy never reached the hook")
	}
	moved := slices.Clone(b2Conf.Targets)
	moved[0].Repo = "s3:https://s3.example.com/moved"
	mustSaveSettings(t, f, map[string]any{"backup.targets": moved}, false)
	close(resume)
	err := <-done
	if ae := (*Error)(nil); !errors.As(err, &ae) || ae.Status != http.StatusConflict {
		t.Errorf("err = %v, want HTTP 409", err)
	}
	if err != nil && (!strings.Contains(err.Error(), "backup targets changed") || !strings.Contains(err.Error(), "deploy again")) {
		t.Errorf("err = %v", err)
	}
	a, _ := storedAssignment(t, f)
	if len(a.Backups) == 0 {
		t.Fatal("box has no backup jobs to check")
	}
	for _, j := range a.Backups {
		for _, tg := range j.Targets {
			if tg.Name == "b2" && tg.Repo != moved[0].Repo {
				t.Errorf("job %s/%s keeps b2 at %s, want %s", j.App, j.Resource, tg.Repo, moved[0].Repo)
			}
		}
	}
}

// A client that goes away after the save commits (a closed tab, Ctrl-C)
// does not leave the change saved but not applied.
func TestSettingsApplySurvivesClientDisconnect(t *testing.T) {
	f := newFixture(t, time.Second)
	svc := f.srv.Service()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hook := func() { cancel() }
	svc.afterSettingsCommit.Store(&hook)
	res, err := svc.SaveSettings(ctx, OwnerActor(org, SourceUI), settingsRequest(t, map[string]any{"ingress.caddy_image": "caddy:2.9"}), false)
	svc.afterSettingsCommit.Store(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %q, want the save applied", res.Warnings)
	}
	a, _ := storedAssignment(t, f)
	if c, _ := container(a, ingress.CaddyName); c.Image != "caddy:2.9" {
		t.Errorf("sg-caddy image = %q, want caddy:2.9", c.Image)
	}
}

// The failed-apply warning names the recoveries that work: saving the
// group again, or restarting sheerglassd (a later deploy only recomposes
// the nodes it touches).
func TestFailedApplyWordingNamesRecovery(t *testing.T) {
	f := newFixture(t, time.Second)
	svc := f.srv.Service()
	// The recompose cannot read the assignments: the apply fails after the
	// save committed.
	hook := func() {
		if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `ALTER TABLE assignments RENAME TO assignments_gone`); err != nil {
			t.Error(err)
		}
	}
	svc.afterSettingsCommit.Store(&hook)
	res, err := saveSettings(t, f, map[string]any{"ingress.caddy_image": "caddy:2.9"}, false)
	svc.afterSettingsCommit.Store(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(res.Warnings, " ")
	if !strings.Contains(w, "save the Ingress settings again or restart sheerglassd") || strings.Contains(w, "next deploy") {
		t.Errorf("warning = %q", w)
	}
}

// The settings views (`sheerglass settings list`/`get`, the UI) and the
// audit log show a backup repository URL's password masked; the stored
// value keeps it.
func TestBackupRepoPasswordMaskedInViews(t *testing.T) {
	f := newFixture(t, time.Second)
	const pw = "rest-url-p4ss"
	targets := []config.TargetConf{{Name: "rest", Repo: "rest:https://backup:" + pw + "@rest.example.test/repo",
		PasswordSecret: "REST_RESTIC_PASSWORD", Offbox: true}}
	mustSaveSettings(t, f, map[string]any{"backup.targets": targets}, false)
	for _, path := range []string{"/v1/settings", "/v1/settings/backup.targets", "/v1/audit"} {
		code, b := rawGet(t, f, path)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d", path, code)
		}
		if strings.Contains(b, pw) {
			t.Errorf("%s shows the repo password", path)
		}
		if path != "/v1/audit" && !strings.Contains(b, settings.RepoPasswordMask) {
			t.Errorf("%s does not show the masked repo: %.300s", path, b)
		}
	}
	snap, err := f.settings.Snapshot(context.Background(), allApps(f.st, org))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Backup.Targets[0].Repo != targets[0].Repo {
		t.Errorf("stored repo = %q", snap.Backup.Targets[0].Repo)
	}
}

const (
	zoneShop  = "0123456789abcdef0123456789abcdef"
	zoneBlog  = "1123456789abcdef0123456789abcdef"
	zoneOther = "2123456789abcdef0123456789abcdef"
)

// zonesFixture is a server whose Cloudflare token is set, over cf, and
// example.com (the fixture's domain) a managed zone.
func zonesFixture(t *testing.T, cf *fakeCloudflare) *fixture {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = cf })
	mustSaveSettings(t, f, map[string]any{
		"cloudflare.zones":     []config.ZoneConf{{ID: zoneShop, Name: "example.com"}},
		"cloudflare.api_token": "cf-t0ken-value",
	}, false)
	return f
}

func TestZonesEndpointMarksManaged(t *testing.T) {
	cf := newFakeCloudflare()
	cf.zones = []ingress.Zone{
		{ID: zoneOther, Name: "other.org", Status: "active"},
		{ID: zoneShop, Name: "example.com", Status: "active"},
		{ID: zoneBlog, Name: "blog.example.net", Status: "pending"},
	}
	f := zonesFixture(t, cf)
	v, err := f.owner.Zones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Zones) != 3 {
		t.Fatalf("zones = %+v, want 3", v.Zones)
	}
	var names []string
	for _, z := range v.Zones {
		names = append(names, z.Name)
		if z.Managed != (z.ID == zoneShop) {
			t.Errorf("%s: managed = %v", z.Name, z.Managed)
		}
	}
	if !slices.Equal(names, []string{"blog.example.net", "example.com", "other.org"}) {
		t.Errorf("zones in order %q, want by name", names)
	}
	if !v.Token.Active || len(v.Token.Missing) != 0 {
		t.Errorf("token = %+v", v.Token)
	}
	// A managed zone the token no longer sees stays listed, so saving the
	// picker does not drop it unseen.
	cf.mu.Lock()
	cf.zones = cf.zones[:1]
	cf.mu.Unlock()
	v, err = f.owner.Zones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Zones) != 2 || v.Zones[0].ID != zoneShop || !v.Zones[0].Managed || !v.Zones[0].Unlisted {
		t.Errorf("zones = %+v, want example.com managed and unlisted first", v.Zones)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "cf-t0ken-value") {
		t.Error("the zones view carries the token")
	}
}

func TestZonesEndpointTokenWithoutZoneRead(t *testing.T) {
	cf := newFakeCloudflare()
	cf.check = &ingress.TokenCheck{Active: true, Missing: []string{"Zone:Read"}}
	f := zonesFixture(t, cf)
	_, err := f.owner.Zones(context.Background())
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "Zone:Read") || strings.Contains(err.Error(), "cf-t0ken-value") {
		t.Errorf("err = %v", err)
	}
	cf.check = &ingress.TokenCheck{}
	_, err = f.owner.Zones(context.Background())
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "not active") {
		t.Errorf("err = %v", err)
	}
}

// Without a token there is nothing to list zones with: KindInvalid naming
// cloudflare.api_token. The registrar is reached with Cloudflare off, since
// turning it on needs a zone picked first.
func TestZonesNeedTheToken(t *testing.T) {
	cf := newFakeCloudflare()
	cf.zones = []ingress.Zone{{ID: zoneShop, Name: "example.com", Status: "active"}}
	var built int
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.NewCloudflare = func(settings.Cloudflare, string) ingress.Cloudflare { built++; return cf }
	})
	_, err := f.owner.Zones(context.Background())
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "cloudflare.api_token") {
		t.Errorf("err = %v", err)
	}
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-t0ken-value"}, false)
	v, err := f.owner.Zones(context.Background())
	if err != nil || len(v.Zones) != 1 || v.Zones[0].Managed || built != 1 {
		t.Errorf("zones = %+v, %v (clients built %d)", v.Zones, err, built)
	}
}

// settingsLoad is a Holder's load function over ss: each org through an
// all-apps handle on st.
func settingsLoad(ss *settings.Store, st *store.Store) func(context.Context, string) (*settings.Snapshot, error) {
	return func(ctx context.Context, org string) (*settings.Snapshot, error) {
		return ss.Snapshot(ctx, allApps(st, org))
	}
}
