package settings

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// raw marshals v for a values map.
func raw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vals(t *testing.T, kv ...any) map[string]json.RawMessage {
	t.Helper()
	m := map[string]json.RawMessage{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = raw(t, kv[i+1])
	}
	return m
}

func mustBuild(t *testing.T, values map[string]json.RawMessage, secrets map[string]bool) *Snapshot {
	t.Helper()
	s, err := Build(values, secrets)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return s
}

func buildErr(t *testing.T, values map[string]json.RawMessage, secrets map[string]bool) error {
	t.Helper()
	_, err := Build(values, secrets)
	if err == nil {
		t.Fatal("Build succeeded, want an error")
	}
	return err
}

var validTypes = []string{"string", "int", "bool", "list", "map", "secret"}

func TestRegistryComplete(t *testing.T) {
	seen := map[string]bool{}
	groups := Groups()
	inGroups := map[string]bool{}
	for _, g := range groups {
		for _, k := range GroupKeys(g) {
			inGroups[k] = true
		}
	}
	for _, e := range All() {
		if e.Key == "" {
			t.Fatal("entry without a key")
		}
		if seen[e.Key] {
			t.Errorf("%s: key appears twice", e.Key)
		}
		seen[e.Key] = true
		if strings.TrimSpace(e.Title) == "" {
			t.Errorf("%s: no Title", e.Key)
		}
		if strings.TrimSpace(e.Explain) == "" {
			t.Errorf("%s: no Explain", e.Key)
		}
		if e.Validate == nil {
			t.Errorf("%s: no Validate", e.Key)
		}
		if !slices.Contains(groups, e.Group) {
			t.Errorf("%s: group %q is not in Groups()", e.Key, e.Group)
		}
		if e.Scope != ScopeOrg && e.Scope != ScopeServer {
			t.Errorf("%s: scope %q", e.Key, e.Scope)
		}
		switch e.Apply {
		case ApplyLive, ApplyNextDeploy, ApplyRecompose, ApplyReschedule, ApplyReconnect:
		default:
			t.Errorf("%s: apply %q", e.Key, e.Apply)
		}
		if !slices.Contains(validTypes, e.Type) {
			t.Errorf("%s: type %q is not one of %v", e.Key, e.Type, validTypes)
		}
		if (e.Type == "secret") != e.Secret {
			t.Errorf("%s: type %q but Secret=%v", e.Key, e.Type, e.Secret)
		}
		if e.Secret {
			if e.VaultName == "" {
				t.Errorf("%s: secret without VaultName", e.Key)
			}
			if e.Default != "" {
				t.Errorf("%s: secret default %v, want \"\"", e.Key, e.Default)
			}
		} else if e.Default == nil && !e.Required {
			t.Errorf("%s: no Default and not Required", e.Key)
		}
		if e.Required && e.Default != nil {
			t.Errorf("%s: Required with a Default", e.Key)
		}
		if !inGroups[e.Key] {
			t.Errorf("%s: not listed by GroupKeys", e.Key)
		}
		got, ok := Lookup(e.Key)
		if !ok || got.Key != e.Key {
			t.Errorf("Lookup(%q) = %v, %v", e.Key, got.Key, ok)
		}
	}
	if len(inGroups) != len(seen) {
		t.Errorf("GroupKeys lists %d keys, All has %d", len(inGroups), len(seen))
	}
	want := []Group{GroupGeneral, GroupCloudflare, GroupIngress, GroupPublic, GroupTailnet, GroupBackups, GroupNotify, GroupCleanup, GroupTelemetry, GroupSizes}
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("Groups() = %v, want %v", groups, want)
	}
	if _, ok := Lookup("no.such.key"); ok {
		t.Error("Lookup of an unknown key succeeded")
	}
}

// Every default passes its own validation (required keys have none).
func TestDefaultsValidate(t *testing.T) {
	for _, e := range All() {
		if e.Required || e.Secret {
			continue
		}
		if err := e.Validate(e.Default); err != nil {
			t.Errorf("%s: default %v fails validation: %v", e.Key, e.Default, err)
		}
		if err := e.Validate(raw(t, e.Default)); err != nil {
			t.Errorf("%s: default as JSON fails validation: %v", e.Key, err)
		}
	}
}

func TestSystemMarks(t *testing.T) {
	var got []string
	for _, e := range All() {
		if e.System {
			got = append(got, e.Key)
		}
	}
	slices.Sort(got)
	want := []string{"backup.schedule", "backup.self_target", "cloudflare.account_id", "cloudflare.api_token",
		"cloudflare.enabled", "cloudflare.zones", "smtp.from", "smtp.host", "smtp.password", "smtp.port", "smtp.tls", "smtp.username"}
	if !slices.Equal(got, want) {
		t.Errorf("System entries = %v, want %v", got, want)
	}
	e, _ := Lookup("backup.schedule")
	if !e.IsSystem("default", "default") || e.IsSystem("acme", "default") {
		t.Error("a System entry is system in the default org only")
	}
	e, _ = Lookup("ingress.local_port")
	if !e.IsSystem("acme", "default") {
		t.Error("a server-scoped entry is always system")
	}
	e, _ = Lookup("domain")
	if e.IsSystem("default", "default") {
		t.Error("domain is not system")
	}
}

// The registry as the brief lists it: type, group, scope, apply.
func TestRegistryShape(t *testing.T) {
	type row struct {
		typ   string
		group Group
		scope Scope
		apply Apply
	}
	want := map[string]row{
		"domain":                            {"string", GroupGeneral, ScopeOrg, ApplyLive},
		"registry":                          {"string", GroupGeneral, ScopeOrg, ApplyLive},
		"registry.username":                 {"string", GroupGeneral, ScopeOrg, ApplyLive},
		"registry.pull_token":               {"secret", GroupGeneral, ScopeOrg, ApplyLive},
		"ui.checklist.dismissed":            {"list", GroupGeneral, ScopeOrg, ApplyLive},
		"cloudflare.enabled":                {"bool", GroupCloudflare, ScopeOrg, ApplyReconnect},
		"cloudflare.account_id":             {"string", GroupCloudflare, ScopeOrg, ApplyReconnect},
		"cloudflare.zones":                  {"list", GroupCloudflare, ScopeOrg, ApplyReconnect},
		"cloudflare.api_token":              {"secret", GroupCloudflare, ScopeOrg, ApplyReconnect},
		"ingress.node":                      {"string", GroupIngress, ScopeServer, ApplyRecompose},
		"ingress.edge_subnet":               {"string", GroupIngress, ScopeServer, ApplyRecompose},
		"ingress.local_port":                {"int", GroupIngress, ScopeServer, ApplyRecompose},
		"ingress.verify_port":               {"int", GroupIngress, ScopeServer, ApplyRecompose},
		"ingress.caddy_image":               {"string", GroupIngress, ScopeServer, ApplyRecompose},
		"ingress.cloudflared_image":         {"string", GroupIngress, ScopeServer, ApplyRecompose},
		"public.mode":                       {"string", GroupPublic, ScopeServer, ApplyRecompose},
		"public.hostname":                   {"string", GroupPublic, ScopeServer, ApplyRecompose},
		"public.nodes":                      {"bool", GroupPublic, ScopeServer, ApplyRecompose},
		"public.dns01":                      {"bool", GroupPublic, ScopeServer, ApplyRecompose},
		"public.dns01_token":                {"secret", GroupPublic, ScopeServer, ApplyRecompose},
		"tailnet.auth_key":                  {"secret", GroupTailnet, ScopeServer, ApplyRecompose},
		"tailnet.control_url":               {"string", GroupTailnet, ScopeServer, ApplyRecompose},
		"tailnet.image":                     {"string", GroupTailnet, ScopeServer, ApplyRecompose},
		"tailnet.hostname":                  {"string", GroupTailnet, ScopeServer, ApplyRecompose},
		"tailnet.subnet":                    {"string", GroupTailnet, ScopeServer, ApplyRecompose},
		"backup.schedule":                   {"string", GroupBackups, ScopeOrg, ApplyReschedule},
		"backup.targets":                    {"list", GroupBackups, ScopeOrg, ApplyReschedule},
		"backup.self_target":                {"string", GroupBackups, ScopeOrg, ApplyReschedule},
		"backup.offbox_default":             {"string", GroupBackups, ScopeOrg, ApplyReschedule},
		"backup.recovery_key_confirmed":     {"bool", GroupBackups, ScopeOrg, ApplyLive},
		"telemetry.enabled":                 {"bool", GroupTelemetry, ScopeServer, ApplyRecompose},
		"telemetry.node":                    {"string", GroupTelemetry, ScopeServer, ApplyRecompose},
		"telemetry.images":                  {"map", GroupTelemetry, ScopeServer, ApplyRecompose},
		"telemetry.metrics_retention":       {"string", GroupTelemetry, ScopeServer, ApplyRecompose},
		"telemetry.logs_retention":          {"string", GroupTelemetry, ScopeServer, ApplyRecompose},
		"telemetry.vm_port":                 {"int", GroupTelemetry, ScopeServer, ApplyRecompose},
		"telemetry.vl_port":                 {"int", GroupTelemetry, ScopeServer, ApplyRecompose},
		"telemetry.collector_docker_socket": {"bool", GroupTelemetry, ScopeServer, ApplyRecompose},
		"agents.max_grant_days":             {"int", GroupGeneral, ScopeOrg, ApplyLive},
		"agents.extra_risky":                {"list", GroupGeneral, ScopeOrg, ApplyLive},
		"updates.auto_patch":                {"bool", GroupGeneral, ScopeServer, ApplyLive},
		"listen.plain_http":                 {"bool", GroupGeneral, ScopeServer, ApplyLive},
		"sizes":                             {"map", GroupSizes, ScopeOrg, ApplyNextDeploy},
		"smtp.host":                         {"string", GroupNotify, ScopeOrg, ApplyLive},
		"smtp.port":                         {"int", GroupNotify, ScopeOrg, ApplyLive},
		"smtp.username":                     {"string", GroupNotify, ScopeOrg, ApplyLive},
		"smtp.password":                     {"secret", GroupNotify, ScopeOrg, ApplyLive},
		"smtp.from":                         {"string", GroupNotify, ScopeOrg, ApplyLive},
		"smtp.tls":                          {"string", GroupNotify, ScopeOrg, ApplyLive},
		"notify.allowed_private_hosts":      {"list", GroupNotify, ScopeServer, ApplyLive},
		"cleanup.time":                      {"string", GroupCleanup, ScopeServer, ApplyLive},
		"cleanup.threshold":                 {"int", GroupCleanup, ScopeServer, ApplyLive},
		"cleanup.keep":                      {"int", GroupCleanup, ScopeServer, ApplyLive},
	}
	all := All()
	if len(all) != len(want) {
		t.Errorf("All() has %d entries, want %d", len(all), len(want))
	}
	for _, e := range all {
		w, ok := want[e.Key]
		if !ok {
			t.Errorf("unexpected key %s", e.Key)
			continue
		}
		if got := (row{e.Type, e.Group, e.Scope, e.Apply}); got != w {
			t.Errorf("%s = %+v, want %+v", e.Key, got, w)
		}
	}
	for _, k := range []string{"domain", "registry"} {
		if e, _ := Lookup(k); !e.Required {
			t.Errorf("%s is not Required", k)
		}
	}
	if e, _ := Lookup("cloudflare.api_token"); !e.Secret || e.VaultName != "CLOUDFLARE_API_TOKEN" {
		t.Errorf("cloudflare.api_token: Secret=%v VaultName=%q", e.Secret, e.VaultName)
	}
	if e, _ := Lookup("backup.recovery_key_confirmed"); !e.ReadOnly {
		t.Error("backup.recovery_key_confirmed is not ReadOnly")
	}
	if got := GroupKeys(GroupCloudflare); !reflect.DeepEqual(got, []string{"cloudflare.enabled", "cloudflare.account_id", "cloudflare.zones", "cloudflare.api_token"}) {
		t.Errorf("GroupKeys(cloudflare) = %v", got)
	}
}

// Plan note 8 and finding 19: these explanations say what the setting does.
func TestExplanationsSayWhatTheyMust(t *testing.T) {
	e, _ := Lookup("backup.schedule")
	for _, s := range []string{"control plane", "own", "spec"} {
		if !strings.Contains(e.Explain, s) {
			t.Errorf("backup.schedule explanation lacks %q: %s", s, e.Explain)
		}
	}
	e, _ = Lookup("sizes")
	for _, s := range []string{"small", "next deploy", "fail"} {
		if !strings.Contains(e.Explain, s) {
			t.Errorf("sizes explanation lacks %q: %s", s, e.Explain)
		}
	}
	e, _ = Lookup("domain")
	if want := "The default zone: the one preselected for new domains; must be one of cloudflare.zones when Cloudflare is on."; e.Explain != want {
		t.Errorf("domain explanation = %q, want %q", e.Explain, want)
	}
}

func TestDefaultsMatchPreviousConfig(t *testing.T) {
	s := mustBuild(t, nil, nil)
	if s.Ingress.EdgeSubnet != config.DefaultEdgeSubnet {
		t.Errorf("EdgeSubnet = %q", s.Ingress.EdgeSubnet)
	}
	if s.Ingress.LocalPort != 18080 {
		t.Errorf("LocalPort = %d", s.Ingress.LocalPort)
	}
	if s.Ingress.CaddyImage != config.DefaultCaddyImage || s.Ingress.CloudflaredImage != config.DefaultCloudflaredImage {
		t.Errorf("images = %q, %q", s.Ingress.CaddyImage, s.Ingress.CloudflaredImage)
	}
	if s.Backup.Schedule != "0 3 * * *" {
		t.Errorf("Schedule = %q", s.Backup.Schedule)
	}
	want := map[string]config.Size{
		"small":  {CPUs: 0.5, MemoryMB: 512},
		"medium": {CPUs: 1, MemoryMB: 1024},
		"large":  {CPUs: 2, MemoryMB: 4096},
	}
	if !reflect.DeepEqual(s.Sizes, want) {
		t.Errorf("Sizes = %v", s.Sizes)
	}
	if !reflect.DeepEqual(config.DefaultSizes(), want) {
		t.Errorf("config.DefaultSizes() = %v", config.DefaultSizes())
	}
	if s.Telemetry.MetricsRetention != "30d" || s.Telemetry.LogsRetention != "14d" {
		t.Errorf("retention = %q, %q", s.Telemetry.MetricsRetention, s.Telemetry.LogsRetention)
	}
	if s.Telemetry.VMPort != 18428 || s.Telemetry.VLPort != 19428 {
		t.Errorf("ports = %d, %d", s.Telemetry.VMPort, s.Telemetry.VLPort)
	}
	if s.Domain != "" || s.Registry != "" || s.TelemetryEnabled || s.Cloudflare.Enabled || s.RecoveryKeyConfirmed {
		t.Errorf("unexpected non-zero defaults: %+v", s)
	}
	if s.Telemetry.Node != "" || s.Ingress.Node != "" || s.Backup.SelfTarget != "" || len(s.Backup.Targets) != 0 || len(s.ChecklistDismissed) != 0 {
		t.Errorf("unexpected non-empty defaults: %+v", s)
	}
}

// The snapshot never shares a map with the registry's defaults.
func TestSnapshotDoesNotAliasDefaults(t *testing.T) {
	s := mustBuild(t, nil, nil)
	s.Sizes["small"] = config.Size{CPUs: 9, MemoryMB: 9}
	if s2 := mustBuild(t, nil, nil); s2.Sizes["small"].CPUs != 0.5 {
		t.Errorf("second snapshot sees the first one's change: %v", s2.Sizes)
	}
}

func TestBuildStoredValues(t *testing.T) {
	targets := []config.TargetConf{{Name: "offsite", Repo: "sftp:backup@example.com:/srv/restic", PasswordSecret: "RESTIC_OFFSITE_PASSWORD", Offbox: true, PricePerGBMonth: 0.005}}
	v := vals(t,
		"domain", "example.com",
		"registry", "ghcr.io/example",
		"ui.checklist.dismissed", []string{"telemetry"},
		"cloudflare.enabled", true,
		"cloudflare.account_id", "0123456789abcdef0123456789abcdef",
		"cloudflare.zones", []config.ZoneConf{{ID: "fedcba9876543210fedcba9876543210", Name: "example.com"}},
		"ingress.node", "box",
		"ingress.local_port", 18081,
		"backup.targets", targets,
		"backup.self_target", "offsite",
		"backup.recovery_key_confirmed", true,
		"sizes", map[string]any{"small": map[string]any{"cpus": 0.25, "memory_mb": 768}},
	)
	s := mustBuild(t, v, map[string]bool{"cloudflare.api_token": true})
	if s.Domain != "example.com" || s.Registry != "ghcr.io/example" {
		t.Errorf("domain/registry = %q, %q", s.Domain, s.Registry)
	}
	if !reflect.DeepEqual(s.Cloudflare, Cloudflare{Enabled: true, AccountID: "0123456789abcdef0123456789abcdef",
		Zones: []config.ZoneConf{{ID: "fedcba9876543210fedcba9876543210", Name: "example.com"}}, TokenSet: true}) {
		t.Errorf("Cloudflare = %+v", s.Cloudflare)
	}
	if s.Ingress.Node != "box" || s.Ingress.LocalPort != 18081 {
		t.Errorf("Ingress = %+v", s.Ingress)
	}
	if !reflect.DeepEqual(s.Backup.Targets, targets) || s.Backup.SelfTarget != "offsite" {
		t.Errorf("Backup = %+v", s.Backup)
	}
	if !s.RecoveryKeyConfirmed || !reflect.DeepEqual(s.ChecklistDismissed, []string{"telemetry"}) {
		t.Errorf("confirmed=%v dismissed=%v", s.RecoveryKeyConfirmed, s.ChecklistDismissed)
	}
	// A saved sizes map replaces the defaults whole (finding 19).
	if !reflect.DeepEqual(s.Sizes, map[string]config.Size{"small": {CPUs: 0.25, MemoryMB: 768}}) {
		t.Errorf("Sizes = %v", s.Sizes)
	}
}

func TestNullMeansDefault(t *testing.T) {
	s := mustBuild(t, map[string]json.RawMessage{"ingress.local_port": json.RawMessage("null")}, nil)
	if s.Ingress.LocalPort != config.DefaultIngressLocalPort {
		t.Errorf("LocalPort = %d", s.Ingress.LocalPort)
	}
}

func TestUnknownKeyRefused(t *testing.T) {
	err := buildErr(t, vals(t, "ingress.lokal_port", 1), nil)
	if !strings.Contains(err.Error(), "ingress.lokal_port") {
		t.Errorf("error %q does not name the key", err)
	}
}

func TestCloudflareEnabledNeedsAll(t *testing.T) {
	err := buildErr(t, vals(t, "cloudflare.enabled", true, "cloudflare.account_id", "0123456789abcdef0123456789abcdef"), nil)
	for _, k := range []string{"cloudflare.zones", "cloudflare.api_token"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error %q does not name %s", err, k)
		}
	}
	if strings.Contains(err.Error(), "cloudflare.account_id") {
		t.Errorf("error %q names a key that is set", err)
	}
	err = buildErr(t, vals(t, "cloudflare.enabled", true, "cloudflare.account_id", "a1", "cloudflare.zones", testZones), nil)
	if !strings.Contains(err.Error(), "cloudflare.api_token") {
		t.Errorf("error %q does not name cloudflare.api_token", err)
	}
	// Off: an incomplete group is fine.
	mustBuild(t, vals(t, "cloudflare.account_id", "a1"), nil)
}

// testZones is one managed zone, example.com.
var testZones = []config.ZoneConf{{ID: "0123456789abcdef0123456789abcdef", Name: "example.com"}}

func TestZonesSettingValidates(t *testing.T) {
	e, ok := Lookup("cloudflare.zones")
	if !ok {
		t.Fatal("no cloudflare.zones setting")
	}
	const id, id2 = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	good := []any{
		[]config.ZoneConf{},
		[]config.ZoneConf{{ID: id, Name: "example.com"}},
		[]config.ZoneConf{{ID: id, Name: "example.com"}, {ID: id2, Name: "eu.example.com"}},
		json.RawMessage(`[{"id": "` + id + `", "name": "example.com"}]`),
	}
	for _, v := range good {
		if err := e.Validate(v); err != nil {
			t.Errorf("%v: %v", v, err)
		}
	}
	for _, c := range []struct {
		v    any
		want string
	}{
		{[]config.ZoneConf{{Name: "example.com"}}, "id"},
		{[]config.ZoneConf{{ID: "z1", Name: "example.com"}}, "32"},
		{[]config.ZoneConf{{ID: strings.ToUpper(id), Name: "example.com"}}, "32"},
		{[]config.ZoneConf{{ID: id}}, "name"},
		{[]config.ZoneConf{{ID: id, Name: "Example.com/x"}}, "domain"},
		{[]config.ZoneConf{{ID: id, Name: "example.com"}, {ID: id, Name: "example.org"}}, "twice"},
		{json.RawMessage(`[{"id": "` + id + `", "name": "example.com", "extra": 1}]`), "extra"},
		{json.RawMessage(`{"id": "` + id + `"}`), "list"},
	} {
		err := e.Validate(c.v)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: error %v, want one naming %q", c.v, err, c.want)
		}
	}
}

func TestCloudflareOnNeedsAZone(t *testing.T) {
	err := buildErr(t, vals(t, "cloudflare.enabled", true, "cloudflare.account_id", "a1",
		"cloudflare.zones", []config.ZoneConf{}), map[string]bool{"cloudflare.api_token": true})
	if !strings.Contains(err.Error(), "cloudflare.zones") {
		t.Errorf("error %q does not name cloudflare.zones", err)
	}
	// Off: no zone is fine.
	mustBuild(t, vals(t, "cloudflare.zones", []config.ZoneConf{}), nil)
}

func TestDomainMustBeAManagedZone(t *testing.T) {
	on := []any{"cloudflare.enabled", true, "cloudflare.account_id", "a1", "cloudflare.zones", testZones}
	err := buildErr(t, vals(t, append(on, "domain", "other.com")...), map[string]bool{"cloudflare.api_token": true})
	for _, k := range []string{"domain", "cloudflare.zones"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error %q does not name %s", err, k)
		}
	}
	if !strings.HasPrefix(err.Error(), "domain") {
		t.Errorf("error %q does not start with the key it refuses", err)
	}
	s := mustBuild(t, vals(t, append(on, "domain", "example.com")...), map[string]bool{"cloudflare.api_token": true})
	if s.Domain != "example.com" {
		t.Errorf("Domain = %q", s.Domain)
	}
	// Unset domain, or Cloudflare off: no rule.
	mustBuild(t, vals(t, on...), map[string]bool{"cloudflare.api_token": true})
	mustBuild(t, vals(t, "domain", "other.com", "cloudflare.zones", testZones), nil)
}

func TestTelemetryEnabledNeedsImages(t *testing.T) {
	v := vals(t,
		"ingress.node", "box",
		"telemetry.enabled", true,
		"telemetry.images", map[string]string{"otel": "otel/opentelemetry-collector-contrib:0.1.0", "victoriametrics": "victoriametrics/victoria-metrics:v1.0.0"},
	)
	err := buildErr(t, v, nil)
	if !strings.Contains(err.Error(), "telemetry.images.victorialogs") {
		t.Errorf("error %q does not name telemetry.images.victorialogs", err)
	}
	if strings.Contains(err.Error(), "telemetry.images.otel") {
		t.Errorf("error %q names an image that is set", err)
	}
}

func fullImages() map[string]string {
	return map[string]string{
		"otel":            "otel/opentelemetry-collector-contrib:0.1.0",
		"victoriametrics": "victoriametrics/victoria-metrics:v1.0.0",
		"victorialogs":    "victoriametrics/victoria-logs:v1.0.0",
	}
}

func TestTelemetryEnabledNeedsNode(t *testing.T) {
	err := buildErr(t, vals(t, "telemetry.enabled", true, "telemetry.images", fullImages()), nil)
	if !strings.Contains(err.Error(), "telemetry.node") {
		t.Errorf("error %q does not name telemetry.node", err)
	}
}

func TestTelemetryOffAllowsIncomplete(t *testing.T) {
	s := mustBuild(t, vals(t,
		"telemetry.images", map[string]string{"otel": "otel/opentelemetry-collector-contrib:0.1.0"},
		"telemetry.node", "box",
	), nil)
	if s.TelemetryEnabled {
		t.Error("TelemetryEnabled")
	}
}

func TestTelemetryOffLeavesNodeEmpty(t *testing.T) {
	s := mustBuild(t, vals(t, "telemetry.node", "box", "ingress.node", "box", "telemetry.images", fullImages()), nil)
	if s.Telemetry.Node != "" {
		t.Errorf("Telemetry.Node = %q, want empty while telemetry is off", s.Telemetry.Node)
	}
}

func TestTelemetryNodeDefaultsToIngressNode(t *testing.T) {
	s := mustBuild(t, vals(t, "telemetry.enabled", true, "ingress.node", "box", "telemetry.images", fullImages()), nil)
	if !s.TelemetryEnabled || s.Telemetry.Node != "box" {
		t.Errorf("enabled=%v node=%q", s.TelemetryEnabled, s.Telemetry.Node)
	}
	if !reflect.DeepEqual(s.Telemetry.Images, fullImages()) {
		t.Errorf("Images = %v", s.Telemetry.Images)
	}
	s = mustBuild(t, vals(t, "telemetry.enabled", true, "ingress.node", "box", "telemetry.node", "other", "telemetry.images", fullImages()), nil)
	if s.Telemetry.Node != "other" {
		t.Errorf("own node: Telemetry.Node = %q", s.Telemetry.Node)
	}
}

func TestTelemetryPortsDiffer(t *testing.T) {
	err := buildErr(t, vals(t, "telemetry.vm_port", 18428, "telemetry.vl_port", 18428), nil)
	if !strings.Contains(err.Error(), "telemetry.vm_port") || !strings.Contains(err.Error(), "telemetry.vl_port") {
		t.Errorf("error %q does not name both ports", err)
	}
}

func TestSelfTargetMustNameTarget(t *testing.T) {
	err := buildErr(t, vals(t, "backup.self_target", "offsite"), nil)
	if !strings.Contains(err.Error(), "backup.self_target") {
		t.Errorf("error %q does not name backup.self_target", err)
	}
	mustBuild(t, vals(t,
		"backup.self_target", "offsite",
		"backup.targets", []config.TargetConf{{Name: "offsite", Repo: "/srv/restic", PasswordSecret: "RESTIC_OFFSITE_PASSWORD"}},
	), nil)
}

func TestBadValueNamesKey(t *testing.T) {
	err := buildErr(t, vals(t, "ingress.edge_subnet", "10.0.0.0/30"), nil)
	if !strings.Contains(err.Error(), "ingress.edge_subnet") {
		t.Errorf("error %q does not name ingress.edge_subnet", err)
	}
}

// Each per-key rule carried over from config, and the new ones.
func TestPerKeyValidation(t *testing.T) {
	target := func(mod func(*config.TargetConf)) []config.TargetConf {
		tc := config.TargetConf{Name: "offsite", Repo: "/srv/restic", PasswordSecret: "RESTIC_OFFSITE_PASSWORD"}
		mod(&tc)
		return []config.TargetConf{tc}
	}
	bad := []struct {
		key string
		v   any
	}{
		{"domain", ""},
		{"domain", "Not A Host"},
		{"domain", "https://example.com"},
		{"domain", "example"},
		{"registry", ""},
		{"registry", "ghcr.io"},
		{"registry", "https://ghcr.io/example"},
		{"registry", "ghcr.io/example/"},
		{"registry", "ghcr.io/Example"},
		{"registry", "ghcr.io/example:latest"},
		{"registry", "nas/team"},
		{"registry", "nas:0/team"},
		{"registry", "nas:99999/team"},
		{"registry", "nas:/team"},
		{"registry", ":5000/team"},
		{"registry", "registry.example.com:65536/team"},
		{"registry", "localhost:0/x"},
		{"ui.checklist.dismissed", []string{"no-such-item"}},
		{"ui.checklist.dismissed", []string{ChecklistDomainRegistry}},
		{"ui.checklist.dismissed", []string{"telemetry", "telemetry"}},
		{"cloudflare.enabled", "yes"},
		{"cloudflare.account_id", "has space"},
		{"cloudflare.api_token", ""},
		{"ingress.node", "bad node"},
		{"ingress.edge_subnet", "10.0.0.0/30"},
		{"ingress.edge_subnet", "fd00::/64"},
		{"ingress.edge_subnet", "not-a-subnet"},
		{"ingress.local_port", 0},
		{"ingress.local_port", 65536},
		{"ingress.local_port", "18080"},
		{"ingress.local_port", 1.5},
		{"ingress.verify_port", 0},
		{"ingress.verify_port", 1024},
		{"ingress.verify_port", 7702},
		{"ingress.verify_port", 80},
		{"ingress.verify_port", 443},
		{"ingress.caddy_image", ""},
		{"ingress.cloudflared_image", "has space"},
		{"backup.schedule", "every night"},
		{"backup.schedule", ""},
		{"backup.targets", target(func(t *config.TargetConf) { t.Name = "Offsite" })},
		{"backup.targets", target(func(t *config.TargetConf) { t.Name = config.LocalBackupTarget })},
		{"backup.targets", target(func(t *config.TargetConf) { t.Repo = "" })},
		{"backup.targets", target(func(t *config.TargetConf) { t.Repo = "../elsewhere" })},
		{"backup.targets", target(func(t *config.TargetConf) { t.Repo = "a/../../elsewhere" })},
		{"backup.targets", target(func(t *config.TargetConf) { t.PasswordSecret = "lower" })},
		{"backup.targets", target(func(t *config.TargetConf) { t.PricePerGBMonth = -1 })},
		{"backup.targets", append(target(func(*config.TargetConf) {}), target(func(*config.TargetConf) {})...)},
		{"backup.targets", json.RawMessage(`[{"name":"offsite","repo":"/r","pasword_secret":"P"}]`)},
		{"backup.self_target", "Bad"},
		{"telemetry.images", map[string]string{"victorialog": "x:1"}},
		{"telemetry.images", map[string]string{"otel": ""}},
		{"telemetry.metrics_retention", "30"},
		{"telemetry.logs_retention", "0d"},
		{"telemetry.logs_retention", "2m"},
		{"telemetry.vm_port", 70000},
		{"telemetry.vl_port", -1},
		{"sizes", map[string]config.Size{}},
		{"sizes", map[string]config.Size{"medium": {CPUs: 1, MemoryMB: 1024}}},
		{"sizes", map[string]config.Size{"small": {CPUs: 0, MemoryMB: 512}}},
		{"sizes", map[string]config.Size{"small": {CPUs: 1, MemoryMB: 0}}},
		{"sizes", map[string]config.Size{"small": {CPUs: 1, MemoryMB: 1}, "Big": {CPUs: 1, MemoryMB: 1}}},
		{"sizes", json.RawMessage(`{"small":{"cpus":1,"memory":512}}`)},
	}
	for _, c := range bad {
		e, ok := Lookup(c.key)
		if !ok {
			t.Fatalf("no entry %s", c.key)
		}
		if err := e.Validate(c.v); err == nil {
			t.Errorf("%s = %v: validated, want an error", c.key, c.v)
		}
		if e.Secret {
			continue
		}
		if err := buildErr(t, map[string]json.RawMessage{c.key: raw(t, c.v)}, nil); !strings.Contains(err.Error(), c.key) {
			t.Errorf("%s = %v: error %q does not name the key", c.key, c.v, err)
		}
	}
	good := []struct {
		key string
		v   any
	}{
		{"domain", "example.com"},
		{"domain", "apps.example.com"},
		{"registry", "ghcr.io/example"},
		{"registry", "registry.example.com:5000/team/apps"},
		{"registry", "localhost:5000/apps"},
		{"registry", "localhost:5000/x"},
		{"registry", "nas:5000/team"},
		{"registry", "registry.example.com:65535/team"},
		{"registry", "nas:1/team"},
		{"ui.checklist.dismissed", []string{ChecklistOffboxBackup, ChecklistTelemetry}},
		{"cloudflare.api_token", "token-value"},
		{"ingress.edge_subnet", "10.200.0.0/29"},
		{"ingress.edge_subnet", "172.30.0.0/16"},
		{"ingress.local_port", json.RawMessage("8080")},
		{"backup.schedule", "30 2 * * 0"},
		{"backup.schedule", "@daily"},
		{"telemetry.logs_retention", "4w"},
		{"telemetry.metrics_retention", "1y"},
		{"telemetry.images", map[string]any{"otel": "otel/opentelemetry-collector-contrib:0.1.0"}},
		{"sizes", map[string]any{"small": map[string]any{"cpus": 0.5, "memory_mb": 512}, "x-large": map[string]any{"cpus": 4, "memory_mb": 8192}}},
	}
	for _, c := range good {
		e, _ := Lookup(c.key)
		if err := e.Validate(c.v); err != nil {
			t.Errorf("%s = %v: %v", c.key, c.v, err)
		}
	}
}

func TestChecklistIDs(t *testing.T) {
	if len(ChecklistIDs) != 7 {
		t.Fatalf("ChecklistIDs = %v, want the seven items of spec §6.2", ChecklistIDs)
	}
	if ChecklistIDs[0] != ChecklistDomainRegistry || ChecklistDismissable(ChecklistDomainRegistry) {
		t.Errorf("domain and registry must come first and not be dismissable")
	}
	for _, id := range ChecklistIDs[1:] {
		if !ChecklistDismissable(id) {
			t.Errorf("%s is not dismissable", id)
		}
	}
	if ChecklistDismissable("no-such-item") {
		t.Error("an unknown id is dismissable")
	}
}

func TestSecretInValuesCountsAsSet(t *testing.T) {
	v := vals(t, "cloudflare.enabled", true, "cloudflare.account_id", "a1", "cloudflare.zones", testZones, "cloudflare.api_token", "token-value")
	s := mustBuild(t, v, nil)
	if !s.Cloudflare.TokenSet {
		t.Error("TokenSet = false with the token in the values")
	}
}

// A secret's value never appears in an error, whatever the decode failure.
func TestSecretErrorsDoNotEchoValue(t *testing.T) {
	e, _ := Lookup("cloudflare.api_token")
	for _, v := range []any{
		json.RawMessage(`tok3n-zz`),
		json.RawMessage(`"tok3n-zz`),
		json.RawMessage(`"tok3n-zz" "x"`),
		json.RawMessage(`{"tok3n-zz": 1}`),
		json.RawMessage(`["tok3n-zz"]`),
		42,
	} {
		err := e.Validate(v)
		if err == nil {
			t.Fatalf("%s validated", v)
		}
		if err.Error() != "must be a string" {
			t.Errorf("%s: error %q, want the fixed message", v, err)
		}
		r, ok := v.(json.RawMessage)
		if !ok {
			r = raw(t, v)
		}
		_, berr := Build(map[string]json.RawMessage{"cloudflare.api_token": r}, nil)
		if berr == nil || berr.Error() != "cloudflare.api_token: must be a string" {
			t.Errorf("%s: Build error %v", v, berr)
		}
	}
}
