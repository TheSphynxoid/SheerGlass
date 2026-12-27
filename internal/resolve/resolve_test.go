package resolve

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const (
	sessionSecret = "s3ss10n-s3cr3t-value"
	dbPassword    = "db-p4ssw0rd-value"
)

type fakeVault map[string]string

func (v fakeVault) Resolve(_ context.Context, org, app, name string) (string, error) {
	val, ok := v[org+"/"+app+"/"+name]
	if !ok {
		return "", store.ErrNotFound
	}
	return val, nil
}

type fakeDriver struct{ password string }

func (d fakeDriver) Containers(_ context.Context, nm *names.Table, id store.DataIdentity, _, _, name string, r spec.Resource) ([]model.Container, []model.VolumeSpec, error) {
	vol := nm.Name(names.Volume, name+"-data")
	return []model.Container{{
			Name:   nm.Name(names.Container, name),
			Image:  "postgres:" + r.Postgres,
			Env:    map[string]string{"POSTGRES_PASSWORD": d.password},
			Mounts: []model.Mount{{Volume: vol, ContainerPath: "/var/lib/postgresql/data"}},
			Health: &model.Health{Cmd: []string{"pg_isready"}},
		}},
		[]model.VolumeSpec{{Name: vol, Path: id.Org + "/" + id.Name + "/" + name}}, nil
}

func (d fakeDriver) Outputs(_ context.Context, _ *names.Table, id store.DataIdentity, _, _, name string, _ spec.Resource) (map[string]data.Output, error) {
	host, app := name, id.Name
	return map[string]data.Output{
		"url":      {Value: "postgres://" + app + ":" + d.password + "@" + host + ":5432/" + app, Secret: true},
		"host":     {Value: host},
		"port":     {Value: "5432"},
		"user":     {Value: app},
		"database": {Value: app},
	}, nil
}

var sizes = map[string]config.Size{
	"small":  {CPUs: 0.5, MemoryMB: 512},
	"medium": {CPUs: 1, MemoryMB: 1024},
	"large":  {CPUs: 2, MemoryMB: 4096},
}

var dcNode = store.Node{ID: "n1", Name: "box", Arch: "amd64", Location: "datacenter", CPUs: 4, MemoryMB: 8192}

func galerie(t *testing.T) *spec.App {
	t.Helper()
	b, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a, err := spec.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Validate([]string{"small", "medium", "large"}); err != nil {
		t.Fatal(err)
	}
	return a
}

func input(t *testing.T) Input {
	return Input{
		Org:        "default",
		App:        galerie(t),
		Names:      names.NewLegacyTable("galerie", nil),
		Deployment: "dep-1",
		Images: map[string]string{
			"api":   "ghcr.io/x/galerie-api@sha256:aaa",
			"web":   "ghcr.io/x/galerie-web@sha256:bbb",
			"caddy": "ghcr.io/x/galerie-caddy@sha256:ccc",
		},
		Nodes:      []store.Node{dcNode},
		Sizes:      sizes,
		Vault:      fakeVault{"default/galerie/SESSION_SECRET": sessionSecret},
		DataDriver: fakeDriver{password: dbPassword},
		Data:       store.DataIdentity{Org: "default", Name: "galerie"},
	}
}

func container(t *testing.T, a *model.Assignment, name string) model.Container {
	t.Helper()
	for _, c := range a.Containers {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no container %q", name)
	return model.Container{}
}

func envVar(t *testing.T, vars []EnvVar, name string) EnvVar {
	t.Helper()
	for _, v := range vars {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("no env var %q in %+v", name, vars)
	return EnvVar{}
}

func TestGalerieResolves(t *testing.T) {
	as, env, err := Resolve(context.Background(), input(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as["n1"] == nil {
		t.Fatalf("assignments = %v", as)
	}
	a := as["n1"]
	if a.NodeID != "n1" || a.Generation != 0 {
		t.Fatalf("assignment = %+v", a)
	}
	var names []string
	for _, c := range a.Containers {
		names = append(names, c.Name)
	}
	want := []string{"sg-galerie-db", "sg-galerie-api", "sg-galerie-web", "sg-galerie-caddy"}
	if !slices.Equal(names, want) {
		t.Fatalf("containers = %v, want %v (dependencies first)", names, want)
	}

	api := container(t, a, "sg-galerie-api")
	if !strings.HasPrefix(api.Env["DATABASE_URL"], "postgres://") {
		t.Errorf("DATABASE_URL = %q", api.Env["DATABASE_URL"])
	}
	if api.Env["POSTGRES_USER"] != "galerie" || api.Env["STORAGE_ROOT"] != "/data" {
		t.Errorf("api env = %v", api.Env)
	}
	if api.Env["SESSION_SECRET"] != sessionSecret {
		t.Errorf("SESSION_SECRET not resolved into container env")
	}
	if api.CPUs != 0.5 || api.MemoryMB != 512 {
		t.Errorf("api size = %v/%v", api.CPUs, api.MemoryMB)
	}
	if api.Image != "ghcr.io/x/galerie-api@sha256:aaa" {
		t.Errorf("api image = %q", api.Image)
	}
	if !slices.Equal(api.Mounts, []model.Mount{{Volume: "sg-galerie-media", ContainerPath: "/data"}}) {
		t.Errorf("api mounts = %+v", api.Mounts)
	}
	if !slices.Contains(api.DependsOn, "sg-galerie-db") {
		t.Errorf("api depends_on = %v", api.DependsOn)
	}
	wantLabels := map[string]string{
		"sheerglass.managed": "true", "sheerglass.org": "default", "sheerglass.app": "galerie",
		"sheerglass.service": "api", "sheerglass.deployment": "dep-1",
	}
	for k, v := range wantLabels {
		if api.Labels[k] != v {
			t.Errorf("api label %s = %q, want %q", k, api.Labels[k], v)
		}
	}
	if api.ConfigHash == "" || api.Labels["sheerglass.config-hash"] != api.ConfigHash {
		t.Errorf("config hash %q, label %q", api.ConfigHash, api.Labels["sheerglass.config-hash"])
	}

	if !slices.Equal(api.Aliases, []string{"api"}) {
		t.Errorf("api aliases = %v", api.Aliases)
	}
	db := container(t, a, "sg-galerie-db")
	if !slices.Equal(db.Aliases, []string{"db"}) {
		t.Errorf("db aliases = %v", db.Aliases)
	}
	if db.Labels["sheerglass.resource"] != "db" || db.Labels["sheerglass.managed"] != "true" || db.ConfigHash == "" {
		t.Errorf("db labels = %v", db.Labels)
	}
	web := container(t, a, "sg-galerie-web")
	if !slices.Equal(web.DependsOn, []string{"sg-galerie-api"}) {
		t.Errorf("web depends_on = %v", web.DependsOn)
	}
	for _, c := range a.Containers {
		if len(c.Ports) != 0 {
			t.Errorf("%s has host ports %v", c.Name, c.Ports)
		}
		if !slices.Equal(c.Networks, []string{"sg-galerie-default"}) {
			t.Errorf("%s networks = %v", c.Name, c.Networks)
		}
	}

	if len(a.Networks) != 1 {
		t.Fatalf("networks = %+v", a.Networks)
	}
	n := a.Networks[0]
	if n.Name != "sg-galerie-default" || n.IPv4Subnet != "172.28.0.0/24" || n.IPv6Subnet != "fd00:6761:6c65::/64" ||
		n.Labels["sheerglass.managed"] != "true" || n.Labels["sheerglass.deployment"] != "dep-1" {
		t.Errorf("network = %+v", n)
	}
	var media *model.VolumeSpec
	for i := range a.Volumes {
		if a.Volumes[i].Name == "sg-galerie-media" {
			media = &a.Volumes[i]
		}
	}
	if media == nil || media.Owner != "10001:10001" || media.CapBytes != 0 {
		t.Errorf("volumes = %+v", a.Volumes)
	}

	if v := envVar(t, env["api"], "STORAGE_ROOT"); v.Source != "file" || v.Value != "/data" || v.Secret {
		t.Errorf("STORAGE_ROOT = %+v", v)
	}
	if v := envVar(t, env["api"], "POSTGRES_USER"); v.Source != "resource" || v.Value != "galerie" || v.Secret {
		t.Errorf("POSTGRES_USER = %+v", v)
	}
}

func TestHealthAndLimits(t *testing.T) {
	in := input(t)
	api := in.App.Services["api"]
	api.Limits = &spec.SizeOverride{MemoryMB: 768}
	api.Health = &spec.Health{Path: "/healthz", Port: 8080, Interval: "5s"}
	in.App.Services["api"] = api
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	c := container(t, as["n1"], "sg-galerie-api")
	if c.CPUs != 0.5 || c.MemoryMB != 768 {
		t.Errorf("limits = %v/%v", c.CPUs, c.MemoryMB)
	}
	if h := c.Health; h == nil || h.HTTPPath != "/healthz" || h.Port != 8080 || h.Interval != 5*time.Second || len(h.Cmd) != 0 {
		t.Errorf("health = %+v", c.Health)
	}
}

func TestOverrideWinsAndFlagsConflict(t *testing.T) {
	in := input(t)
	var asked []string
	in.PlatformEnv = func(service string, node store.Node) map[string]string {
		asked = append(asked, service+"@"+node.Name)
		return map[string]string{"SG_PLATFORM": "p-" + service, "WARN_DAYS": "99"}
	}
	in.Overrides = []store.Override{
		{Path: "api.env.RETENTION_MONTHS", Value: "6", Actor: "owner"}, // differs from file: conflict
		{Path: "api.env.WARN_DAYS", Value: "30", Actor: "owner"},       // same as file: no conflict
		{Path: "api.env.EXTRA", Value: "x", Actor: "owner"},            // file does not set it
	}
	as, env, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	api := container(t, as["n1"], "sg-galerie-api")
	if api.Env["RETENTION_MONTHS"] != "6" || api.Env["EXTRA"] != "x" || api.Env["SG_PLATFORM"] != "p-api" || api.Env["WARN_DAYS"] != "30" {
		t.Fatalf("env = %v", api.Env)
	}
	if slices.Sort(asked); !slices.Equal(asked, []string{"api@box", "caddy@box", "web@box"}) {
		t.Errorf("platform env asked for %v, want each service once with its node", asked)
	}
	if db := container(t, as["n1"], "sg-galerie-db"); db.Env["SG_PLATFORM"] != "" {
		t.Errorf("resource container got platform env: %v", db.Env)
	}
	if v := envVar(t, env["api"], "RETENTION_MONTHS"); v.Source != "dashboard" || !v.Overridden || !v.Conflict || v.Value != "6" {
		t.Errorf("RETENTION_MONTHS = %+v", v)
	}
	if v := envVar(t, env["api"], "WARN_DAYS"); v.Source != "dashboard" || !v.Overridden || v.Conflict {
		t.Errorf("WARN_DAYS = %+v", v)
	}
	if v := envVar(t, env["api"], "EXTRA"); v.Source != "dashboard" || !v.Overridden || v.Conflict {
		t.Errorf("EXTRA = %+v", v)
	}
	if v := envVar(t, env["api"], "SG_PLATFORM"); v.Source != "platform" || v.Overridden {
		t.Errorf("SG_PLATFORM = %+v", v)
	}
	if v := envVar(t, env["web"], "API_INTERNAL_URL"); v.Source != "file" || v.Overridden || v.Conflict {
		t.Errorf("API_INTERNAL_URL = %+v", v)
	}

	in.Overrides = []store.Override{{Path: "api.size", Value: "large"}}
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "api.size") {
		t.Errorf("bad override path err = %v", err)
	}
	in.Overrides = []store.Override{{Path: "api.env.SESSION_SECRET", Value: "nope"}}
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "SESSION_SECRET") {
		t.Errorf("override of secret err = %v", err)
	}
}

func TestPlacementUnmet(t *testing.T) {
	_, err := Place(spec.Placement{Needs: []string{"gpu"}}, []store.Node{dcNode})
	if err == nil || !strings.Contains(err.Error(), "no machine has gpu") {
		t.Fatalf("err = %v", err)
	}
	gpuNode := store.Node{ID: "n2", Name: "gpubox", Arch: "amd64", Location: "home", GPUs: []store.GPU{{Model: "x"}}}
	n, err := Place(spec.Placement{Needs: []string{"gpu"}}, []store.Node{dcNode, gpuNode})
	if err != nil || n.ID != "n2" {
		t.Fatalf("placed on %v, err %v", n.ID, err)
	}
	if _, err := Place(spec.Placement{Arch: "arm64"}, []store.Node{dcNode}); err == nil || !strings.Contains(err.Error(), "arm64") {
		t.Errorf("arch err = %v", err)
	}
	if n, err := Place(spec.Placement{Node: "gpubox"}, []store.Node{dcNode, gpuNode}); err != nil || n.ID != "n2" {
		t.Errorf("by name: %v %v", n.ID, err)
	}

	in := input(t)
	api := in.App.Services["api"]
	api.Placement.Needs = []string{"gpu"}
	in.App.Services["api"] = api
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "no machine has gpu") ||
		!strings.Contains(err.Error(), "api") {
		t.Fatalf("resolve err = %v", err)
	}
}

// A node whose key awaits the organisation's approval is never chosen: a new
// app goes to another that fits, or is refused with the command that approves
// it; an app on such a node is refused there, never moved elsewhere.
func TestPlacementSkipsHeldNodes(t *testing.T) {
	held := store.Node{ID: "na", Name: "aaa", Arch: "amd64", KeyHold: "k-held"}
	free := store.Node{ID: "nb", Name: "bbb", Arch: "amd64"}
	if n, err := Place(spec.Placement{}, []store.Node{held, free}); err != nil || n.ID != free.ID {
		t.Errorf("placed on %v (%v), want bbb", n.ID, err)
	}
	for _, p := range []spec.Placement{{}, {Node: "aaa"}} {
		nodes := []store.Node{held}
		if p.Node != "" {
			nodes = append(nodes, free)
		}
		if _, err := Place(p, nodes); err == nil || !strings.Contains(err.Error(), "approve-key aaa k-held") {
			t.Errorf("%+v: err = %v, want the hold and its command", p, err)
		}
	}
	in := input(t)
	box := dcNode
	box.KeyHold = "k-held"
	in.Nodes, in.Current = []store.Node{box, {ID: "n0", Name: "another", Arch: "amd64"}}, []string{box.ID}
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "approve-key box k-held") {
		t.Errorf("an app on a held node: err = %v, want the hold (never another node)", err)
	}
}

func TestMissingImageAndSecret(t *testing.T) {
	in := input(t)
	delete(in.Images, "web")
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), `"web"`) {
		t.Errorf("missing image err = %v", err)
	}
	in = input(t)
	in.Vault = fakeVault{}
	_, _, err := Resolve(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "SESSION_SECRET") || !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing secret err = %v", err)
	}
}

func TestEnvViewMasksSecrets(t *testing.T) {
	view, err := EnvView(context.Background(), input(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{sessionSecret, dbPassword} {
		if strings.Contains(string(b), s) {
			t.Fatalf("secret %q appears in env view: %s", s, b)
		}
	}
	if v := envVar(t, view["api"], "SESSION_SECRET"); v.Source != "secret" || !v.Secret || v.Value == "" {
		t.Errorf("SESSION_SECRET = %+v", v)
	}
	if v := envVar(t, view["api"], "DATABASE_URL"); v.Source != "resource" || !v.Secret {
		t.Errorf("DATABASE_URL = %+v", v)
	}
	names := []string{}
	for _, v := range view["api"] {
		names = append(names, v.Name)
	}
	if !slices.IsSorted(names) {
		t.Errorf("env view not sorted: %v", names)
	}
}

func TestConfigHashChangesWithSecret(t *testing.T) {
	hash := func(secret string) (string, string) {
		in := input(t)
		in.Vault = fakeVault{"default/galerie/SESSION_SECRET": secret}
		as, _, err := Resolve(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		return container(t, as["n1"], "sg-galerie-api").ConfigHash, container(t, as["n1"], "sg-galerie-web").ConfigHash
	}
	a1, w1 := hash("one")
	a1again, _ := hash("one")
	a2, w2 := hash("two")
	if a1 != a1again {
		t.Fatalf("hash not deterministic: %s vs %s", a1, a1again)
	}
	if a1 == a2 {
		t.Fatalf("rotating a secret did not change the api hash")
	}
	if w1 != w2 {
		t.Errorf("web hash changed although web does not use the secret")
	}
}

func TestVolumeCap(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "20GB": 20e9, "512MiB": 512 << 20, "1.5 GB": 15e8} {
		if got, err := ParseBytes(in); err != nil || got != want {
			t.Errorf("ParseBytes(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"big", "10XB", "-1GB", "0"} {
		if _, err := ParseBytes(bad); err == nil {
			t.Errorf("ParseBytes(%q) accepted", bad)
		}
	}
}

func TestTwoNodesPinnedServiceRejected(t *testing.T) {
	in := input(t)
	other := store.Node{ID: "n2", Name: "zbox", Arch: "amd64", Location: "home"}
	in.Nodes = []store.Node{dcNode, other}
	in.App.Services["worker"] = spec.Service{Kind: "service", Image: "worker:1", Placement: spec.Placement{Node: "zbox"}}
	_, _, err := Resolve(context.Background(), in)
	if err == nil {
		t.Fatal("app split across two machines was accepted")
	}
	for _, want := range []string{`"worker"`, "zbox", "box", "one machine"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err %q does not contain %q", err, want)
		}
	}
}

func TestTwoNodesUnconsumedResourceFollowsServices(t *testing.T) {
	in := input(t)
	first := store.Node{ID: "n0", Name: "abox", Arch: "amd64", Location: "datacenter"}
	in.Nodes = []store.Node{first, dcNode}
	for sn, s := range in.App.Services {
		s.Placement.Node = "box"
		in.App.Services[sn] = s
	}
	in.App.Resources["spare"] = spec.Resource{Volume: &spec.Volume{}}
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as["n1"] == nil {
		t.Fatalf("assignments on %v, want only n1", slices.Collect(maps.Keys(as)))
	}
	found := false
	for _, v := range as["n1"].Volumes {
		found = found || v.Name == "sg-galerie-spare"
	}
	if !found {
		t.Errorf("unconsumed volume not on the services' node: %+v", as["n1"].Volumes)
	}
}

func TestConfigHashCoversLogConfig(t *testing.T) {
	c := model.Container{Name: "sg-a-web", Image: "nginx", Labels: map[string]string{LabelDeployment: "d1"}}
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	// A container without a log driver hashes as before LogConfig existed.
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), `"log"`) {
		t.Errorf("nil Log is serialised: %s", b)
	}
	plain := c.ConfigHash
	c.Log = &model.LogConfig{Driver: "fluentd", Opts: map[string]string{"tag": "{{.Name}}"}}
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	withLog := c.ConfigHash
	c.Log.Opts["tag"] = "other"
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	if plain == withLog || withLog == c.ConfigHash {
		t.Errorf("hashes %s, %s, %s: the log driver and its options must change the hash", plain, withLog, c.ConfigHash)
	}
}

// Every container Resolve builds logs to Docker's local driver with a cap,
// so a node's log files stay bounded; the cap is part of the config hash.
func TestResolveCapsLogs(t *testing.T) {
	as, _, err := Resolve(context.Background(), input(t))
	if err != nil {
		t.Fatal(err)
	}
	want := &model.LogConfig{Driver: "local", Opts: map[string]string{"max-size": "10m", "max-file": "5"}}
	if got := CappedLog(); !reflect.DeepEqual(got, want) {
		t.Fatalf("CappedLog() = %+v, want %+v", got, want)
	}
	n := 0
	for _, a := range as {
		for _, c := range a.Containers {
			n++
			if !reflect.DeepEqual(c.Log, want) {
				t.Errorf("%s log = %+v, want %+v", c.Name, c.Log, want)
			}
			plain := c
			plain.Log = nil
			if err := SetConfigHash(&plain); err != nil {
				t.Fatal(err)
			}
			if plain.ConfigHash == c.ConfigHash {
				t.Errorf("%s: the cap does not change the config hash", c.Name)
			}
		}
	}
	if n == 0 {
		t.Fatal("no containers resolved")
	}
}

// CappedLog returns a fresh value each time: one container's edit must not
// reach another's.
func TestCappedLogIsNotShared(t *testing.T) {
	a, b := CappedLog(), CappedLog()
	a.Opts["max-size"] = "1g"
	if b.Opts["max-size"] != "10m" {
		t.Errorf("CappedLog shares its options: %v", b.Opts)
	}
}

// ${expose.url} and ${expose.host} follow the domain override of the app's
// one exposed service.
func TestExposeURLFollowsTheOverride(t *testing.T) {
	in := input(t)
	in.App.Services["api"].Env["PUBLIC_BASE_URL"] = "${expose.url}"
	in.App.Services["api"].Env["PUBLIC_HOST"] = "${expose.host}"
	_, env, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if v := envVar(t, env["api"], "PUBLIC_BASE_URL"); v.Value != "https://galerie.example.net" || v.Source != SourceExpose {
		t.Errorf("without override PUBLIC_BASE_URL = %+v", v)
	}
	in.Overrides = []store.Override{{Path: "caddy.expose.domain", Value: "live.example.com", Actor: "owner"}}
	as, env, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	api := container(t, as["n1"], "sg-galerie-api")
	if api.Env["PUBLIC_BASE_URL"] != "https://live.example.com" || api.Env["PUBLIC_HOST"] != "live.example.com" {
		t.Errorf("env = %v", api.Env)
	}
	if v := envVar(t, env["api"], "PUBLIC_BASE_URL"); v.Value != "https://live.example.com" || v.Source != SourceExpose || v.Secret {
		t.Errorf("PUBLIC_BASE_URL = %+v", v)
	}
	// An env override may use the reference too.
	in.Overrides = append(in.Overrides, store.Override{Path: "web.env.SITE", Value: "${expose.url}/app"})
	_, env, err = Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if v := envVar(t, env["web"], "SITE"); v.Value != "https://live.example.com/app" || v.Source != SourceDashboard {
		t.Errorf("SITE = %+v", v)
	}
	in.App.Services["api"].Env["BAD"] = "${expose.port}"
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "expose.port") {
		t.Errorf("unknown expose field err = %v", err)
	}
}

func TestExposeRefWithTwoExposedServicesIsRefused(t *testing.T) {
	in := input(t)
	web := in.App.Services["web"]
	web.Expose = &spec.Expose{Port: 3000, Domain: "www.example.net"}
	in.App.Services["web"] = web
	in.App.Services["api"].Env["PUBLIC_BASE_URL"] = "${expose.url}"
	_, _, err := Resolve(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "2 exposed services") || !strings.Contains(err.Error(), "PUBLIC_BASE_URL") {
		t.Fatalf("err = %v", err)
	}
	in = input(t)
	caddy := in.App.Services["caddy"]
	caddy.Expose = nil
	in.App.Services["caddy"] = caddy
	in.App.Services["api"].Env["PUBLIC_BASE_URL"] = "${expose.host}"
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "0 exposed services") {
		t.Fatalf("no exposed service err = %v", err)
	}
}

func TestServiceContainerMatchesResolve(t *testing.T) {
	in := input(t)
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	for _, sn := range []string{"api", "web", "caddy"} {
		got, err := ServiceContainer(context.Background(), in, sn)
		if err != nil {
			t.Fatalf("%s: %v", sn, err)
		}
		want := container(t, as["n1"], "sg-galerie-"+sn)
		gj, _ := json.Marshal(got.Container)
		wj, _ := json.Marshal(want)
		if string(gj) != string(wj) {
			t.Errorf("%s: container differs\n got %s\nwant %s", sn, gj, wj)
		}
		if got.NodeID != "n1" {
			t.Errorf("%s: node %q", sn, got.NodeID)
		}
		if !reflect.DeepEqual(got.Networks, as["n1"].Networks) {
			t.Errorf("%s: networks %+v", sn, got.Networks)
		}
	}
	api, _ := ServiceContainer(context.Background(), in, "api")
	if len(api.Volumes) != 1 || api.Volumes[0].Name != "sg-galerie-media" || api.Volumes[0].Path != "default/galerie/media" {
		t.Errorf("api volumes: %+v", api.Volumes)
	}
	web, _ := ServiceContainer(context.Background(), in, "web")
	if len(web.Volumes) != 0 {
		t.Errorf("web volumes: %+v", web.Volumes)
	}
}

func TestServiceContainerIgnoresOtherServicesSecrets(t *testing.T) {
	in := input(t)
	in.App.Services["web"] = func() spec.Service {
		s := in.App.Services["web"]
		s.Secrets = []string{"WEB_ONLY"}
		return s
	}()
	if _, err := ServiceContainer(context.Background(), in, "api"); err != nil {
		t.Fatalf("api must not need web's secret: %v", err)
	}
	if _, err := ServiceContainer(context.Background(), in, "web"); err == nil {
		t.Fatal("web itself must fail")
	}
}

func TestServiceContainerUnknownService(t *testing.T) {
	_, err := ServiceContainer(context.Background(), input(t), "nope")
	if err == nil || !strings.Contains(err.Error(), `"nope"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestServiceContainerMissingOwnSecretNamesOnlyTheName(t *testing.T) {
	in := input(t)
	in.Vault = fakeVault{}
	_, err := ServiceContainer(context.Background(), in, "api")
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"SESSION_SECRET", `"api"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %s", err, want)
		}
	}
	for _, leak := range []string{sessionSecret, dbPassword} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks a value: %v", err)
		}
	}
}

func TestResolveMarksSecretEnv(t *testing.T) {
	in := input(t)
	api := in.App.Services["api"]
	api.Env["TOKEN_HEADER"] = "Bearer ${secrets.SESSION_SECRET}"
	in.App.Services["api"] = api
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	c := container(t, as["n1"], "sg-galerie-api")
	want := []string{"DATABASE_URL", "SESSION_SECRET", "TOKEN_HEADER"}
	if !slices.Equal(c.SecretEnv, want) {
		t.Fatalf("SecretEnv = %v, want %v (sorted, secrets entry, interpolation, secret resource output)", c.SecretEnv, want)
	}
	for _, plain := range []string{"STORAGE_ROOT", "POSTGRES_USER", "PUBLIC_BASE_URL"} {
		if slices.Contains(c.SecretEnv, plain) {
			t.Errorf("%s marked secret", plain)
		}
	}
	web := container(t, as["n1"], "sg-galerie-web")
	if len(web.SecretEnv) != 0 {
		t.Errorf("web SecretEnv = %v", web.SecretEnv)
	}
	if len(c.Sealed) != 0 {
		t.Errorf("Sealed = %v before sealing", c.Sealed)
	}
}

func TestConfigHashIgnoresSecretEnvAndSealed(t *testing.T) {
	base := model.Container{Name: "c", Image: "i", Env: map[string]string{"A": "1"}}
	plain := base
	if err := SetConfigHash(&plain); err != nil {
		t.Fatal(err)
	}
	marked := base
	marked.SecretEnv = []string{"A"}
	if err := SetConfigHash(&marked); err != nil {
		t.Fatal(err)
	}
	if plain.ConfigHash != marked.ConfigHash {
		t.Fatalf("hash differs with SecretEnv: %s vs %s", plain.ConfigHash, marked.ConfigHash)
	}
	if len(marked.SecretEnv) != 1 {
		t.Fatalf("SetConfigHash cleared the caller's SecretEnv: %v", marked.SecretEnv)
	}
	changed := model.Container{Name: "c", Image: "i", Env: map[string]string{"A": "2"}, SecretEnv: []string{"A"}}
	if err := SetConfigHash(&changed); err != nil {
		t.Fatal(err)
	}
	if changed.ConfigHash == plain.ConfigHash {
		t.Fatal("a changed Env value did not change the hash")
	}
}

func TestConfigHashRefusesSealedContainer(t *testing.T) {
	c := model.Container{Name: "c", Image: "i", Env: map[string]string{"A": "sgs1.x.y"}, SecretEnv: []string{"A"}, Sealed: []string{"A"}}
	err := SetConfigHash(&c)
	if err == nil || strings.Contains(err.Error(), "sgs1") || c.ConfigHash != "" {
		t.Fatalf("err = %v, hash = %q", err, c.ConfigHash)
	}
}

func goldenContainer() model.Container {
	return model.Container{
		Name:     "sg-a-web",
		Image:    "img@sha256:00",
		Env:      map[string]string{"A": "1"},
		Networks: []string{"sg-a-default"},
		Aliases:  []string{"web"},
		Labels: map[string]string{
			LabelManaged: "true", LabelOrg: "o", LabelApp: "a",
			LabelService: "web", LabelDeployment: "d1",
		},
		CPUs:     0.5,
		MemoryMB: 256,
		Log:      CappedLog(),
		Health:   &model.Health{HTTPPath: "/h", Port: 80},
	}
}

// TestSetConfigHashGolden pins the hash of a fixed container: a change to it
// restarts every container on every node.
func TestSetConfigHashGolden(t *testing.T) {
	c := goldenContainer()
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	if c.ConfigHash != goldenConfigHash {
		t.Fatalf("config hash = %s, want %s", c.ConfigHash, goldenConfigHash)
	}
}

// goldenConfigHash is the legacy config hash of goldenContainer.
const goldenConfigHash = "857ff52246bf68f263b257dd82f0467b761e3e236af77602d89da05b5dfc17de"

// TestSetConfigHashIgnoresU1Fields: the update mode, stop grace and the
// fields the roll adds are not part of what runs, so they leave the hash.
func TestSetConfigHashIgnoresU1Fields(t *testing.T) {
	c := goldenContainer()
	c.Update = model.UpdateStopFirst
	c.StopGrace = 45 * time.Second
	c.BuildVersion = 1
	c.PriorHash = "p"
	c.IPv4Alt = map[string]string{"n": "10.0.0.5"}
	c.Unaddressed = true
	c.Labels[LabelBuildVersion] = "1"
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	if c.ConfigHash != goldenConfigHash {
		t.Fatalf("hash changed with the U1 fields: %s, want the golden %s", c.ConfigHash, goldenConfigHash)
	}
}

func TestResolveCarriesUpdateAndStopGrace(t *testing.T) {
	in := input(t)
	web := in.App.Services["web"]
	web.Update = "stop-first"
	web.StopGrace = "45s"
	in.App.Services["web"] = web
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	c := container(t, as["n1"], "sg-galerie-web")
	if c.Update != "stop-first" || c.StopGrace != 45*time.Second {
		t.Errorf("web update %q, stop grace %v", c.Update, c.StopGrace)
	}
	if db := container(t, as["n1"], "sg-galerie-db"); db.Update != model.UpdateStopFirst {
		t.Errorf("postgres update = %q, want stop-first", db.Update)
	}
}

// A node that joins with a name sorting first takes no app that already
// runs elsewhere: an app stays on the node it runs on while every service's
// placement still admits that node.
func TestAppStaysOnItsCurrentNode(t *testing.T) {
	in := input(t)
	first := store.Node{ID: "n0", Name: "abox", Arch: "amd64", Location: "datacenter"}
	in.Nodes = []store.Node{first, dcNode}
	in.Current = []string{dcNode.ID}
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[dcNode.ID] == nil {
		t.Fatalf("assignments on %v, want only %s", slices.Collect(maps.Keys(as)), dcNode.ID)
	}
	setup, err := ServiceContainer(context.Background(), in, "api")
	if err != nil {
		t.Fatal(err)
	}
	if setup.NodeID != dcNode.ID {
		t.Errorf("api's run placed on %s, want %s", setup.NodeID, dcNode.ID)
	}

	// Without a current node (a first deploy), the first by name wins.
	in.Current = nil
	as, _, err = Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[first.ID] == nil {
		t.Fatalf("first deploy on %v, want only %s", slices.Collect(maps.Keys(as)), first.ID)
	}
}

// A placement that no longer admits the current node moves the app, as it
// did before: the current node is a preference, never a constraint.
func TestAppLeavesItsCurrentNodeWhenPlacementExcludesIt(t *testing.T) {
	in := input(t)
	other := store.Node{ID: "n2", Name: "zbox", Arch: "amd64", Location: "home"}
	in.Nodes = []store.Node{dcNode, other}
	in.Current = []string{dcNode.ID}
	for sn, s := range in.App.Services {
		s.Placement.Node = "zbox"
		in.App.Services[sn] = s
	}
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[other.ID] == nil {
		t.Fatalf("assignments on %v, want only %s", slices.Collect(maps.Keys(as)), other.ID)
	}

	// One service that cannot run on the current node: the app is placed
	// as if it had none, so the error is the one it always was.
	in = input(t)
	in.Nodes = []store.Node{dcNode, other}
	in.Current = []string{dcNode.ID}
	in.App.Services["worker"] = spec.Service{Kind: "service", Image: "worker:1", Placement: spec.Placement{Node: "zbox"}}
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "one machine") {
		t.Fatalf("split app: err = %v", err)
	}

	// A current node that is no longer registered is ignored.
	in = input(t)
	in.Current = []string{"n-gone"}
	as, _, err = Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[dcNode.ID] == nil {
		t.Fatalf("assignments on %v, want only %s", slices.Collect(maps.Keys(as)), dcNode.ID)
	}
}

// TestPriorNameLeavesHashes: a pending rename changes no container, so
// neither config hash moves with PriorName.
func TestPriorNameLeavesHashes(t *testing.T) {
	c := goldenContainer()
	c.PriorName = "sg-old-name"
	if err := SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	if c.ConfigHash != goldenConfigHash {
		t.Errorf("legacy hash moved with PriorName: %s, want the golden %s", c.ConfigHash, goldenConfigHash)
	}
	with, without := goldenContainer(), goldenContainer()
	with.PriorName = "sg-old-name"
	if a, b := mustDeploy(t, with), mustDeploy(t, without); a != b {
		t.Errorf("deploy hash moved with PriorName: %s, want %s", a, b)
	}
}

// TestResolveSetsPriorName: a recorded container name with a pending
// rename names the container by its target and carries its current name
// as PriorName, a service's and a resource's alike; the others carry none.
func TestResolveSetsPriorName(t *testing.T) {
	in := input(t)
	nm, err := names.NewTable("k3f9q2", "galerie", []names.Recorded{
		{Kind: names.Container, Ref: "api", Name: "sg-galerie-api", NextName: "sg-k3f9q2-galerie-api"},
		{Kind: names.Container, Ref: "db", Name: "sg-galerie-db", NextName: "sg-k3f9q2-galerie-db"},
		{Kind: names.Container, Ref: "web", Name: "sg-galerie-web"},
	})
	if err != nil {
		t.Fatal(err)
	}
	in.Names = nm
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	a := as["n1"]
	if c := container(t, a, "sg-k3f9q2-galerie-api"); c.PriorName != "sg-galerie-api" {
		t.Errorf("api prior name %q", c.PriorName)
	}
	if c := container(t, a, "sg-k3f9q2-galerie-db"); c.PriorName != "sg-galerie-db" {
		t.Errorf("db prior name %q", c.PriorName)
	}
	if c := container(t, a, "sg-galerie-web"); c.PriorName != "" {
		t.Errorf("web prior name %q, want none", c.PriorName)
	}
}

// TestResolveNeedsNames: a nil names table is an error, never a silent
// legacy form.
func TestResolveNeedsNames(t *testing.T) {
	in := input(t)
	in.Names = nil
	if _, _, err := Resolve(context.Background(), in); err == nil {
		t.Error("resolved without a names table")
	}
	if _, err := ServiceContainer(context.Background(), in, "api"); err == nil {
		t.Error("ServiceContainer without a names table")
	}
}

// TestVolumePathFromIdentity: a volume's path is the app's data identity's
// (<data org>/<data name>/<resource>), never its current organisation and
// name: galerie renamed perline (in o1) or moved into o2 keeps
// o1/galerie/media, and the data driver is handed the same identity. An
// app with a volume and no identity is refused.
func TestVolumePathFromIdentity(t *testing.T) {
	for _, org := range []string{"o1", "o2"} {
		in := input(t)
		in.App.Name = "perline"
		in.Org, in.Names = org, names.NewLegacyTable("perline", nil)
		in.Data = store.DataIdentity{Org: "o1", Name: "galerie"}
		// The app's secrets are its own, under its current name.
		in.Vault = fakeVault{org + "/perline/SESSION_SECRET": sessionSecret}
		as, _, err := Resolve(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		paths := map[string]string{}
		for _, a := range as {
			for _, v := range a.Volumes {
				paths[v.Name] = v.Path
			}
			for _, c := range a.Containers {
				if c.Labels[LabelOrg] != org || c.Labels[LabelApp] != "perline" {
					t.Errorf("in %s: %s is labelled %s/%s, want the app's current %s/perline", org, c.Name,
						c.Labels[LabelOrg], c.Labels[LabelApp], org)
				}
			}
		}
		want := map[string]string{"sg-perline-media": "o1/galerie/media", "sg-perline-db-data": "o1/galerie/db"}
		if !maps.Equal(paths, want) {
			t.Errorf("in %s: volume paths %v, want %v", org, paths, want)
		}
	}

	in := input(t)
	in.Data = store.DataIdentity{}
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "no data identity") {
		t.Errorf("Resolve without a data identity: %v; want a refusal", err)
	}
	if _, err := EnvView(context.Background(), in); err == nil || !strings.Contains(err.Error(), "no data identity") {
		t.Errorf("EnvView without a data identity: %v; want a refusal", err)
	}
	// An app with no volume and no managed resource needs none.
	delete(in.App.Resources, "db")
	delete(in.App.Resources, "media")
	for sn, s := range in.App.Services {
		s.Mounts, s.Env = nil, nil
		in.App.Services[sn] = s
	}
	if _, _, err := Resolve(context.Background(), in); err != nil {
		t.Errorf("Resolve of an app with no data: %v", err)
	}
}

// Who may reach a service is the ingress's alone: its override changes no
// container, and one for a service without expose is refused.
func TestAllowOverrideChangesNoContainer(t *testing.T) {
	in := input(t)
	was, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	in.Overrides = []store.Override{{Path: "caddy" + AllowOverrideSuffix, Value: `{"everybody":false,"allow":[{"ips":["203.0.113.0/24"]}]}`, Actor: "owner"}}
	now, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	for node, a := range was {
		for i, c := range a.Containers {
			if now[node].Containers[i].ConfigHash != c.ConfigHash {
				t.Errorf("%s changed under the override", c.Name)
			}
		}
	}
	in.Overrides = []store.Override{{Path: "api" + AllowOverrideSuffix, Value: `{"everybody":true}`}}
	if _, _, err := Resolve(context.Background(), in); err == nil || !strings.Contains(err.Error(), "has no expose") {
		t.Errorf("an override of a service without expose: %v", err)
	}
}
