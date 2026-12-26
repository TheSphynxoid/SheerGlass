package spec

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

var sizes = []string{"small", "medium", "large"}

func mustParse(t *testing.T, y string) *App {
	t.Helper()
	a, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return a
}

func wantErr(t *testing.T, y string, parts ...string) {
	t.Helper()
	a, err := Parse([]byte(y))
	if err == nil {
		err = a.Validate(sizes)
	}
	if err == nil {
		t.Fatalf("expected error containing %q, got none", parts)
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Fatalf("error %q does not contain %q", err, p)
		}
	}
}

func TestParseGalerie(t *testing.T) {
	b, err := os.ReadFile("testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Validate(sizes); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(a.Services) != 3 {
		t.Fatalf("services = %d", len(a.Services))
	}
	for n, s := range a.Services {
		if s.Kind != "service" {
			t.Errorf("%s kind = %q", n, s.Kind)
		}
	}
	if a.Source != "file" {
		t.Errorf("source = %q", a.Source)
	}
	if got := a.Resources["media"].Volume; got == nil || got.Size != "" || got.Owner != "10001:10001" {
		t.Errorf("media volume = %+v", got)
	}
	if a.Resources["db"].Postgres != "17" {
		t.Errorf("db = %+v", a.Resources["db"])
	}
	n := a.Networks["default"]
	if n.IPv4Subnet != "172.28.0.0/24" || n.IPv6Subnet != "fd00:6761:6c65::/64" {
		t.Errorf("network = %+v", n)
	}
	c := a.Services["caddy"]
	if c.Build == nil || !strings.Contains(c.Build.DockerfileInline, "FROM caddy:2") {
		t.Errorf("caddy build = %+v", c.Build)
	}
	if len(c.Build.Platforms) != 2 || c.Build.Platforms[0] != "linux/amd64" {
		t.Errorf("platforms = %v", c.Build.Platforms)
	}
	if a.Resources["db"].Backup == nil || a.Resources["db"].Backup.Schedule != "0 3 * * *" {
		t.Errorf("backup default = %+v", a.Resources["db"].Backup)
	}
}

const base = `
name: x
services:
  api:
    image: x:1
%s
`

func TestRejectsUnknownSize(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "    size: huge", 1), "huge")
}

func TestRejectsLiteralSecretValue(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "    env:\n      TOKEN: abc\n    secrets: [TOKEN]", 1),
		"secrets are set with `sheerglass secret set`, not in the file", "TOKEN")
}

func TestRejectsUnknownReference(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "    env:\n      DATABASE_URL: ${resources.nope.url}", 1), "nope")
}

func TestRejectsUnknownSecretReference(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "    env:\n      K: ${secrets.KEY}", 1), "KEY")
}

func TestRejectsUnknownExposeReference(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "    env:\n      U: ${expose.port}", 1), "${expose.port}", "${expose.url}")
}

func TestRejectsUnknownField(t *testing.T) {
	if _, err := Parse([]byte("name: x\nbogus: 1\n")); err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectsTwoExposedServicesOnOneDomain(t *testing.T) {
	wantErr(t, `
name: x
services:
  a:
    image: a
    expose: {port: 80, domain: d.example.com}
  b:
    image: b
    expose: {port: 81, domain: d.example.com}
`, "d.example.com")
}

// An exposed domain is one plain host: a wildcard or a placeholder would
// match other hosts in Caddy and Cloudflare.
func TestRejectsANonHostDomain(t *testing.T) {
	for _, d := range []string{`"*.example.com"`, `"*"`, `"a.*.example.com"`, `"{http.request.host}"`, `"x.{y}.example.com"`, "localhost", "a_b.example.com"} {
		wantErr(t, "name: x\nservices:\n  a:\n    image: a\n    expose: {port: 80, domain: "+d+"}\n", "not a host name")
	}
	// Case and a trailing dot are one host's spellings, as before.
	mustParse(t, "name: x\nservices:\n  a:\n    image: a\n    expose: {port: 80, domain: D.Example.com.}\n")
}

func TestRejectsImageAndBuildTogether(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "    build: {context: .}", 1), "api")
}

func TestRejectsBothDockerfiles(t *testing.T) {
	wantErr(t, `
name: x
services:
  a:
    build: {context: ., dockerfile: D, dockerfile_inline: "FROM x"}
`, "dockerfile")
}

func TestRejectsResourceWithBoth(t *testing.T) {
	wantErr(t, `
name: x
resources:
  r: {postgres: "17", volume: {}}
`, "r")
	wantErr(t, "name: x\nresources:\n  r: {}\n", "r")
}

func TestRejectsMountOfNonVolume(t *testing.T) {
	wantErr(t, `
name: x
services:
  a:
    image: a
    mounts: {/data: db}
resources:
  db: {postgres: "17"}
`, "db")
}

func TestRejectsUnknownDependency(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "    depends_on: [ghost]", 1), "ghost")
}

func TestPlacementParses(t *testing.T) {
	a := mustParse(t, strings.Replace(base, "%s", "    placement: {arch: arm64, needs: [gpu]}", 1))
	p := a.Services["api"].Placement
	if p.Arch != "arm64" || len(p.Needs) != 1 || p.Needs[0] != "gpu" {
		t.Fatalf("placement = %+v", p)
	}
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
}

func TestBuildDockerfileDefaults(t *testing.T) {
	a := mustParse(t, strings.Replace(strings.Replace(base, "    image: x:1", "    build: {context: ./web}", 1), "%s", "", 1))
	if got := a.Services["api"].Build.Dockerfile; got != "Dockerfile" {
		t.Fatalf("dockerfile = %q", got)
	}
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
	b := mustParse(t, strings.Replace(strings.Replace(base, "    image: x:1", "    build: {context: ., dockerfile_inline: \"FROM x\"}", 1), "%s", "", 1))
	if got := b.Services["api"].Build.Dockerfile; got != "" {
		t.Fatalf("inline build got dockerfile %q", got)
	}
	if err := b.Validate(sizes); err != nil {
		t.Fatal(err)
	}
}

func TestBuildRejectsBoth(t *testing.T) {
	wantErr(t, strings.Replace(strings.Replace(base, "    image: x:1", "    build: {context: ., dockerfile: D, dockerfile_inline: \"FROM x\"}", 1), "%s", "", 1), "dockerfile")
}

func TestKindJobPointsToJobs(t *testing.T) {
	wantErr(t, strings.Replace(strings.Replace(base, "api", "x", 1), "%s", "    kind: job", 1),
		`service "x": kind "job" is not supported; declare scheduled work under jobs:`)
}

func TestHealthForms(t *testing.T) {
	ok := func(h string) {
		t.Helper()
		a := mustParse(t, strings.Replace(base, "%s", "    health: "+h, 1))
		if err := a.Validate(sizes); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
	}
	ok(`{cmd: [pg_isready, -U, x], interval: 5s, timeout: 3s, retries: 20}`)
	ok(`{path: /healthz, port: 8080}`)
	wantErr(t, strings.Replace(base, "%s", "    health: {cmd: [a], path: /x}", 1), "health")
	wantErr(t, strings.Replace(base, "%s", "    health: {interval: 5s}", 1), "health")
	// An empty health block is no check: refused, not taken as one (it
	// would leave a service that asks for start-first going stop-first).
	wantErr(t, strings.Replace(base, "%s", "    health: {}", 1), "health needs exactly one of cmd or path")
	wantErr(t, strings.Replace(base, "%s", "    health: {cmd: []}", 1), "health needs exactly one of cmd or path")
	wantErr(t, updateSpec("    update: start-first\n    health: {}\n"), "health needs exactly one of cmd or path")
	wantErr(t, strings.Replace(base, "%s", "    health: {path: /x, interval: soon}", 1), "interval")
	wantErr(t, strings.Replace(base, "%s", "    health: {path: /x, timeout: -1}", 1), "timeout")
}

func TestLimitsOverride(t *testing.T) {
	a := mustParse(t, strings.Replace(base, "%s", "    limits: {cpus: 1.5, memory_mb: 512}", 1))
	if l := a.Services["api"].Limits; l.CPUs != 1.5 || l.MemoryMB != 512 {
		t.Fatalf("limits = %+v", l)
	}
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
	wantErr(t, strings.Replace(base, "%s", "    limits: {cpus: -1}", 1), "cpus")
	wantErr(t, strings.Replace(base, "%s", "    limits: {memory_mb: -5}", 1), "memory_mb")
}

func TestRejectsBadNames(t *testing.T) {
	wantErr(t, "name: Galerie\n", `app name "Galerie"`)
	wantErr(t, "name: x\nservices:\n  Api_1:\n    image: a\n", `service name "Api_1"`)
	wantErr(t, "name: x\nresources:\n  my_db: {postgres: \"17\"}\n", `resource name "my_db"`)
	wantErr(t, "name: x\nnetworks:\n  1net: {}\n", `network name "1net"`)
	wantErr(t, strings.Replace(base, "%s", "    secrets: [session_secret]", 1), `secret name "session_secret"`)
	wantErr(t, "name: "+strings.Repeat("a", 32)+"\n", "app name")
	a := mustParse(t, "name: "+strings.Repeat("a", 31)+"\n")
	if err := a.Validate(sizes); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsDependencyCycle(t *testing.T) {
	wantErr(t, `
name: x
services:
  a: {image: a, depends_on: [b]}
  b: {image: b, depends_on: [c]}
  c: {image: c, depends_on: [a]}
`, "dependency cycle", "a -> b -> c -> a")
	wantErr(t, `
name: x
services:
  a: {image: a, depends_on: [b]}
  b: {image: b, depends_on: [a]}
`, "a -> b -> a")
}

func TestRejectsBadBackupSchedule(t *testing.T) {
	wantErr(t, strings.Replace(base, "%s", "resources:\n  db:\n    postgres: \"17\"\n    backup:\n      schedule: nightly", 1),
		"db", "nightly")
}

// yamlPaths lists every yaml path of t: each field, each map's "*" element,
// and what is inside struct elements and pointers.
func yamlPaths(t reflect.Type, prefix string, out map[string]bool) {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < t.NumField(); i++ {
		tag := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		p := prefix + tag
		out[p] = true
		ft := t.Field(i).Type
		if ft.Kind() == reflect.Map || ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct {
			p += ".*"
			out[p] = true
			ft = ft.Elem()
		}
		yamlPaths(ft, p+".", out)
	}
}

func TestFieldDocsComplete(t *testing.T) {
	want := map[string]bool{}
	yamlPaths(reflect.TypeOf(App{}), "", want)
	docs := FieldDocs()
	for p := range want {
		if strings.TrimSpace(docs[p]) == "" {
			t.Errorf("no explanation for %s", p)
		}
	}
	for p := range docs {
		if !want[p] {
			t.Errorf("stale explanation for %s: no such field", p)
		}
	}
	docs["name"] = "changed"
	if FieldDocs()["name"] == "changed" {
		t.Error("FieldDocs shares its map between calls")
	}
}

func TestFieldsFlattensSetValues(t *testing.T) {
	b, err := os.ReadFile("testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]FieldValue{}
	for _, f := range Fields(a) {
		got[f.Path] = f
	}
	docs := FieldDocs()
	for path, value := range map[string]string{
		"name":                          "galerie",
		"services.api.size":             "small",
		"services.api.kind":             "service",
		"services.api.env.STORAGE_ROOT": "/data",
		"services.api.secrets":          "SESSION_SECRET",
		"services.api.mounts./data":     "media",
		"services.caddy.expose.port":    "80",
		"services.web.depends_on":       "api",
		"resources.db.postgres":         "17",
		"resources.db.backup.schedule":  DefaultBackupCron,
		"networks.default.ipv4_subnet":  "172.28.0.0/24",
		"resources.media.volume.owner":  "10001:10001",
		"services.api.build.platforms":  "linux/amd64, linux/arm64",
	} {
		f, ok := got[path]
		if !ok || f.Value != value {
			t.Errorf("%s = %+v (found %v), want %q", path, f, ok, value)
			continue
		}
		if docs[f.Key] == "" {
			t.Errorf("%s has key %q with no explanation", path, f.Key)
		}
	}
	if _, ok := got["services.web.size"]; ok {
		t.Error("an unset field is listed")
	}
	for _, f := range got {
		if docs[f.Key] == "" {
			t.Errorf("%s: key %q has no explanation", f.Path, f.Key)
		}
	}
}

func updateSpec(extra string) string {
	return "name: a\nservices:\n  web:\n    image: x\n" + extra
}

func TestValidateUpdate(t *testing.T) {
	ok := func(y string) {
		t.Helper()
		a, err := Parse([]byte(y))
		if err == nil {
			err = a.Validate(sizes)
		}
		if err != nil {
			t.Errorf("%q: %v", y, err)
		}
	}
	ok(updateSpec("    update: start-first\n    health:\n      path: /h\n"))
	ok(updateSpec("    update: stop-first\n"))
	wantErr(t, updateSpec("    update: start-first\n"), `service "web": update start-first needs a health check`)
	wantErr(t, updateSpec("    update: blue-green\n"), `update "blue-green" must be "start-first" or "stop-first"`)
}

func TestValidateStopGrace(t *testing.T) {
	for _, g := range []string{"30s", "10m"} {
		a := mustParse(t, updateSpec("    stop_grace: "+g+"\n"))
		if err := a.Validate(sizes); err != nil {
			t.Errorf("%s: %v", g, err)
		}
	}
	for _, g := range []string{"0s", "-1s", "11m", "soon"} {
		wantErr(t, updateSpec("    stop_grace: "+g+"\n"), "stop_grace", "between 1s and 10m")
	}
}
