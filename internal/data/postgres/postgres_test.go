package postgres

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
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

// sentinel is the generated password; no error may contain it.
const sentinel = "S3NT1NEL-pa$$w/rd"

// sentinelInURL is sentinel escaped as URL userinfo.
const sentinelInURL = "S3NT1NEL-pa$$w%2Frd"

// fakeSecrets stores values in memory like *secrets.Vault.
type fakeSecrets struct {
	vals       map[string]string
	generated  int
	resolveErr error
	genErr     error
}

func newFake() *fakeSecrets { return &fakeSecrets{vals: map[string]string{}} }

func key(org, app, name string) string { return org + "/" + app + "/" + name }

func (f *fakeSecrets) Resolve(_ context.Context, org, app, name string) (string, error) {
	if f.resolveErr != nil {
		return "", f.resolveErr
	}
	v, ok := f.vals[key(org, app, name)]
	if !ok {
		return "", fmt.Errorf("fake: %s: %w", key(org, app, name), store.ErrNotFound)
	}
	return v, nil
}

func (f *fakeSecrets) Generate(_ context.Context, org, app, name string, n int) (string, error) {
	if f.genErr != nil {
		return "", f.genErr
	}
	if n != 32 {
		return "", fmt.Errorf("fake: generate %d bytes, want 32", n)
	}
	f.generated++
	f.vals[key(org, app, name)] = sentinel
	return sentinel, nil
}

var res17 = spec.Resource{Postgres: "17"}

// tbl is the names table of app deployed before prefixes: its objects
// keep the legacy form.
func tbl(app string) *names.Table { return names.NewLegacyTable(app, nil) }

func TestPostgresOutputsURLIsSecret(t *testing.T) {
	d := New(newFake(), Options{})
	outs, err := d.Outputs(context.Background(), tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]data.Output{
		"url":      {Value: "postgres://galerie:" + sentinelInURL + "@db:5432/galerie?sslmode=disable", Secret: true},
		"host":     {Value: "db"},
		"port":     {Value: "5432"},
		"user":     {Value: "galerie"},
		"database": {Value: "galerie"},
	}
	for k, w := range want {
		if outs[k] != w {
			t.Errorf("%s = %+v, want %+v", k, outs[k], w)
		}
	}
	if len(outs) != len(want) {
		t.Errorf("outputs = %v", outs)
	}
	u, err := url.Parse(outs["url"].Value)
	if err != nil {
		t.Fatal(err)
	}
	if pw, _ := u.User.Password(); pw != sentinel {
		t.Errorf("url password does not round-trip")
	}
}

func TestPasswordGeneratedOnceThenStable(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	d := New(f, Options{})
	cs, _, err := d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "main-db", res17)
	if err != nil {
		t.Fatal(err)
	}
	outs, err := d.Outputs(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "main-db", res17)
	if err != nil {
		t.Fatal(err)
	}
	cs2, _, err := d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "main-db", res17)
	if err != nil {
		t.Fatal(err)
	}
	if f.generated != 1 {
		t.Errorf("Generate called %d times, want 1", f.generated)
	}
	if _, ok := f.vals[key("default", "galerie", "MAIN_DB_PASSWORD")]; !ok {
		t.Errorf("secret names = %v, want MAIN_DB_PASSWORD", f.vals)
	}
	if cs[0].Env["POSTGRES_PASSWORD"] != sentinel || cs2[0].Env["POSTGRES_PASSWORD"] != sentinel {
		t.Errorf("container passwords differ from the stored one")
	}
	if !strings.Contains(outs["url"].Value, sentinelInURL) {
		t.Errorf("url does not carry the stored password")
	}
}

func TestPostgresContainer(t *testing.T) {
	d := New(newFake(), Options{Size: fixedSize(config.Size{CPUs: 0.5, MemoryMB: 512})})
	cs, vols, err := d.Containers(context.Background(), tbl("galerie"), store.DataIdentity{Org: "acme", Name: "galerie"}, "acme", "galerie", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("containers = %d", len(cs))
	}
	c := cs[0]
	if c.Name != "sg-galerie-db" || c.Image != "postgres:17-alpine" || c.CPUs != 0.5 || c.MemoryMB != 512 {
		t.Errorf("container = %+v", c)
	}
	if c.Env["POSTGRES_USER"] != "galerie" || c.Env["POSTGRES_DB"] != "galerie" || len(c.Env) != 3 {
		t.Errorf("env keys = %v", slices.Sorted(maps.Keys(c.Env)))
	}
	wantHealth := model.Health{Cmd: []string{"pg_isready", "-U", "galerie", "-d", "galerie"},
		Interval: 5 * time.Second, Timeout: 3 * time.Second, Retries: 10}
	if c.Health == nil || !slices.Equal(c.Health.Cmd, wantHealth.Cmd) || c.Health.Interval != wantHealth.Interval ||
		c.Health.Timeout != wantHealth.Timeout || c.Health.Retries != wantHealth.Retries {
		t.Errorf("health = %+v", c.Health)
	}
	wantVol := model.VolumeSpec{Name: "sg-galerie-db-pgdata", Path: "acme/galerie/db-pgdata", Owner: "70:70"}
	if len(vols) != 1 || vols[0] != wantVol {
		t.Errorf("volumes = %+v", vols)
	}
	wantMount := model.Mount{Volume: "sg-galerie-db-pgdata", ContainerPath: "/var/lib/postgresql/data"}
	if len(c.Mounts) != 1 || c.Mounts[0] != wantMount {
		t.Errorf("mounts = %+v", c.Mounts)
	}
	if _, ok := c.Env["PGDATA"]; ok {
		t.Error("PGDATA is set")
	}
}

func TestPostgresMountByMajorVersion(t *testing.T) {
	for _, tc := range []struct{ version, image, path string }{
		{"16", "postgres:16-alpine", "/var/lib/postgresql/data"},
		{"17.2", "postgres:17.2-alpine", "/var/lib/postgresql/data"},
		{"18", "postgres:18-alpine", "/var/lib/postgresql"},
	} {
		cs, _, err := New(newFake(), Options{}).Containers(context.Background(), tbl("a"), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "db",
			spec.Resource{Postgres: tc.version})
		if err != nil {
			t.Fatalf("%s: %v", tc.version, err)
		}
		if cs[0].Image != tc.image || cs[0].Mounts[0].ContainerPath != tc.path {
			t.Errorf("%s: image %s mount %s", tc.version, cs[0].Image, cs[0].Mounts[0].ContainerPath)
		}
	}
}

func TestBadVersionIsAnError(t *testing.T) {
	f := newFake()
	d := New(f, Options{})
	for _, v := range []string{"latest", "17-alpine", "", "1 7"} {
		_, _, err := d.Containers(context.Background(), tbl("a"), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "maindb", spec.Resource{Postgres: v})
		if err == nil || !strings.Contains(err.Error(), "maindb") {
			t.Errorf("version %q: err = %v", v, err)
		}
	}
}

func TestErrorsNeverContainPassword(t *testing.T) {
	ctx := context.Background()
	check := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", what)
			return
		}
		if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), sentinelInURL) {
			t.Errorf("%s: error contains the password: %v", what, err)
		}
	}
	// The password exists; a bad version still fails without it.
	f := newFake()
	f.vals[key("default", "a", "DB_PASSWORD")] = sentinel
	d := New(f, Options{})
	_, _, err := d.Containers(ctx, tbl("a"), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "db", spec.Resource{Postgres: "x"})
	check("bad version containers", err)
	_, err = d.Outputs(ctx, tbl("a"), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "db", spec.Resource{Postgres: "x"})
	check("bad version outputs", err)

	// A store failure other than not-found is returned, not hidden by Generate.
	f = newFake()
	f.resolveErr = errors.New("disk on fire")
	d = New(f, Options{})
	_, err = d.Outputs(ctx, tbl("a"), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "db", res17)
	check("resolve failure", err)
	if f.generated != 0 {
		t.Error("Generate called after a resolve failure")
	}
	if err != nil && !strings.Contains(err.Error(), "disk on fire") {
		t.Errorf("resolve failure not wrapped: %v", err)
	}

	f = newFake()
	f.genErr = errors.New("no entropy")
	_, _, err = New(f, Options{}).Containers(ctx, tbl("a"), store.DataIdentity{Org: "default", Name: "a"}, "default", "a", "db", res17)
	check("generate failure", err)
}

func fixedSize(sz config.Size) func(context.Context, string) (config.Size, error) {
	return func(context.Context, string) (config.Size, error) { return sz, nil }
}

// The small size is read at each Containers call, so a saved sizes setting
// reaches the next deploy without a restart.
func TestPostgresReadsSizePerDeploy(t *testing.T) {
	cur := config.Size{CPUs: 0.5, MemoryMB: 512}
	var orgs []string
	d := New(newFake(), Options{Size: func(_ context.Context, org string) (config.Size, error) {
		orgs = append(orgs, org)
		return cur, nil
	}})
	ctx := context.Background()
	cs, _, err := d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "acme", Name: "galerie"}, "acme", "galerie", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	if cs[0].MemoryMB != 512 || cs[0].CPUs != 0.5 {
		t.Fatalf("first = %v CPUs, %d MB", cs[0].CPUs, cs[0].MemoryMB)
	}
	cur = config.Size{CPUs: 1, MemoryMB: 768}
	cs, _, err = d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "acme", Name: "galerie"}, "acme", "galerie", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	if cs[0].MemoryMB != 768 || cs[0].CPUs != 1 {
		t.Errorf("after the change = %v CPUs, %d MB, want 1 and 768", cs[0].CPUs, cs[0].MemoryMB)
	}
	if !slices.Equal(orgs, []string{"acme", "acme"}) {
		t.Errorf("Size asked for orgs %v, want acme twice", orgs)
	}

	d = New(newFake(), Options{Size: func(context.Context, string) (config.Size, error) {
		return config.Size{}, errors.New("settings unavailable")
	}})
	if _, _, err := d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "acme", Name: "galerie"}, "acme", "galerie", "db", res17); err == nil || !strings.Contains(err.Error(), "settings unavailable") {
		t.Errorf("err = %v, want the size error", err)
	}
}

// A resource driver's container marks its secret env where the value is made,
// so it is sealed to the node's key on its way (package seal). Any env name
// that looks like a credential must be marked.
func TestDriverContainersMarkTheirSecretEnv(t *testing.T) {
	cs, _, err := New(newFake(), Options{}).Containers(context.Background(), tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if !slices.Contains(c.SecretEnv, "POSTGRES_PASSWORD") {
			t.Errorf("%s: SecretEnv = %v, want POSTGRES_PASSWORD", c.Name, c.SecretEnv)
		}
		for name := range c.Env {
			up := strings.ToUpper(name)
			if (strings.Contains(up, "PASSWORD") || strings.Contains(up, "TOKEN") || strings.Contains(up, "SECRET") || strings.HasSuffix(up, "_KEY")) &&
				!slices.Contains(c.SecretEnv, name) {
				t.Errorf("%s: env %s looks secret but is not in SecretEnv", c.Name, name)
			}
		}
	}
}

// Under data.NoCreate a missing password is an error wrapping
// data.ErrNotCreated, and nothing is generated; an existing one is read.
func TestNoCreateNeverGeneratesAPassword(t *testing.T) {
	ctx := data.NoCreate(context.Background())
	f := newFake()
	d := New(f, Options{})
	if _, _, err := d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17); !errors.Is(err, data.ErrNotCreated) {
		t.Errorf("Containers: %v, want ErrNotCreated", err)
	}
	if _, err := d.Outputs(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17); !errors.Is(err, data.ErrNotCreated) {
		t.Errorf("Outputs: %v, want ErrNotCreated", err)
	}
	if f.generated != 0 || len(f.vals) != 0 {
		t.Fatalf("a lookup created a password (%d generated)", f.generated)
	}
	f.vals[key("default", "galerie", "DB_PASSWORD")] = sentinel
	if _, _, err := d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17); err != nil {
		t.Errorf("an existing password: %v", err)
	}
}

// TestPostgresOutputsUseTheAlias: whatever the container is named (its
// recorded legacy name, or a new prefixed one), a service reaches the
// database by the resource's name, its alias on the app's networks.
func TestPostgresOutputsUseTheAlias(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	d := New(f, Options{})
	legacy := names.NewLegacyTable("galerie", []names.Recorded{{Kind: names.Container, Ref: "db", Name: "sg-galerie-db"}})
	fresh, err := names.NewTable("k3f9q2", "galerie", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what      string
		nm        *names.Table
		container string
	}{{"legacy", legacy, "sg-galerie-db"}, {"new", fresh, "sg-k3f9q2-galerie-db"}} {
		cs, vols, err := d.Containers(ctx, tc.nm, store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17)
		if err != nil {
			t.Fatal(err)
		}
		if cs[0].Name != tc.container {
			t.Errorf("%s: container %q, want %q", tc.what, cs[0].Name, tc.container)
		}
		if want := tc.container + "-pgdata"; vols[0].Name != want || cs[0].Mounts[0].Volume != want {
			t.Errorf("%s: volume %q mounted as %q, want %q", tc.what, vols[0].Name, cs[0].Mounts[0].Volume, want)
		}
		outs, err := d.Outputs(ctx, tc.nm, store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17)
		if err != nil {
			t.Fatal(err)
		}
		if outs["host"].Value != "db" {
			t.Errorf("%s: host = %q, want db", tc.what, outs["host"].Value)
		}
		u, err := url.Parse(outs["url"].Value)
		if err != nil {
			t.Fatal(err)
		}
		if u.Host != "db:5432" {
			t.Errorf("%s: url host = %q, want db:5432", tc.what, u.Host)
		}
		for k, o := range outs {
			if strings.Contains(o.Value, "sg-") {
				t.Errorf("%s: output %s names a container", tc.what, k)
			}
		}
	}
	if _, _, err := d.Containers(ctx, nil, store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17); err == nil {
		t.Error("Containers without names: no error")
	}
}

// TestPostgresFromIdentity: the volume's path, the role, the database, the
// health check and the user, database and url outputs come from the app's
// data identity (o1/galerie); the password is the app's secret, read from
// the vault under its current organisation and name (o2, perline). An
// empty identity is refused.
func TestPostgresFromIdentity(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.vals[key("o2", "perline", "DB_PASSWORD")] = sentinel
	d := New(f, Options{})
	id := store.DataIdentity{Org: "o1", Name: "galerie"}
	cs, vols, err := d.Containers(ctx, tbl("perline"), id, "o2", "perline", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	if f.generated != 0 {
		t.Errorf("a password was generated: the vault was not read as o2/perline")
	}
	if len(cs) != 1 || len(vols) != 1 {
		t.Fatalf("containers %d, volumes %d", len(cs), len(vols))
	}
	c, v := cs[0], vols[0]
	if v.Path != "o1/galerie/db-pgdata" {
		t.Errorf("volume path %q, want o1/galerie/db-pgdata", v.Path)
	}
	if c.Env["POSTGRES_USER"] != "galerie" || c.Env["POSTGRES_DB"] != "galerie" || c.Env["POSTGRES_PASSWORD"] != sentinel {
		t.Errorf("env user %q db %q (password from the vault: %v)", c.Env["POSTGRES_USER"], c.Env["POSTGRES_DB"], c.Env["POSTGRES_PASSWORD"] == sentinel)
	}
	if want := []string{"pg_isready", "-U", "galerie", "-d", "galerie"}; c.Health == nil || !slices.Equal(c.Health.Cmd, want) {
		t.Errorf("health %+v, want %v", c.Health, want)
	}
	outs, err := d.Outputs(ctx, tbl("perline"), id, "o2", "perline", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	if outs["user"].Value != "galerie" || outs["database"].Value != "galerie" {
		t.Errorf("outputs user %q database %q, want galerie", outs["user"].Value, outs["database"].Value)
	}
	if want := "postgres://galerie:" + sentinelInURL + "@db:5432/galerie?sslmode=disable"; outs["url"].Value != want {
		t.Error("url is not galerie's role and database at db")
	}

	for _, bad := range []store.DataIdentity{{}, {Org: "o1"}, {Name: "galerie"}} {
		if _, _, err := d.Containers(ctx, tbl("perline"), bad, "o2", "perline", "db", res17); err == nil {
			t.Errorf("Containers with identity %+v: no error", bad)
		}
		if _, err := d.Outputs(ctx, tbl("perline"), bad, "o2", "perline", "db", res17); err == nil {
			t.Errorf("Outputs with identity %+v: no error", bad)
		}
	}
}

// TestPostgresIdentityAsBefore: an app whose data identity is its
// organisation and name (every app until a rename or a move, and every app
// an upgrade from v0.16.0 recorded) gets exactly the container, volume and
// outputs v0.16.0 made from its organisation and name.
func TestPostgresIdentityAsBefore(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.vals[key("default", "galerie", "DB_PASSWORD")] = sentinel
	d := New(f, Options{})
	cs, vols, err := d.Containers(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	// v0.16.0's, written out.
	wantC := model.Container{
		Name:      "sg-galerie-db",
		Image:     "postgres:17-alpine",
		Env:       map[string]string{"POSTGRES_USER": "galerie", "POSTGRES_DB": "galerie", "POSTGRES_PASSWORD": sentinel},
		SecretEnv: []string{"POSTGRES_PASSWORD"},
		Mounts:    []model.Mount{{Volume: "sg-galerie-db-pgdata", ContainerPath: "/var/lib/postgresql/data"}},
		Health: &model.Health{Cmd: []string{"pg_isready", "-U", "galerie", "-d", "galerie"},
			Interval: 5 * time.Second, Timeout: 3 * time.Second, Retries: 10},
	}
	wantV := model.VolumeSpec{Name: "sg-galerie-db-pgdata", Path: "default/galerie/db-pgdata", Owner: "70:70"}
	if len(cs) != 1 || len(vols) != 1 {
		t.Fatalf("containers %d, volumes %d", len(cs), len(vols))
	}
	if !reflect.DeepEqual(cs[0], wantC) {
		t.Error("the container differs from v0.16.0's")
	}
	if !reflect.DeepEqual(vols[0], wantV) {
		t.Errorf("volume %+v, want v0.16.0's %+v", vols[0], wantV)
	}
	outs, err := d.Outputs(ctx, tbl("galerie"), store.DataIdentity{Org: "default", Name: "galerie"}, "default", "galerie", "db", res17)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]data.Output{
		"url":      {Value: "postgres://galerie:" + sentinelInURL + "@db:5432/galerie?sslmode=disable", Secret: true},
		"host":     {Value: "db"},
		"port":     {Value: "5432"},
		"user":     {Value: "galerie"},
		"database": {Value: "galerie"},
	}
	if !maps.Equal(outs, want) {
		t.Error("the outputs differ from v0.16.0's")
	}
}

// A read-only role's password is kept under a name of its own in a
// pseudo-app: no secret name (so no secrets route takes it), one per data
// identity and resource.
func TestReaderSecret(t *testing.T) {
	id := store.DataIdentity{Org: "org-1", Name: "galerie"}
	n := ReaderSecret(id, "db")
	if !strings.HasPrefix(ReaderApp, "_") {
		t.Errorf("ReaderApp %q is no pseudo-app", ReaderApp)
	}
	if secretRe.MatchString(n) {
		t.Errorf("ReaderSecret %q is a secret's name: a secrets route would take it", n)
	}
	for _, other := range []string{ReaderSecret(id, "db2"), ReaderSecret(store.DataIdentity{Org: "org-2", Name: "galerie"}, "db"),
		ReaderSecret(store.DataIdentity{Org: "org-1", Name: "perline"}, "db")} {
		if other == n {
			t.Errorf("two resources share %q", n)
		}
	}
}

// The verifier a read-only role's password is set with is postgres's
// SCRAM-SHA-256 form (<iterations>:<salt>$<stored key>:<server key>), with a
// fresh salt each time and nothing of the password; a real postgres logs in
// with it (TestDBReaderAgainstPostgres, tag docker).
func TestSCRAMVerifier(t *testing.T) {
	salt := []byte("0123456789abcdef")
	v := scramVerifier("pencil", salt, 4096)
	if v != scramVerifier("pencil", salt, 4096) || v == scramVerifier("pencil2", salt, 4096) {
		t.Errorf("verifier %q is not one per password and salt", v)
	}
	if !strings.HasPrefix(v, "SCRAM-SHA-256$4096:MDEyMzQ1Njc4OWFiY2RlZg==$") || strings.Count(v, "$") != 2 || strings.Count(v, ":") != 2 ||
		strings.Contains(v, "pencil") || strings.ContainsAny(v, "'\\\n ") {
		t.Errorf("verifier %q", v)
	}
	got, err := SCRAMVerifier("pencil")
	if err != nil || got == v || !strings.HasPrefix(got, "SCRAM-SHA-256$4096:") {
		t.Errorf("SCRAMVerifier = %q, %v: want a fresh salt each time", got, err)
	}
}
