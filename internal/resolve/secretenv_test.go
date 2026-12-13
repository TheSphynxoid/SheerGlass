package resolve

import (
	"context"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// SecretEnvNames tells, from the spec alone, every name Resolve marks
// secret; an override that references a secret adds its name.
func TestSecretEnvNamesMatchesResolve(t *testing.T) {
	in := input(t)
	in.Overrides = []store.Override{
		{Path: "web.env.API_KEY", Value: "k-${secrets.SESSION_SECRET}"},
		{Path: "web.env.DB", Value: "${resources.db.url}"},       // a secret output
		{Path: "web.env.DB_HOST", Value: "${resources.db.host}"}, // not secret
	}
	web := in.App.Services["web"]
	web.Secrets = append(web.Secrets, "SESSION_SECRET")
	in.App.Services["web"] = web
	as, _, err := Resolve(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	outs, err := (fakeDriver{password: dbPassword}).Outputs(context.Background(), in.Names, in.Data, in.Org, in.App.Name, "db", in.App.Resources["db"])
	if err != nil {
		t.Fatal(err)
	}
	secretOut := func(rn, out string) (bool, error) {
		if rn != "db" {
			t.Fatalf("resource %q", rn)
		}
		return outs[out].Secret, nil
	}
	webNames, err := SecretEnvNames(in.App, in.Overrides, "web", secretOut)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(webNames, "DB") || slices.Contains(webNames, "DB_HOST") {
		t.Errorf("web: %v, want DB (a secret output) and not DB_HOST", webNames)
	}
	for _, sn := range []string{"api", "web", "caddy"} {
		got, err := SecretEnvNames(in.App, in.Overrides, sn, secretOut)
		if err != nil {
			t.Fatal(err)
		}
		want := container(t, as["n1"], "sg-galerie-"+sn).SecretEnv
		if !slices.Equal(got, want) {
			t.Errorf("%s: SecretEnvNames %v, Resolve's SecretEnv %v", sn, got, want)
		}
	}
	if _, err := SecretEnvNames(in.App, nil, "nope", secretOut); err == nil {
		t.Error("an unknown service was not refused")
	}
}
