package api

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

const (
	secretsSpecBase = "name: blog\nservices:\n  site:\n    image: nginx:1.27\n    secrets: [API_KEY]\n"
	secretsValue    = "s3cr3t-value-never-shown"
)

// A deployer (no secrets permission) may deploy and redeploy a spec whose
// secret references the stored spec already has, but not one that adds a
// reference: a service's or job's secrets: entry, or ${secrets.X} in env.
// An admin may add one.
func TestDeployerCannotAddSecretReferences(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, n := range []string{"API_KEY", "TOKEN"} {
		if err := f.vault.Set(ctx, org, "blog", n, secretsValue, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.owner.Deploy(ctx, "blog", secretsSpecBase, nil); err != nil {
		t.Fatal(err)
	}
	dep := memberActor(t, f.st, org, "dee", RoleDeployer)
	deployer := NewClient(f.http.URL, putToken(t, f.st, org, dep.Account, kindPersonal, "t", []string{"deploy"}, time.Time{}))
	adm := memberActor(t, f.st, org, "ada", RoleAdmin)
	admin := NewClient(f.http.URL, putToken(t, f.st, org, adm.Account, kindPersonal, "t", []string{"admin"}, time.Time{}))

	if _, err := deployer.Deploy(ctx, "blog", secretsSpecBase, nil); err != nil {
		t.Fatalf("deployer redeploying the same secret references: %v", err)
	}
	if _, err := deployer.Redeploy(ctx, "blog", RedeployRequest{}, false); err != nil {
		t.Fatalf("deployer redeploy of a spec with secrets: %v", err)
	}
	added := map[string]string{
		"service secrets": "name: blog\nservices:\n  site:\n    image: nginx:1.27\n    secrets: [API_KEY, TOKEN]\n",
		"job secrets": secretsSpecBase + "jobs:\n  nightly:\n    service: site\n    command: [\"true\"]\n" +
			"    schedule: \"0 3 * * *\"\n    secrets: [TOKEN]\n",
		"listed env reference": "name: blog\nservices:\n  site:\n    image: nginx:1.27\n    secrets: [API_KEY, TOKEN]\n" +
			"    env:\n      T: ${secrets.TOKEN}\n",
	}
	for name, sp := range added {
		_, err := deployer.Deploy(ctx, "blog", sp, nil)
		if !isStatus(err, http.StatusForbidden) || !strings.Contains(err.Error(), "TOKEN") ||
			strings.Contains(err.Error(), "API_KEY") || strings.Contains(err.Error(), secretsValue) {
			t.Errorf("%s by a deployer: %v", name, err)
		}
	}
	for _, e := range f.auditActions(t) {
		if strings.Contains(fmt.Sprint(e.Data), secretsValue) {
			t.Errorf("audit entry %s carries a secret value", e.Action)
		}
	}
	if _, err := admin.Deploy(ctx, "blog", added["service secrets"], nil); err != nil {
		t.Fatalf("admin adding a secret reference: %v", err)
	}
	// Now stored, the reference is the deployer's to keep.
	if _, err := deployer.Deploy(ctx, "blog", added["service secrets"], nil); err != nil {
		t.Fatalf("deployer keeping a stored reference: %v", err)
	}
}

// secretRefs finds every reference a spec makes: services' and jobs'
// secrets: entries and ${secrets.X} in either's env.
func TestSecretRefs(t *testing.T) {
	sp := &spec.App{
		Services: map[string]spec.Service{"site": {Secrets: []string{"API_KEY"},
			Env: map[string]string{"A": "x-${secrets.ENV_ONE}-${secrets.ENV_TWO}", "B": "${resources.db.url}"}}},
		Jobs: map[string]spec.Job{"j": {Secrets: []string{"JOB"}, Env: map[string]string{"C": "${secrets.JOB_ENV}"}}},
	}
	got := slices.Sorted(maps.Keys(secretRefs(sp)))
	if want := []string{"API_KEY", "ENV_ONE", "ENV_TWO", "JOB", "JOB_ENV"}; !slices.Equal(got, want) {
		t.Errorf("secretRefs = %v, want %v", got, want)
	}
	if len(secretRefs(nil)) != 0 {
		t.Error("secretRefs(nil) is not empty")
	}
	if msg := addedSecretsRefusal(Actor{Perms: RoleDeployer.Perms()}, nil, sp); !strings.Contains(msg, "API_KEY, ENV_ONE, ENV_TWO, JOB, JOB_ENV") {
		t.Errorf("refusal = %q", msg)
	}
	if msg := addedSecretsRefusal(Actor{Perms: RoleDeployer.Perms()}, sp, sp); msg != "" {
		t.Errorf("unchanged references refused: %q", msg)
	}
	if msg := addedSecretsRefusal(Actor{Perms: RoleAdmin.Perms()}, nil, sp); msg != "" {
		t.Errorf("admin refusal = %q", msg)
	}
}
