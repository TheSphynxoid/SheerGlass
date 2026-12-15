package api

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// basisFields is b as its JSON fields.
func basisFields(t *testing.T, b Basis) map[string]string {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, v := range m {
		out[k] = string(v)
	}
	return out
}

func TestBasisFields(t *testing.T) {
	f, c := carefulAgent(t)
	ctx := context.Background()
	svc := f.srv.Service()
	a, err := svc.Authenticate(ctx, c.Token)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := svc.scope(ctx, a, "app.read")
	if err != nil {
		t.Fatal(err)
	}
	appID, err := allApps(f.st, org).AppIDByName(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	basis := func() map[string]string {
		t.Helper()
		b, err := svc.basisOf(ctx, sc, a, appID)
		if err != nil {
			t.Fatal(err)
		}
		return basisFields(t, b)
	}
	prev := basis()
	if prev["app_name"] != `"galerie"` || prev["app_id"] != `"`+appID+`"` {
		t.Fatalf("basis = %v", prev)
	}
	images2 := map[string]string{"api": "ghcr.io/x/galerie-api@sha256:a2", "web": "ghcr.io/x/galerie-web@sha256:b2",
		"caddy": "ghcr.io/x/galerie-caddy@sha256:c2"}
	steps := []struct {
		name   string
		change func()
		want   []string
	}{
		{"nothing", func() {}, nil},
		{"a deploy", func() {
			if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t)+"\n"+hourlyJob, images2); err != nil {
				t.Fatal(err)
			}
		}, []string{"deployment_id", "deployment_state"}},
		{"the deploy ends", func() { markDone(t, f, "galerie") }, []string{"deployment_state"}},
		{"a spec", func() {
			if _, err := allApps(f.st, org).PutSpec(ctx, "galerie", []byte(galerieSpec(t)+"\n# changed\n"), "sha256:s2"); err != nil {
				t.Fatal(err)
			}
		}, []string{"spec_hash"}},
		{"an env override", func() {
			if err := f.owner.SetEnv(ctx, "galerie", "api.WARN_DAYS", "45"); err != nil {
				t.Fatal(err)
			}
		}, []string{"env_gen"}},
		{"an env value", func() {
			if err := f.owner.SetEnv(ctx, "galerie", "api.WARN_DAYS", "46"); err != nil {
				t.Fatal(err)
			}
		}, []string{"env_gen"}},
		{"a secret's value", func() {
			if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "EXTRA", "another-value-entirely", "owner"); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"a secret name", func() {
			if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "NEWNAME", "a-new-secret-value", "owner"); err != nil {
				t.Fatal(err)
			}
		}, []string{"secret_names_gen"}},
		{"a scope", func() {
			if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE agent_access SET scopes=? WHERE id=?`, "read,deploy", c.GrantID); err != nil {
				t.Fatal(err)
			}
		}, []string{"grant"}},
		{"a binding", func() {
			if err := allApps(f.st, org).SetBindings(ctx, a.Account, []store.RoleBinding{
				{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindOrg},
				{RoleID: string(RoleOwner), ScopeKind: store.ScopeKindApp, ScopeID: appID}}); err != nil {
				t.Fatal(err)
			}
		}, []string{"bindings_hash"}},
		{"an agents setting", func() {
			if _, err := svc.SaveSettings(ctx, OwnerActor(org, SourceCLI), settingsRequest(t, map[string]any{"agents.max_grant_days": 7}), false); err != nil {
				t.Fatal(err)
			}
		}, []string{"agents_settings_hash"}},
		{"another setting", func() {
			if _, err := svc.SaveSettings(ctx, OwnerActor(org, SourceCLI), settingsRequest(t, map[string]any{"registry.username": "someone"}), false); err != nil {
				t.Fatal(err)
			}
		}, nil},
	}
	for _, st := range steps {
		st.change()
		now := basis()
		var changed []string
		for k, v := range now {
			if prev[k] != v {
				changed = append(changed, k)
			}
		}
		slices.Sort(changed)
		if !slices.Equal(changed, st.want) {
			t.Errorf("%s: changed %v, want %v", st.name, changed, st.want)
		}
		prev = now
	}
}
