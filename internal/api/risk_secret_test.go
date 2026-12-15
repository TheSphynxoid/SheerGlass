package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestAgentSecretValueWriteHeld: an agent's new value for a secret an app
// already uses is held for the person, like an env value of an app that
// holds secrets. Without the hold a redeploy puts the new value in the
// containers, next to the app's other secrets.
func TestAgentSecretValueWriteHeld(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Settings["public.hostname"] = "sg.example.com" })
	ctx := context.Background()
	p := putMember(t, f.st, org, "dana", RoleAdmin, false)
	agent := putAgent(t, f.st, org, p.ID, []string{"read", "deploy", "secrets"}, time.Time{})
	for n, v := range map[string]string{"HOST": "api.vendor.example", "KEY": "key-value"} {
		if err := f.vault.Set(ctx, allApps(f.st, org), "hook", n, v, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	sp := "name: hook\nservices:\n  web:\n    image: nginx:1.27\n    secrets: [HOST, KEY]\n" +
		"    env:\n      TARGET: https://${secrets.HOST}/collect?k=${secrets.KEY}\n"
	if _, err := f.owner.Deploy(ctx, "hook", sp, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "hook")

	code, _, body := f.call(t, agent.Token, "PUT", "/v1/apps/hook/secrets/HOST", `{"value":"other.example"}`, nil)
	if code != 403 || !strings.Contains(body, "approval_required") {
		t.Fatalf("agent's new value of a used secret: %d %s, want 403 approval_required", code, body)
	}
	if strings.Contains(body, "other.example") {
		t.Errorf("the held request shows the value: %s", body)
	}
	if v, err := f.vault.Resolve(ctx, allApps(f.st, org), "hook", "HOST"); err != nil || v != "api.vendor.example" {
		t.Errorf("HOST = %q, %v; want it unchanged until approved", v, err)
	}
	// A first value of a secret nothing names yet is no risk (it runs
	// without asking in auto mode); careful mode still holds it, its value
	// masked.
	if r, err := f.srv.Service().assessRisk(ctx, agentActor(), "SetSecret", HeldRequest{Method: "PUT",
		Pattern: "PUT /v1/apps/{app}/secrets/{name}", Path: map[string]string{"app": "hook", "name": "NEW"},
		Body: []byte(`{"value":"v-new-first"}`)}); err != nil || r.Risky {
		t.Errorf("first value of a new secret: risky=%v err=%v, want no risk", r.Risky, err)
	}
	code, _, body = f.call(t, agent.Token, "PUT", "/v1/apps/hook/secrets/NEW", `{"value":"v-new-first"}`, nil)
	hb := wantHeld(t, "first value of a new secret", code, body)
	if h, _ := f.st.Hold(ctx, hb.ApprovalID); strings.Contains(string(h.MaskedRequest), "v-new-first") {
		t.Errorf("the careful hold keeps the value: %s", h.MaskedRequest)
	}
}
