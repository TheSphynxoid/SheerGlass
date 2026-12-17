package api

import (
	"context"
	"strings"
	"testing"
)

// Ruling J: an env change could repoint an app's outbound URL so that it
// sends its credentials elsewhere. It is held for an app that holds
// secrets (in the vault or named by its spec), and free for one that does
// not, so day-to-day work on secretless apps still runs.
func TestEnvChangeRiskFollowsSecrets(t *testing.T) {
	f := deployedGalerie(t) // galerie names SESSION_SECRET
	if _, err := allApps(f.st, org).PutSpec(context.Background(), "plain",
		[]byte("name: plain\nservices:\n  web:\n    image: nginx:1\n    env:\n      FOO: bar\n"), "sha256:p"); err != nil {
		t.Fatal(err)
	}
	a := agentOf("acct")
	set := func(app string) Risk {
		return assess(t, f, a, "SetEnv", held(t, "PUT", "PUT /v1/apps/{app}/env/{name}",
			map[string]string{"app": app, "name": "web.API_URL"}, nil, ValueRequest{Value: "https://elsewhere.example.net"}))
	}
	reset := func(app string) Risk {
		return assess(t, f, a, "ResetEnv", held(t, "DELETE", "DELETE /v1/apps/{app}/env/{name}",
			map[string]string{"app": app, "name": "web.API_URL"}, nil, nil))
	}
	for name, r := range map[string]Risk{"set": set("galerie"), "reset": reset("galerie")} {
		if !r.Risky || !strings.Contains(holdSummary(r), "galerie") || !strings.Contains(holdSummary(r), "web.API_URL") ||
			strings.Contains(holdSummary(r), "elsewhere") {
			t.Errorf("%s on an app with secrets: %+v", name, r)
		}
	}
	if r := set("plain"); r.Risky {
		t.Errorf("set on a secretless app: risky (%s)", r.Summary)
	}
	if r := reset("plain"); r.Risky {
		t.Errorf("reset on a secretless app: risky (%s)", r.Summary)
	}
	// A secret in the vault counts even when the spec names none.
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "plain", "TOKEN", "v", "owner"); err != nil {
		t.Fatal(err)
	}
	if r := set("plain"); !r.Risky {
		t.Error("set on an app with a vault secret: not risky")
	}
}

// A deploy that changes a service's env (in an app with secrets) or moves a
// service to another network is held.
func TestDeployRiskEnvAndNetwork(t *testing.T) {
	f := deployedGalerie(t)
	markDone(t, f, "galerie")
	a := agentOf("acct")
	deploy := func(spec string) Risk {
		return assess(t, f, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", map[string]string{"app": "galerie"}, nil,
			DeployRequest{Spec: spec, Images: galerieImages}))
	}
	r := deploy(specWith(t, "API_INTERNAL_URL: http://api:8080", "API_INTERNAL_URL: https://elsewhere.example.net"))
	// The variable is named with its value: an env value is no secret, and
	// the approval must show where it points.
	if !r.Risky || !strings.Contains(holdSummary(r), "env of `web` changes: `web.API_INTERNAL_URL` = `https://elsewhere.example.net`") {
		t.Errorf("changed env: %+v", r)
	}
	moved := strings.Replace(specWith(t, "    depends_on: [api]\n", "    depends_on: [api]\n    network: side\n"),
		"networks:\n", "networks:\n  side:\n    ipv4_subnet: 172.29.0.0/24\n", 1)
	if r := deploy(moved); !r.Risky || !strings.Contains(holdSummary(r), "network of `web`") {
		t.Errorf("changed network: %+v", r)
	}
}
