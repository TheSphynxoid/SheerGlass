package api

import (
	"testing"
	"time"
)

// TestAgentEnvHintAudited: a person's request that carries the CLI's agent
// environment hint has "agent_env": "suspected" in its audit entries; an
// agent's or an integration's does not, header or not.
func TestAgentEnvHintAudited(t *testing.T) {
	f := deployedGalerie(t)
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	hint := map[string]string{AgentEnvHeader: AgentEnvSuspected}
	own := putToken(t, f.st, org, dana.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	if code, _, b := f.call(t, own, "PUT", "/v1/apps/galerie/env/web.COLOR", `{"value":"blue"}`, hint); code != 204 {
		t.Fatalf("person's SetEnv: %d %s", code, b)
	}
	es := auditEntries(t, f, org, "env.set")
	if len(es) != 1 || es[0].Data["agent_env"] != "suspected" {
		t.Fatalf("person's env.set: %+v", es)
	}

	integ := putToken(t, f.st, org, "", kindIntegration, "ci", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	if code, _, b := f.call(t, integ, "PUT", "/v1/apps/galerie/env/web.COLOR", `{"value":"red"}`, hint); code != 204 {
		t.Fatalf("integration's SetEnv: %d %s", code, b)
	}
	es = auditEntries(t, f, org, "env.set")
	if len(es) != 2 {
		t.Fatalf("env.set entries: %d", len(es))
	}
	for _, e := range es {
		if e.Actor != "dana" {
			if _, ok := e.Data["agent_env"]; ok {
				t.Errorf("an integration's entry carries agent_env: %+v", e.Data)
			}
		}
	}

	before := len(auditEntriesAll(t, f, org))
	ag := putAgent(t, f.st, org, dana.ID, []string{"read", "deploy", "write", "secrets", "admin"}, time.Now().Add(time.Hour))
	f.call(t, ag.Token, "PUT", "/v1/apps/galerie/env/web.COLOR", `{"value":"green"}`, hint)
	after := auditEntriesAll(t, f, org)
	if len(after) == before {
		t.Fatal("the agent's request wrote no entry")
	}
	for _, e := range after[before:] {
		if _, ok := e.Data["agent_env"]; ok {
			t.Errorf("an agent's %s carries agent_env", e.Action)
		}
	}
}
