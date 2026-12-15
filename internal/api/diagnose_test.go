package api

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
)

// diagnoseOf diagnoses galerie as a, the node answering the logs read
// with body.
func diagnoseOf(t *testing.T, f *fixture, a Actor, body string) Diagnosis {
	t.Helper()
	type res struct {
		d   Diagnosis
		err error
	}
	ch := make(chan res, 1)
	go func() {
		d, err := f.srv.Service().Diagnose(context.Background(), a, "galerie", time.Hour)
		ch <- res{d, err}
	}()
	r := nextLogs(t, f.node, f.nodeID)
	if err := <-answerAsync(f.node, f.nodeID, r.ID, strings.NewReader(body)); err != nil {
		t.Fatalf("answer: %v", err)
	}
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatal(got.err)
		}
		return got.d
	case <-time.After(10 * time.Second):
		t.Fatal("the diagnosis did not end")
		return Diagnosis{}
	}
}

// A reader with app.read only gets every section but logs, health and
// audit, each named with the permission it needs; no logs are read.
func TestDiagnoseSectionsGated(t *testing.T) {
	f := deployedGalerie(t)
	ava := memberActor(t, f.st, org, "ava", RoleViewer)
	ava.Access.Limits = []authz.Limit{{Perms: authz.SetOf(authz.AppRead)}}
	d, err := f.srv.Service().Diagnose(context.Background(), ava, "galerie", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"logs": "needs logs.read", "health": "needs logs.read", "audit": "needs audit.read"}
	if !reflect.DeepEqual(d.Omitted, want) {
		t.Errorf("omitted = %v, want %v", d.Omitted, want)
	}
	if d.Logs != nil || d.Health != nil || d.Audit != nil {
		t.Errorf("an omitted section has content: logs %v health %v audit %v", d.Logs, d.Health, d.Audit)
	}
	if d.AppInfo.Name != "galerie" || len(d.Deployments) != 1 || len(d.Nodes) != 1 {
		t.Errorf("app %+v, %d deployments, %d nodes", d.AppInfo, len(d.Deployments), len(d.Nodes))
	}
	if _, err := f.srv.Service().Diagnose(context.Background(), ava, "galerie", 25*time.Hour); kindOf(err) != KindInvalid {
		t.Errorf("since 25h: %v, want invalid", err)
	}
}

// A vault value in the logs and in a health probe's output is redacted
// for an agent and kept for its person.
func TestDiagnoseRedactedForAgent(t *testing.T) {
	f := deployedGalerie(t)
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	reportHealthLog(t, f, "probe saw "+sessionSecret)
	line := lineAt(time.Now().Add(-time.Minute), "using "+sessionSecret) + "\n"

	agent := diagnoseOf(t, f, asAgent(ada), line)
	b, _ := json.Marshal(agent)
	if strings.Contains(string(b), sessionSecret) {
		t.Error("the agent's diagnosis holds the vault value")
	}
	if len(agent.Logs) != 1 || len(agent.Logs[0].Lines) != 1 || !strings.Contains(agent.Logs[0].Lines[0], "using "+redact.Marker) {
		t.Errorf("agent's logs %+v", agent.Logs)
	}
	if len(agent.Health) != 1 || agent.Health[0].Probes[0].Output != "probe saw "+redact.Marker {
		t.Errorf("agent's health %+v", agent.Health)
	}

	person := diagnoseOf(t, f, ada, line)
	if len(person.Logs) != 1 || !strings.Contains(person.Logs[0].Lines[0], "using "+sessionSecret) {
		t.Errorf("person's logs %+v", person.Logs)
	}
	if len(person.Health) != 1 || person.Health[0].Probes[0].Output != "probe saw "+sessionSecret {
		t.Errorf("person's health %+v", person.Health)
	}
}

// 20 services of 32 KiB of logs each come to at most 256 KiB: the oldest
// lines go, evenly, and every service keeps its newest lines.
func TestDiagnoseCap(t *testing.T) {
	f := deployedGalerie(t)
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	var sb strings.Builder
	at := time.Now().Add(-30 * time.Minute)
	filler := strings.Repeat("x", 180)
	newest := map[string]string{}
	for i := range 170 { // 170 lines of ~210 bytes: over 32 KiB a service
		for s := range 20 {
			svc := fmt.Sprintf("svc%02d", s)
			line := at.Add(time.Duration(i)*time.Second).UTC().Format(time.RFC3339Nano) + " " + svc + fmt.Sprintf(" %04d ", i) + filler
			sb.WriteString(line + "\n")
			newest[svc] = line
		}
	}
	d := diagnoseOf(t, f, ada, sb.String())
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxDiagnosis {
		t.Errorf("the diagnosis is %d bytes, over %d", len(b), MaxDiagnosis)
	}
	if !d.Truncated {
		t.Error("truncated not set")
	}
	if len(d.Logs) != 20 {
		t.Fatalf("%d services' logs, want 20", len(d.Logs))
	}
	minN, maxN := 1<<30, 0
	for _, l := range d.Logs {
		n := 0
		for _, line := range l.Lines {
			n += len(line)
		}
		if n > MaxDiagLogBytes || len(l.Lines) > MaxDiagLogLines {
			t.Errorf("%s: %d bytes in %d lines, over the per-service cap", l.Service, n, len(l.Lines))
		}
		if len(l.Lines) == 0 || l.Lines[len(l.Lines)-1] != newest[l.Service] {
			t.Errorf("%s does not keep its newest line", l.Service)
		}
		minN, maxN = min(minN, len(l.Lines)), max(maxN, len(l.Lines))
	}
	if maxN-minN > 1 {
		t.Errorf("services keep %d to %d lines, want an even cut", minN, maxN)
	}
}

// The diagnosis carries no vault value and no ciphertext, for a person
// who may read every section.
func TestDiagnoseNoSecretValues(t *testing.T) {
	f := deployedGalerie(t)
	ada := memberActor(t, f.st, org, "ada", RoleOwner)
	d := diagnoseOf(t, f, ada, lineAt(time.Now().Add(-time.Minute), "started")+"\n")
	noSecretsIn(t, f, d)
	b, _ := json.Marshal(d)
	for _, bad := range []string{"sgv1:", "ciphertext"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("the diagnosis holds %q", bad)
		}
	}
	if d.Omitted != nil {
		t.Errorf("an owner's diagnosis omits %v", d.Omitted)
	}
}

// An app outside the member's scope is answered as an unknown app.
func TestDiagnoseOutOfScopeIsUnknown(t *testing.T) {
	f := deployedGalerie(t)
	ava := memberActor(t, f.st, org, "ava", RoleViewer)
	ava.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: "no-such-app-id"}}}
	_, err := f.srv.Service().Diagnose(context.Background(), ava, "galerie", time.Hour)
	_, unknown := f.srv.Service().Diagnose(context.Background(), ava, "nosuch", time.Hour)
	if kindOf(err) != KindNotFound || kindOf(unknown) != KindNotFound || err.Error() != strings.ReplaceAll(unknown.Error(), "nosuch", "galerie") {
		t.Errorf("out of scope %v; unknown %v", err, unknown)
	}
}

// When the logs alone cannot bring a diagnosis under the cap (one line a
// service is all that is left), the other sections are cut in turn, and
// the answer still fits; past every cut it is refused, never oversize.
func TestDiagnoseCapBeyondLogs(t *testing.T) {
	big := json.RawMessage(`{"value":"` + strings.Repeat("v", 100<<10) + `"}`)
	probe := HealthProbe{Output: strings.Repeat("p", 2<<10)}
	d := Diagnosis{App: "galerie"}
	for i := range 20 {
		d.Logs = append(d.Logs, DiagLogs{Service: fmt.Sprintf("svc%02d", i), Lines: []string{"newest " + strings.Repeat("l", 1<<10)}})
	}
	for i := range 3 {
		p := ProposalView{ID: fmt.Sprint("p", i), Diagnosis: strings.Repeat("d", 16<<10)}
		for range 10 {
			p.Actions = append(p.Actions, ProposalActionView{Method: "SetEnv", Request: big})
		}
		d.Proposals.Open = append(d.Proposals.Open, p)
	}
	for i := range 50 {
		d.Health = append(d.Health, DiagHealth{Service: fmt.Sprint("svc", i), Probes: []HealthProbe{probe, probe, probe, probe, probe}})
	}
	for range 20 {
		d.Audit = append(d.Audit, AuditEntry{Action: "app.deploy", Data: map[string]any{"x": strings.Repeat("a", 4<<10)}})
	}
	if err := capDiagnosis(&d); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(d)
	if len(b) > MaxDiagnosis || !d.Truncated {
		t.Errorf("%d bytes (cap %d), truncated %v", len(b), MaxDiagnosis, d.Truncated)
	}
	for _, p := range d.Proposals.Open {
		for _, a := range p.Actions {
			if a.Request != nil {
				t.Fatal("an open proposal kept its request bodies")
			}
		}
	}
	if len(d.Logs) != 20 {
		t.Errorf("%d services' logs kept, want 20: the logs are cut last", len(d.Logs))
	}

	// Thousands of containers: nothing left to cut, so it is refused.
	huge := Diagnosis{App: "galerie"}
	for i := range 4000 {
		huge.Containers = append(huge.Containers, DiagContainer{Service: fmt.Sprint("svc", i), Error: strings.Repeat("e", 100)})
	}
	if err := capDiagnosis(&huge); kindOf(err) != KindUnavailable {
		t.Errorf("an uncuttable diagnosis: %v, want unavailable", err)
	}
}
