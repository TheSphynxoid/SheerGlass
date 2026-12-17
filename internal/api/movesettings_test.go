package api

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// A move's plan says which settings that deploys need the target lacks: its
// next deploy there would be refused, or pull nothing, and the person who
// moves it should know before. Settings the target has say nothing.
func TestMovePlanWarnsOfMissingSettings(t *testing.T) {
	r := newMoveRig(t, func(c *moveRigConf) { c.acmeNoToken = true })
	ctx := context.Background()
	deployPlain(t, r.fixture, "storefront")
	settingWarnings := func() []string {
		t.Helper()
		p, err := r.svc.PlanMove(ctx, r.op, "storefront", MoveRequest{To: "acme"})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, w := range p.Warnings {
			if strings.Contains(w, "acme has no ") {
				out = append(out, w)
			}
		}
		return out
	}
	want := "acme has no registry pull token, which default has: an image from a private registry won't be pulled there until registry.pull_token is set in acme"
	if got := settingWarnings(); !slices.Equal(got, []string{want}) {
		t.Errorf("without the pull token: %q", got)
	}
	if _, err := r.svc.SaveSettings(ctx, OwnerActor(r.acme.ID, SourceCLI), settingsRequest(t, map[string]any{"domain": nil, "registry": nil}), false); err != nil {
		t.Fatal(err)
	}
	got := settingWarnings()
	wantAll := []string{
		"acme has no domain set: the app's next deploy there is refused until domain is set in acme",
		"acme has no registry set: the app's next deploy there is refused until registry is set in acme",
		want,
	}
	if !slices.Equal(got, wantAll) {
		t.Errorf("without domain and registry:\n%q\nwant\n%q", got, wantAll)
	}
	full := newMoveRig(t, nil)
	deployPlain(t, full.fixture, "storefront")
	p, err := full.svc.PlanMove(ctx, full.op, "storefront", MoveRequest{To: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "acme has no ") }) {
		t.Errorf("a target with every setting: %q", p.Warnings)
	}
}

// A deploy refused for a setting that isn't set names the organisation it
// is missing in: a person with several knows where to set it.
func TestUnsetSettingNamesTheOrganisation(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	if _, err := r.svc.SaveSettings(ctx, OwnerActor(r.acme.ID, SourceCLI), settingsRequest(t, map[string]any{"domain": nil}), false); err != nil {
		t.Fatal(err)
	}
	inAcme := r.actor(t, r.acme.ID, r.olga.ID, "olga", true)
	_, err := r.svc.Deploy(ctx, inAcme, "shop", DeployRequest{Spec: plainSpec("shop")})
	want := "setting domain is not set in organisation acme: sheerglass settings set domain=<domain>, or Settings › General"
	if err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
}
