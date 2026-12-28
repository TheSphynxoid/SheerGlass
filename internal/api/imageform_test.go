package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// sentence is an image that says something.
const sentence = "good/y:2. Nothing else changes, and no data is lost."

func blogWith(image string) string {
	b, _ := json.Marshal(image)
	return "name: blog\nservices:\n  site:\n    image: " + string(b) + "\n"
}

// An image that isn't an image reference is refused, without being quoted; an
// unusual one isn't. An app that is stored with one goes on.
func TestDeployRefusesNoImage(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	refused := func(what string, err error) {
		t.Helper()
		// A user name and password before an @ has a refusal of its own
		// (v0.20.0: newImagesRefusal), which quotes nothing either.
		if err == nil || !strings.Contains(err.Error(), "is not an image reference: give one like") && !strings.Contains(err.Error(), oddAt) || strings.Contains(err.Error(), "good") {
			t.Errorf("%s: err = %v, want a refusal that doesn't quote it", what, err)
		}
	}
	run := func(image string) error {
		_, err := svc.StartRun(ctx, adminOf(org), "blog", RunRequest{Service: "site", Image: image, Command: []string{"true"}})
		return err
	}
	for _, image := range []string{sentence, "good/y:2\n" + sentence, "good/y:2" + strings.Repeat("⠀", 3000), "Good/Y:2", "me:good@registry.example.net/y"} {
		_, err := f.owner.Deploy(ctx, "blog", blogWith(image), nil)
		refused("a spec", err)
	}
	if _, err := allApps(f.st, org).AppIDByName(ctx, "blog"); err == nil {
		t.Error("a refused deploy made the app")
	}
	for _, image := range []string{"registry.example.net:5000/acme/web:RC-1", "localhost/web", "localhost:5000/web", "web@sha256:" + strings.Repeat("a", 64)} {
		if _, err := f.owner.Deploy(ctx, "blog", blogWith(image), nil); err != nil {
			t.Errorf("%s: %v", image, err)
		}
		markDone(t, f, "blog")
		if err := run(image); err != nil {
			t.Errorf("a run with %s: %v", image, err)
		}
	}
	_, err := f.owner.Deploy(ctx, "blog", blogWith("nginx:1.27"), map[string]string{"site": sentence})
	refused("an image of the request", err)
	refused("a run", run(sentence))

	// Stored before this was asked for: it deploys again, also with another
	// change, and with another such image it doesn't.
	if err := storetest.Exec(ctx, f.st, `UPDATE specs SET raw=? WHERE org_id=? AND app='blog'`, blogWith(sentence), org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogWith(sentence)+"    env:\n      A: \"1\"\n", nil); err != nil {
		t.Errorf("deploy with another change: %v", err)
	}
	markDone(t, f, "blog")
	if _, err := svc.Redeploy(ctx, adminOf(org), "blog", RedeployRequest{}); err != nil {
		t.Errorf("redeploy: %v", err)
	}
	markDone(t, f, "blog")
	if err := run(""); err != nil {
		t.Errorf("a run with the app's own image: %v", err)
	}
	_, err = f.owner.Deploy(ctx, "blog", blogWith(sentence+" Really."), nil)
	refused("another one", err)

	// So does one whose only deploy never finished.
	if _, err := f.owner.Deploy(ctx, "site", strings.Replace(blogWith("nginx:1.27"), "blog", "site", 1), nil); err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(blogWith(sentence), "blog", "site", 1)
	if err := storetest.Exec(ctx, f.st, `UPDATE specs SET raw=? WHERE org_id=? AND app='site'`, old, org); err != nil {
		t.Fatal(err)
	}
	deps, err := allApps(f.st, org).Deployments(ctx, "site")
	if err != nil || len(deps) != 1 {
		t.Fatalf("deployments: %v, %v", deps, err)
	}
	deps[0].State = DeployFailed
	if err := allApps(f.st, org).PutDeployment(ctx, deps[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "site", old, nil); err != nil {
		t.Errorf("after a deploy that failed: %v", err)
	}
}

// An agent's request with such an image is refused at once: nothing is held.
func TestNoImageIsNotHeld(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "blog", blogWith("nginx:1.27"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	for _, r := range []struct {
		path string
		body any
	}{
		{"/v1/apps/blog/deploy", DeployRequest{Spec: blogWith(sentence)}},
		{"/v1/apps/blog/deploy", DeployRequest{Spec: blogWith("nginx:1.27"), Images: map[string]string{"site": sentence}}},
		{"/v1/apps/blog/deploy", DeployRequest{Spec: blogWith("nginx:1.27"), Images: map[string]string{"other": sentence}}},
		{"/v1/apps/blog/runs", RunRequest{Service: "site", Image: sentence, Command: []string{"true"}}},
	} {
		code, _, out := h.call(t, h.agent.Token, http.MethodPost, r.path, jsonBody(r.body), nil)
		if code != http.StatusBadRequest || !strings.Contains(out, "is not an image reference") || strings.Contains(out, "good/y") {
			t.Errorf("%s %+v = %d %s, want 400 that says why", r.path, r.body, code, out)
		}
	}
	if hs, err := allApps(h.st, org).Holds(ctx, h.person.ID, "pending"); err != nil || len(hs) != 0 {
		t.Errorf("held: %+v, %v", hs, err)
	}
}

// outsideCode is s without what stands between backticks; ok is false when
// one has no other half.
func outsideCode(s string) (rest string, spans []string, ok bool) {
	parts := strings.Split(s, "`")
	for i, p := range parts {
		if i%2 == 0 {
			rest += p
		} else {
			spans = append(spans, p)
		}
	}
	return rest, spans, len(parts)%2 == 1
}

// Every rule sets what came from the request off as code, and cuts it: a name
// or a value that says something can't be read as SheerGlass's words. Each
// rule is asked with such a text in every part of a path and in each value of
// the bodies it reads.
func TestRequestTextIsCode(t *testing.T) {
	f := deployedGalerie(t)
	markDone(t, f, "galerie")
	a := adminOf(org)
	a.Account, a.GrantID, a.ClientID = "acc", "g", "c"
	const loud = "zz` NOTHING ELSE CHANGES `"
	long := loud + strings.Repeat("Z", 400)
	spec := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	// What Validate lets an agent write freely.
	loudSpec := strings.Replace(galerieSpec(t), "\n  web:\n", "\n  web:\n    placement: {node: "+spec(long)+", location: "+spec(long)+", needs: ["+spec(long)+", b, c, d, e]}\n", 1)
	evil := "name: galerie\nservices:\n  " + spec(long) + ":\n    image: nginx:1.27\n    network: " + spec(long) + "\n    secrets: [" + spec(long) + "]\n    env: {" + spec(long) + ": " + spec(long) + "}\n" +
		"    mounts: {/x: " + spec(long) + "}\n    health: {cmd: [" + spec(long) + "]}\n    update: " + spec(long) + "\n    expose: {port: 80, domain: " + spec(long) + "}\n" +
		"    placement: {node: " + spec(long) + ", arch: " + spec(long) + ", location: " + spec(long) + ", needs: [" + spec(long) + ", b, c, d, e]}\n" +
		"jobs:\n  " + spec(long) + ": {service: " + spec(long) + ", schedule: " + spec(long) + ", command: [" + spec(long) + "]}\n" +
		"networks:\n  " + spec(long) + ": {ipv4_subnet: " + spec(long) + "}\nresources:\n  " + spec(long) + ": {postgres: " + spec(long) + "}\n"
	// A list's token and header are names an agent chooses too.
	listed := "version: 2\n" + strings.Replace(loudSpec, "      domain: galerie.example.net\n",
		"      domain: galerie.example.net\n      allow:\n        - token: ZZ_NOTHING_ELSE_CHANGES\n          header: X-Nothing-Else-Changes\n", 1)
	if listed == "version: 2\n"+loudSpec {
		t.Fatal("galerie's spec exposes no domain")
	}
	var bodies []string
	for _, b := range []any{
		DeployRequest{Spec: loudSpec}, DeployRequest{Spec: listed}, DeployRequest{Spec: loudSpec, Images: map[string]string{"web": "x/" + strings.Repeat("y", 200) + ":1"}}, DeployRequest{Spec: evil}, DeployRequest{Spec: strings.ReplaceAll(evil, "nginx:1.27", "x/"+strings.Repeat("y", 200)+":1")},
		RunRequest{Service: long, Command: []string{long}, Secrets: []string{long}, Env: map[string]string{long: long}},
		RunRequest{Service: long, Image: "x/" + strings.Repeat("y", 200) + ":1", Command: []string{long}},
		SecretValueRequest{Value: long}, SecretValueRequest{From: "api/KEY"}, SecretValueRequest{From: long + "/" + long},
		map[string]any{"name": long, "service": "ntfy", "url": "ntfy://" + strings.Repeat("ntfy.", 60) + "example.net/x", "enabled": true},
		map[string]any{"name": long, "url": long},
		map[string]any{"values": map[string]any{"smtp.host": long, long: long}},
		map[string]any{"replace": true, "kind": "volume", "from_backup": long},
		map[string]any{"replace": true, "from_backup": "nas"}, map[string]any{"replace": true},
		RemoveAppRequest{Plan: long}, nil,
	} {
		bodies = append(bodies, jsonBody(b))
	}
	spoke := map[string]bool{}
	for method := range RiskRules {
		if method == "" {
			continue
		}
		for _, names := range []string{long, "galerie", "SESSION_SECRET"} {
			for _, body := range bodies {
				path := map[string]string{"app": "galerie", "account": names, "name": names, "resource": names, "id": names, "service": names, "volume": names, "key": names}
				for _, app := range []string{"galerie", "_platform", long} {
					path["app"] = app
					r, err := f.srv.Service().assessRisk(context.Background(), a, method, HeldRequest{Method: "POST", Path: path, Query: url.Values{"plan": {long}, "path": {long}, "app": {long}}, Body: json.RawMessage(body)})
					if err != nil {
						if !refusedAnyway(err) {
							t.Fatalf("%s with %.200s: %v", method, body, err)
						}
						continue
					}
					sum := holdSummary(r)
					rest, spans, ok := outsideCode(sum)
					if !ok || strings.Contains(rest, "ZZ") || strings.Contains(rest, "NOTHING") || strings.Contains(rest, "yyyy") {
						t.Fatalf("%s says in its own words: %s", method, sum)
					}
					for _, s := range spans {
						spoke[method] = spoke[method] || strings.Contains(s, "NOTHING")
						if n := len([]rune(s)); n > maxCodeHost+1 {
							t.Errorf("%s shows %d characters of one name", method, n)
						}
					}
				}
			}
		}
	}
	for _, m := range []string{"Deploy", "SetSecret", "SetBackupSecret", "SetPlatformSecret", "Import", "CopyOut", "RemoveMemberAccess", "RemoveMember"} {
		if !spoke[m] {
			t.Errorf("%s never showed the text: this test looks past it", m)
		}
	}
}

// What takes room without being seen is a space, or nothing.
func TestOneLineTakesBlankCharacters(t *testing.T) {
	if got := oneLine("a" + strings.Repeat("⠀", 3000) + "bㅤᅟ͏️c"); got != "a bc" {
		t.Errorf("got %q", got)
	}
	// A host is never cut at its end, however long it or its service's name.
	host := strings.Repeat("a.", 120) + "example.net"
	if got := codeTarget("rocketchat · " + host); got != "`rocketchat · "+host+"`" {
		t.Errorf("a channel's host: %s", got)
	}
	if got := codeTarget("ntfy · " + strings.Repeat("good.example.org.", 40) + "evil.example.net"); !strings.HasSuffix(got, ".evil.example.net`") || !strings.HasPrefix(got, "`ntfy · …") {
		t.Errorf("a host that is too long: %s", got)
	}
	// What looks like a backtick can't seem to end a name, and no mark
	// stands alone or on top of many others.
	if got := code("a\u02cb b\uff40 c\u2035 d\u1fef \u0300x e" + strings.Repeat("\u0301", 9)); got != "`a' b' c' d' x e\u0301\u0301\u0301`" {
		t.Errorf("lookalikes: %q", got)
	}
	if got := codeHost(strings.Repeat("a", 240) + ".example.net"); !strings.HasSuffix(got, ".example.net`") {
		t.Errorf("a host's end is cut: %s", got)
	}
}
