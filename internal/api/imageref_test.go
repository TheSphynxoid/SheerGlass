package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// A new image reference holds an @ only before a digest: a password in front
// of the registry's name would be shown wherever the image is. An app that is
// stored with such a reference goes on as it is.
func TestImageReferenceTakesNoPassword(t *testing.T) {
	const password = "hunter2-in-the-image"
	const bad = "me:" + password + "@registry.example.net/blog:1"
	f := newFixture(t, time.Second)
	ctx := context.Background()
	with := func(image string) string { return "name: blog\nservices:\n  site:\n    image: " + image + "\n" }
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "@") || strings.Contains(err.Error(), password) {
			t.Errorf("%s: err = %v, want a refusal that doesn't quote it", what, err)
		}
	}
	run := func(image string) error {
		_, err := f.srv.Service().StartRun(ctx, adminOf(org), "blog", RunRequest{Service: "site", Image: image, Command: []string{"true"}})
		return err
	}

	for _, image := range []string{bad, bad + "@sha256:" + strings.Repeat("a", 64), "me@registry.example.net/blog", "registry.example.net/blog@latest", "blog@md5:abc"} {
		_, err := f.owner.Deploy(ctx, "blog", with(image), nil)
		refused("a spec with "+strings.ReplaceAll(image, password, "..."), err)
	}
	if _, err := allApps(f.st, org).AppIDByName(ctx, "blog"); err == nil {
		t.Error("a refused deploy made the app")
	}
	for _, image := range []string{"registry.example.net:5000/blog:1", "registry.example.net/blog:1@sha256:" + strings.Repeat("a", 64)} {
		if _, err := f.owner.Deploy(ctx, "blog", with(image), nil); err != nil {
			t.Errorf("%s: %v", image, err)
		}
		markDone(t, f, "blog")
	}
	_, err := f.owner.Deploy(ctx, "blog", with("nginx:1.27"), map[string]string{"site": bad})
	refused("an image of the request", err)
	refused("a run", run(bad))
	if s := toJSON(t, f.auditActions(t)); strings.Contains(s, password) {
		t.Error("the audit log holds the password")
	}

	// Stored before this check.
	if err := storetest.Exec(ctx, f.st, `UPDATE specs SET raw=? WHERE org_id=? AND app='blog'`, []byte(with(bad)), org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().App(ctx, adminOf(org), "blog"); err != nil {
		t.Errorf("read the stored app: %v", err)
	}
	if _, err := f.srv.Service().Redeploy(ctx, adminOf(org), "blog", RedeployRequest{}); err != nil {
		t.Errorf("redeploy the stored app: %v", err)
	}
	markDone(t, f, "blog")
	if _, err := f.owner.Deploy(ctx, "blog", with(bad)+"    env:\n      A: \"1\"\n", nil); err != nil {
		t.Errorf("deploy it with another change: %v", err)
	}
	markDone(t, f, "blog")
	if err := run(""); err != nil {
		t.Errorf("a run with its own image: %v", err)
	}
	_, err = f.owner.Deploy(ctx, "blog", with(strings.Replace(bad, "blog:1", "blog:2", 1)), nil)
	refused("another reference with a password", err)
}

// An agent's request is refused for its image before it is held: the hold's
// summary and the audit log's approval.held name the image.
func TestHeldRequestTakesNoPasswordInAnImage(t *testing.T) {
	const password = "hunter2-in-the-image"
	const bad = "me:" + password + "@registry.example.net/blog:2"
	logs := captureLog(t)
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	badSpec := strings.Replace(blogSpec, "nginx:1.27", bad, 1)
	requests := []struct{ name, path, body string }{
		{"a deploy", "/v1/apps/blog/deploy", toJSON(t, DeployRequest{Spec: badSpec})},
		{"a deploy with the image beside the spec", "/v1/apps/blog/deploy", toJSON(t, DeployRequest{Spec: blogSpec, Images: map[string]string{"site": bad}})},
		{"a new app", "/v1/apps/blog2/deploy", toJSON(t, DeployRequest{Spec: strings.Replace(badSpec, "name: blog", "name: blog2", 1)})},
		{"a run", "/v1/apps/blog/runs", toJSON(t, RunRequest{Service: "site", Image: bad, Command: []string{"true"}})},
		{"a run of no command", "/v1/apps/blog/runs", toJSON(t, RunRequest{Service: "site", Image: bad})},
	}
	check := func(when string) {
		t.Helper()
		for _, r := range requests {
			code, _, answer := h.call(t, h.agent.Token, http.MethodPost, r.path, r.body, nil)
			if code != http.StatusBadRequest || !strings.Contains(answer, "not followed by a digest") || strings.Contains(answer, password) {
				t.Errorf("%s, %s: %d %s, want 400 that says why", when, r.name, code, strings.ReplaceAll(answer, password, "<the password>"))
			}
		}
		holds, err := h.srv.Service().Approvals(ctx, Actor{Org: org, Name: "dana", Account: h.person.ID, Source: SourceUI, Access: adminOf(org).Access})
		if err != nil {
			t.Fatal(err)
		}
		if len(holds) != 0 {
			t.Errorf("%s: %d requests are held", when, len(holds))
		}
		var kept int
		if err := storetest.Read(t, h.st).QueryRowContext(ctx, `SELECT COUNT(*) FROM approval_holds WHERE instr(summary, ?) OR instr(masked_request, ?)`, password, password).Scan(&kept); err != nil || kept != 0 {
			t.Errorf("%s: %d holds keep the password, %v", when, kept, err)
		}
		if strings.Contains(toJSON(t, h.auditActions(t)), password) {
			t.Errorf("%s: the audit log has the password", when)
		}
		if strings.Contains(logs.String(), password) {
			t.Errorf("%s: the log has the password", when)
		}
	}
	check("by the rules")
	// An organisation that holds every deploy and run.
	if _, err := h.srv.Service().SaveSettings(ctx, OwnerActor(org, "test"), SettingsRequest{Values: map[string]json.RawMessage{"agents.extra_risky": json.RawMessage(`["Deploy","StartRun"]`)}}, false); err != nil {
		t.Fatal(err)
	}
	check("with extra_risky")

	// The images that may be used are held as before.
	for _, r := range requests[:4:4] {
		if code, _, answer := h.call(t, h.agent.Token, http.MethodPost, r.path, strings.ReplaceAll(r.body, "me:"+password+"@", ""), nil); code != http.StatusForbidden || !strings.Contains(answer, "approval_required") {
			t.Errorf("%s with a plain image: %d %s, want it held", r.name, code, answer)
		}
	}
}

// An image stored before the rule, with a password in it, is named without
// the password by whatever is written about it: an agent's held redeploy, the
// audit log, the reason a run or a container failed, and the notifications.
func TestStoredImagesPasswordIsNotQuoted(t *testing.T) {
	const password = "hunter2-in-the-image"
	const bad = "me:" + password + "@registry.example.net/blog:1"
	const shown = "registry.example.net/blog:1"
	logs := captureLog(t)
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	old, err := allApps(h.st, org).DeploymentsLimit(ctx, "blog", 1)
	if err != nil || len(old) != 1 {
		t.Fatal(old, err)
	}
	old[0].Images = map[string]string{"site": bad}
	if err := allApps(h.st, org).PutDeployment(ctx, old[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.owner.Deploy(ctx, "blog", blogSpec, map[string]string{"site": "nginx:1.28"}); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")

	check := func(when, action string) {
		t.Helper()
		es := h.auditActions(t)
		if !slices.ContainsFunc(es, func(e audit.Entry) bool { return e.Action == action && strings.Contains(toJSON(t, e.Data), shown) }) {
			t.Errorf("%s: no %s names the image", when, action)
		}
		for _, e := range es {
			if strings.Contains(toJSON(t, e), password) {
				t.Errorf("%s: the audit entry %s has the password", when, e.Action)
			}
		}
		if strings.Contains(logs.String(), password) {
			t.Errorf("%s: the log has the password", when)
		}
	}

	const path = "/v1/apps/blog/redeploy"
	body := toJSON(t, RedeployRequest{DeploymentID: old[0].ID})
	id := h.heldID(t, http.MethodPost, path, body)
	hold, err := h.st.Hold(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hold.Summary, password) || !strings.Contains(hold.Summary, "site image changes to "+shown) {
		t.Error("the summary has the password, or not the image")
	}
	if strings.Contains(string(hold.MaskedRequest), password) {
		t.Error("the stored request has the password")
	}
	check("held", "approval.held")
	h.approve(t, id)
	if code, _, answer := h.call(t, h.agent.Token, http.MethodPost, path, body, map[string]string{"Approval": id}); code != http.StatusOK {
		t.Fatalf("the approved redeploy: %d %s", code, strings.ReplaceAll(answer, password, "<the password>"))
	}
	check("redeployed", "deploy.start")
	if ds, err := allApps(h.st, org).DeploymentsLimit(ctx, "blog", 1); err != nil || ds[0].Images["site"] != bad {
		t.Errorf("the deployment's own image changed, %v", err)
	}

	markDone(t, h.fixture, "blog")
	run, err := h.srv.Service().StartRun(ctx, adminOf(org), "blog", RunRequest{Service: "site", Command: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	check("run", "run.started")
	if err := h.node.FinishRun(ctx, h.nodeID, run.ID, RunFinish{State: "failed", Error: "pull image " + bad + ": invalid reference format"}); err != nil {
		t.Fatal(err)
	}
	check("run failed", "run.finished")
	if got := (subject{image: bad}).imageName(); got != "the image "+shown {
		t.Error("a reason has the password")
	}
}

func TestShownImage(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	for in, want := range map[string]string{
		"":                                     "",
		"nginx:1.27":                           "nginx:1.27",
		"r.example.net/blog:1" + digest:        "r.example.net/blog:1" + digest,
		"me:pw@r.example.net/blog:1":           "r.example.net/blog:1",
		"me:p@w@r.example.net/blog:1" + digest: "r.example.net/blog:1" + digest,
		"me@r.example.net/blog":                "r.example.net/blog",
	} {
		if got := shownImage(in); got != want {
			t.Errorf("shownImage(%q) = %q, want %q", in, got, want)
		}
	}
}
