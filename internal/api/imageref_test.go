package api

import (
	"context"
	"strings"
	"testing"
	"time"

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
