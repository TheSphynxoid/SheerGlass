package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// A node's report of what it pulled is recorded per deployment and shown;
// a tag that comes back as another image than at the app's last deployment
// does not stop the deploy, but says so in its warnings and in the audit
// log; an image with sheerglass.* labels is told of.
func TestImageDigestsRecordedAndCompared(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	site := objName(t, f.st, org, "blog", "site")
	d1, d2 := "sha256:"+strings.Repeat("a1", 32), "sha256:"+strings.Repeat("b2", 32)
	report := func(images ...ImageReport) {
		t.Helper()
		a, err := f.node.Assignment(ctx, f.nodeID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, Images: images,
			Containers: []ContainerState{{Name: site, State: StateRunning}}}); err != nil {
			t.Fatal(err)
		}
	}
	deployBlog(t, f)
	site = objName(t, f.st, org, "blog", "site")
	report(ImageReport{Container: site, Digest: d1})
	report(ImageReport{Container: site, Digest: d2}) // a later report changes nothing recorded
	first := latest(t, f, "blog")
	if got := first.Digests["site"]; got != "nginx:1.27@"+d1 {
		t.Errorf("recorded %q, want nginx:1.27@%s", got, d1)
	}
	if len(first.Warnings) != 0 {
		t.Errorf("warnings %q", first.Warnings)
	}
	rows, err := f.owner.PS(ctx, PSFilter{App: "blog"})
	if err != nil || len(rows) != 1 || rows[0].Digest != d1 {
		t.Errorf("ps = %+v, %v, want digest %s", rows, err, d1)
	}

	// The same tag, deployed again, comes back as another image.
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec+"    env:\n      X: \"2\"\n", nil); err != nil {
		t.Fatal(err)
	}
	report(ImageReport{Container: site, Digest: d2, Labelled: true})
	second := latest(t, f, "blog")
	if second.ID == first.ID || second.Digests["site"] != "nginx:1.27@"+d2 {
		t.Fatalf("second deployment %+v", second)
	}
	joined := strings.Join(second.Warnings, "\n")
	for _, want := range []string{"is not the one the app's last deployment had", "sha256:a1a1a1a1a1a1", "sha256:b2b2b2b2b2b2",
		"carries sheerglass.* labels"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings %q lack %q", second.Warnings, want)
		}
	}
	e, ok := findEntry(f.auditActions(t), "deploy.image_changed")
	if !ok || e.Data["was"] != d1 || e.Data["now"] != d2 || e.Data["service"] != "site" {
		t.Errorf("deploy.image_changed = %+v (found %v)", e, ok)
	}
	if n := slices.IndexFunc(second.Warnings, func(w string) bool { return strings.Contains(w, d2) }); n >= 0 {
		t.Errorf("a warning has the whole digest: %q", second.Warnings[n])
	}
}

// A node's notes on a deployment's images that come before the deploy keeps
// its own warnings (Cloudflare was slow) are kept beside them.
func TestDeployKeepsTheNodesImageNotes(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	note := "The image of site carries sheerglass.* labels of its own."
	deployWarningsHook = func(dep string) {
		if err := allApps(f.st, org).AddDeploymentWarnings(ctx, dep, []string{note}); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { deployWarningsHook = nil })
	res, err := f.owner.DeployResult(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected a deploy warning (cloudflare unconfigured)")
	}
	d, err := f.owner.Deployment(ctx, res.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(d.Warnings, note) || !slices.Contains(d.Warnings, res.Warnings[0]) {
		t.Errorf("warnings %q, want the node's note and the deploy's", d.Warnings)
	}
}
