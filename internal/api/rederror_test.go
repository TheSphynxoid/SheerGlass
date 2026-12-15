package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// wholeDB is every byte of f's database, as a snapshot of it holds them:
// every stored row and audit entry.
func wholeDB(t *testing.T, f *fixture) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "snapshot.db")
	if err := f.st.Backup(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// spoilSecret makes the stored secret name of org's app unreadable.
func spoilSecret(t *testing.T, f *fixture, org, app, name string) {
	t.Helper()
	res, err := store.Unscoped(f.st, "test: a secret that cannot be opened").ExecContext(context.Background(),
		`UPDATE secrets SET ciphertext=x'00' WHERE org_id=? AND app=? AND name=?`, org, app, name)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("%d secrets spoilt, want 1", n)
	}
}

// reportBlogFailed has the node report blog's container failed and a
// failed apply, both quoting deploySecret.
func reportBlogFailed(t *testing.T, f *fixture) {
	t.Helper()
	ctx := context.Background()
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	why := "start failed: bad token " + deploySecret
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "exited", Error: why}},
		Events:     []Event{{At: time.Now(), Kind: "apply.failed", Message: "generation 1: " + why}}}); err != nil {
		t.Fatal(err)
	}
}

// blogAnswers is what the API says of blog's failed deployment: its
// deployments, the status and ps.
func blogAnswers(t *testing.T, f *fixture, dep string) string {
	t.Helper()
	ctx := context.Background()
	var b strings.Builder
	add := func(v any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(toJSON(t, v) + "\n")
	}
	one, err := f.owner.Deployment(ctx, dep)
	add(one, err)
	ds, err := f.owner.Deployments(ctx, "blog", 0)
	add(ds, err)
	st, err := f.owner.Status(ctx)
	add(st, err)
	ps, err := f.owner.PS(ctx, PSFilter{})
	add(ps, err)
	cs, err := f.srv.Service().ReportedContainers(ctx, OwnerActor(org, SourceCLI))
	add(cs, err)
	if len(cs) != 1 {
		t.Errorf("%d reported containers, want 1", len(cs))
	}
	return b.String()
}

// deployBlog stores deploySecret as blog's TOKEN and deploys blog.
func deployBlog(t *testing.T, f *fixture) string {
	t.Helper()
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "blog", "TOKEN", deploySecret, "owner"); err != nil {
		t.Fatal(err)
	}
	dep, err := f.owner.Deploy(ctx, "blog", blogSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	return dep
}

// A deployment that fails with an error quoting a secret leaves the value
// nowhere: not in the audit log, the stored deployment, the node's report
// and events, the API's answers or the server's log.
func TestDeployErrorRedactedAtTheSource(t *testing.T) {
	f := newFixture(t, time.Second)
	logs := captureLog(t)
	dep := deployBlog(t, f)
	reportBlogFailed(t, f)

	const want = "start failed: bad token [redacted]"
	if d := latest(t, f, "blog"); d.State != DeployFailed || !strings.HasSuffix(d.Error, want) {
		t.Errorf("deployment = %+v", d)
	}
	if e, ok := findEntry(f.auditActions(t), "deploy.failed"); !ok || !strings.HasSuffix(e.Data["error"].(string), want) {
		t.Errorf("deploy.failed = %+v (found %v)", e, ok)
	}
	if e, ok := findEntry(f.platformActions(t), "node.event"); !ok || e.Data["message"] != "generation 1: "+want {
		t.Errorf("node.event = %+v (found %v)", e, ok)
	}
	for what, text := range map[string]string{"the database": wholeDB(t, f), "an API answer": blogAnswers(t, f, dep),
		"the log": logs.String()} {
		if strings.Contains(text, deploySecret) {
			t.Errorf("%s carries the secret", what)
		}
	}
}

// When the app's secrets cannot be read, nobody can tell whether an error
// quotes one: what is stored, audited, shown and sent says so, and none of
// the error.
func TestErrorWithheldWhenTheVaultCannotBeRead(t *testing.T) {
	f := newFixture(t, time.Second)
	logs := captureLog(t)
	dep := deployBlog(t, f)
	spoilSecret(t, f, org, "blog", "TOKEN")
	reportBlogFailed(t, f)

	if d := latest(t, f, "blog"); d.State != DeployFailed || !strings.HasSuffix(d.Error, errTextWithheld) {
		t.Errorf("deployment = %+v", d)
	}
	if e, ok := findEntry(f.auditActions(t), "deploy.failed"); !ok || !strings.HasSuffix(e.Data["error"].(string), errTextWithheld) {
		t.Errorf("deploy.failed = %+v (found %v)", e, ok)
	}
	if e, ok := findEntry(f.platformActions(t), "node.event"); !ok || e.Data["message"] != errTextWithheld || e.Data["kind"] != "apply.failed" {
		t.Errorf("node.event = %+v (found %v)", e, ok)
	}
	if es := ofKind(outbox(t, f, org, false), "deploy.failed"); len(es) != 1 || !strings.HasSuffix(es[0].Body, errTextWithheld) {
		t.Errorf("deploy.failed events = %+v", es)
	}
	for what, text := range map[string]string{"the database": wholeDB(t, f), "an API answer": blogAnswers(t, f, dep),
		"the log": logs.String()} {
		for _, s := range []string{deploySecret, "bad token"} {
			if strings.Contains(text, s) {
				t.Errorf("%s carries %q", what, s)
			}
		}
	}
}

// The errors of a backup, a run, an import and a cleanup are redacted
// before they are cut and stored: a secret across the cut leaves no prefix
// of itself. With the secret unreadable, none of the error is kept.
func TestWorkErrorsRedactedAtTheSource(t *testing.T) {
	ctx := context.Background()
	const runID = "rn-00000000000000f1"
	for _, c := range []struct {
		name   string
		report func(t *testing.T, f *fixture) error
	}{
		{"backup", func(t *testing.T, f *fixture) error {
			return f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
				Kind: backup.KindBackup, Error: straddling(), At: time.Now()})
		}},
		{"run", func(t *testing.T, f *fixture) error {
			scheduledRun(t, f, runID)
			return f.node.FinishRun(ctx, f.nodeID, runID, RunFinish{State: store.RunFailed, Error: straddling()})
		}},
		{"import", func(t *testing.T, f *fixture) error {
			id, err := f.owner.Import(ctx, "galerie", "media", ImportRequest{Kind: backup.ImportVolume, FromPath: "/data/galerie"})
			if err != nil {
				return err
			}
			return f.node.ReportImport(ctx, f.nodeID, ImportResult{RequestID: id, App: "galerie", Resource: "media",
				Kind: backup.ImportVolume, Error: straddling(), At: time.Now()})
		}},
		{"cleanup", func(t *testing.T, f *fixture) error {
			return f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-1", Error: straddling()})
		}},
	} {
		for _, readable := range []bool{true, false} {
			name := c.name
			if !readable {
				name += ", vault unreadable"
			}
			t.Run(name, func(t *testing.T) {
				f := newBackupFixture(t, b2Conf)
				if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
					t.Fatal(err)
				}
				if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "STRADDLE", straddle, "owner"); err != nil {
					t.Fatal(err)
				}
				want, gone := "x[redacted]", straddle[:4]
				if !readable {
					spoilSecret(t, f, org, "galerie", "STRADDLE")
					want, gone = errTextWithheld, "xxxxxxxxxx"
				}
				if err := c.report(t, f); err != nil {
					t.Fatal(err)
				}
				db := wholeDB(t, f)
				if !strings.Contains(db, want) {
					t.Errorf("the database does not hold %q", want)
				}
				if strings.Contains(db, gone) {
					t.Errorf("the database holds %q", gone)
				}
			})
		}
	}
}

// On a node two organisations share, a container's error is redacted of
// its own app's values alone, so it tells neither organisation what the
// other's secrets are; an event, and the error of a container of no app,
// may quote anyone's and lose every value.
func TestReportRedactedByOwner(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	const mine, theirs = "d3fault-shop-s3cret", "acm3-shop-s3cret"
	for o, v := range map[string]string{org: mine, acme.ID: theirs} {
		if err := f.vault.Set(ctx, allApps(f.st, o), "shop", "TOKEN", v, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	text := "failed: " + mine + " " + theirs + " " + defaultNASPassword
	ours, acmes := objName(t, f.st, org, "shop", "web"), objName(t, f.st, acme.ID, "shop", "web")
	if err := f.node.Report(ctx, f.nodeID, Report{
		Containers: []ContainerState{{Name: ours, State: "exited", Error: text}, {Name: acmes, State: "exited", Error: text},
			{Name: ingress.CaddyName, State: "exited", Error: text}},
		Events: []Event{{At: time.Now(), Kind: "runtime.error", Message: text}}}); err != nil {
		t.Fatal(err)
	}
	reps, err := f.st.NodeReports(ctx, org)
	if err != nil || len(reps) != 1 {
		t.Fatalf("reports = %+v, %v", reps, err)
	}
	for _, want := range []string{
		"failed: [redacted] " + theirs + " [redacted]",                                                    // the default organisation's shop
		"failed: " + mine + " [redacted] " + defaultNASPassword,                                           // acme's shop
		`"` + ingress.CaddyName + `","state":"exited","error":"failed: [redacted] [redacted] [redacted]"`, // the ingress
		`"message":"failed: [redacted] [redacted] [redacted]"`,
	} {
		if !strings.Contains(reps[0].Body, want) {
			t.Errorf("the report does not hold %q:\n%s", want, reps[0].Body)
		}
	}
	if e, ok := findEntry(f.platformActions(t), "node.event"); !ok || e.Data["message"] != "failed: [redacted] [redacted] [redacted]" {
		t.Errorf("node.event = %+v (found %v)", e, ok)
	}
}
