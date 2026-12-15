package api

import (
	"context"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"net/http"
	"strings"
	"testing"
	"time"
)

const filesSpec = `name: files
services:
  site:
    image: nginx:1.27
    mounts:
      /data: media
      /tmp/scratch: scratch
resources:
  media:
    volume:
      size: 10GB
  scratch:
    volume: {}
`

func reportVolumes(t *testing.T, f *fixture, gen int64, vols ...VolumeUsage) {
	t.Helper()
	if err := f.node.Report(context.Background(), f.nodeID, Report{Generation: gen,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "files", "site"), State: "running"}}, Volumes: vols}); err != nil {
		t.Fatal(err)
	}
}

func appVolumes(t *testing.T, f *fixture, app string) map[string]VolumeStatus {
	t.Helper()
	st, err := f.owner.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]VolumeStatus{}
	for _, a := range st.Apps {
		if a.Name == app {
			for _, v := range a.Volumes {
				out[v.Name] = v
			}
		}
	}
	return out
}

func TestVolumeCapRefusesDeployWhenFull(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "files", filesSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}

	// 90% of the cap: a warning in status; deploys still go through. The
	// uncapped volume grows without limit.
	reportVolumes(t, f, a.Generation,
		VolumeUsage{Name: objName(t, f.st, org, "files", "media"), UsedBytes: 9_000_000_000, CapBytes: 10_000_000_000},
		VolumeUsage{Name: objName(t, f.st, org, "files", "scratch"), UsedBytes: 1 << 40})
	vs := appVolumes(t, f, "files")
	if v := vs[objName(t, f.st, org, "files", "media")]; v.Level != "warn" || v.UsedBytes != 9_000_000_000 || v.CapBytes != 10_000_000_000 {
		t.Errorf("media = %+v", v)
	}
	if v := vs[objName(t, f.st, org, "files", "scratch")]; v.Level != "ok" || v.CapBytes != 0 {
		t.Errorf("scratch = %+v", v)
	}
	if _, err := f.owner.Deploy(ctx, "files", strings.Replace(filesSpec, "1.27", "1.28", 1), nil); err != nil {
		t.Fatalf("deploy at 90%%: %v", err)
	}
	b, err := f.node.Assignment(ctx, f.nodeID, a.Generation)
	if err != nil {
		t.Fatal(err)
	}

	// Full: status says so and a new deploy is refused, naming the volume,
	// its use and its cap; the assignment is unchanged.
	reportVolumes(t, f, b.Generation,
		VolumeUsage{Name: objName(t, f.st, org, "files", "media"), UsedBytes: 10_000_000_000, CapBytes: 10_000_000_000})
	if v := appVolumes(t, f, "files")[objName(t, f.st, org, "files", "media")]; v.Level != "full" {
		t.Errorf("media = %+v", v)
	}
	if _, ok := appVolumes(t, f, "files")[objName(t, f.st, org, "files", "scratch")]; ok {
		t.Error("a report without scratch still shows it: usage is not replaced per report")
	}
	// A full volume the node is not assigned is ignored: it cannot block
	// another app's deploy.
	reportVolumes(t, f, b.Generation,
		VolumeUsage{Name: objName(t, f.st, org, "files", "media"), UsedBytes: 10_000_000_000, CapBytes: 10_000_000_000},
		VolumeUsage{Name: objName(t, f.st, org, "blog", "files"), UsedBytes: 5, CapBytes: 1})
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM volume_usage WHERE name='sg-blog-files'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("unassigned volume stored: %d rows, %v", n, err)
	}
	_, err = f.owner.Deploy(ctx, "files", strings.Replace(filesSpec, "1.27", "1.29", 1), nil)
	wantStatus(t, err, http.StatusBadRequest)
	for _, want := range []string{objName(t, f.st, org, "files", "media"), "10.0 GB"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	e, ok := findEntry(f.auditActions(t), "deploy.failed")
	if !ok || e.Target != "files" || !strings.Contains(e.Data["error"].(string), objName(t, f.st, org, "files", "media")) {
		t.Errorf("deploy.failed = %+v (found %v)", e, ok)
	}
	if c, err := f.node.Assignment(ctx, f.nodeID, 0); err != nil || c.Generation != b.Generation {
		t.Errorf("refused deploy changed the assignment: %v, %v", c, err)
	}

	// Other apps still deploy, even one claiming the unassigned volume.
	blogFiles := blogSpec + `    mounts:
      /srv: files
resources:
  files:
    volume:
      size: 1B
`
	if _, err := f.owner.Deploy(ctx, "blog", blogFiles, nil); err != nil {
		t.Errorf("other app refused: %v", err)
	}
	// Raising the cap in the spec is how the owner gets out.
	if _, err := f.owner.Deploy(ctx, "files", strings.Replace(filesSpec, "10GB", "20GB", 1), nil); err != nil {
		t.Errorf("deploy raising the cap: %v", err)
	}
}

// A volume's usage is its own organisation's though a container and a
// network of other apps, one of another organisation, have its name: the
// usage is kept and its cap holds.
func TestVolumeUsageWithANameClash(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "files", volumeApp("files", "media"), nil); err != nil {
		t.Fatal(err)
	}
	vol := objName(t, f.st, org, "files", "media")
	if err := allApps(f.st, acme.ID).RecordObjects(ctx, "shop", []store.Object{{Kind: "container", Ref: "clash", Name: vol}}); err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, org).RecordObjects(ctx, "shop", []store.Object{{Kind: "network", Ref: "clash", Name: vol}}); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	reportVolumes(t, f, a.Generation, VolumeUsage{Name: vol, UsedBytes: 1_000_000_000, CapBytes: 1_000_000_000})
	rows, err := store.Unscoped(f.st, "test: whose usage it is").QueryContext(ctx, `SELECT org_id FROM volume_usage WHERE name=?`, vol)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var orgs []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			t.Fatal(err)
		}
		orgs = append(orgs, o)
	}
	if len(orgs) != 1 || orgs[0] != org {
		t.Errorf("the usage is of %v, want %s alone", orgs, org)
	}
	if v := appVolumes(t, f, "files")[vol]; v.Level != "full" {
		t.Errorf("the volume = %+v, want full", v)
	}
	if _, err := f.owner.Deploy(ctx, "files", strings.Replace(volumeApp("files", "media"), "1.27", "1.28", 1), nil); err == nil || !strings.Contains(err.Error(), "is full") {
		t.Errorf("a deploy with the volume full: %v", err)
	}
}
