package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// secretsSpec is an app whose services web (exposed on host, mounting vols
// volumes) and worker each list the secrets S0..S<n-1>, with a postgres
// resource when db.
func secretsSpec(name, host string, n, vols int, db bool) string {
	var secrets []string
	for i := range n {
		secrets = append(secrets, fmt.Sprintf("S%d", i))
	}
	list := "[" + strings.Join(secrets, ", ") + "]"
	var b strings.Builder
	fmt.Fprintf(&b, "name: %s\nservices:\n  web:\n    image: nginx:1.27\n    secrets: %s\n", name, list)
	if vols > 0 {
		b.WriteString("    mounts:\n")
		for i := range vols {
			fmt.Fprintf(&b, "      /d%d: v%d\n", i, i)
		}
	}
	if host != "" {
		fmt.Fprintf(&b, "    expose:\n      port: 8080\n      domain: %s\n", host)
	}
	fmt.Fprintf(&b, "  worker:\n    image: nginx:1.27\n    secrets: %s\n", list)
	if vols > 0 || db {
		b.WriteString("resources:\n")
	}
	for i := range vols {
		fmt.Fprintf(&b, "  v%d:\n    volume:\n      owner: \"1000:1000\"\n", i)
	}
	if db {
		b.WriteString("  db:\n    postgres: \"17\"\n")
	}
	return b.String()
}

// setSecretsOf sets S0..S<n-1> of app in orgID, one byte each.
func setSecretsOf(t *testing.T, f *fixture, orgID, app string, n int) {
	t.Helper()
	for i := range n {
		if err := f.vault.Set(context.Background(), allApps(f.st, orgID), app, fmt.Sprintf("S%d", i), "x", "owner"); err != nil {
			t.Fatal(err)
		}
	}
}

// sealedPart is what orgID's apps take of a, a node's stored (sealed)
// assignment, in bytes of its JSON: their containers, networks, volumes and
// backup jobs.
func sealedPart(t *testing.T, a *model.Assignment, orgID string) int {
	t.Helper()
	n := 0
	add := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		n += len(b)
	}
	mounted := map[string]bool{}
	for _, c := range a.Containers {
		if c.Labels[resolve.LabelOrg] == orgID && c.Labels[resolve.LabelApp] != resolve.PlatformApp {
			add(c)
			for _, m := range c.Mounts {
				mounted[m.Volume] = true
			}
		}
	}
	for _, nw := range a.Networks {
		if nw.Labels[resolve.LabelOrg] == orgID && nw.Labels[resolve.LabelApp] != resolve.PlatformApp {
			add(nw)
		}
	}
	for _, v := range a.Volumes {
		if mounted[v.Name] {
			add(v)
		}
	}
	for _, j := range a.Backups {
		if j.Org == orgID {
			add(j)
		}
	}
	return n
}

// What an organisation's apps take of a shared node is counted as the node's
// sealed assignment holds it: secret values sealed (ten times a short one),
// a backup job for each resource with the organisation's targets, its
// repositories and passwords at their longest. So no organisation's part of
// the sealed assignment passes its share, and the organisations' shares
// together keep it within the 64 MiB one sealed value may hold, whatever an
// organisation's apps hold: a deploy that would take more is refused, though
// its fragment's bytes are far within the share.
func TestShareCountsTheSealedAssignment(t *testing.T) {
	f, acme := twoOrgs(t, true)
	f.keyNode(t)
	ctx := context.Background()
	svc := f.srv.Service()
	// acme's off-box target at its longest: a repo a save takes, of
	// characters JSON writes in six, and a password as long as one may be.
	long := config.TargetConf{Name: acmeNAS.Name, Repo: "sftp:acmenas:/" + strings.Repeat("&", settings.MaxRepoBytes-len("sftp:acmenas:/")),
		PasswordSecret: acmeNAS.PasswordSecret, Offbox: true}
	b, err := json.Marshal([]config.TargetConf{long})
	if err != nil {
		t.Fatal(err)
	}
	snap, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, acme.ID), map[string]json.RawMessage{"backup.targets": b})
	if err != nil {
		t.Fatal(err)
	}
	f.holder.Set(acme.ID, snap)
	if err := f.vault.Set(ctx, allApps(f.st, acme.ID), backup.PlatformApp, acmeNAS.PasswordSecret, strings.Repeat("p", MaxPlatformSecretValue), "owner"); err != nil {
		t.Fatal(err)
	}

	setSecretsOf(t, f, acme.ID, "rich", 50)
	deployAs(t, f, acme.ID, "rich", secretsSpec("rich", "rich.acme.test", 50, 4, true), nil)
	a, gen := nodeAssignment(t, f, f.nodeID)
	if a.SealedTo == "" {
		t.Fatal("the node's assignment is not sealed")
	}
	if len(a.Backups) == 0 {
		t.Fatal("no backup jobs")
	}
	actual, counted := sealedPart(t, a, acme.ID), partOn(t, f, acme.ID, f.nodeID)
	t.Logf("acme's apps take %d bytes of the sealed assignment; counted %d", actual, counted)
	if actual > counted {
		t.Fatalf("acme's apps take %d bytes of the sealed assignment, more than the %d counted", actual, counted)
	}

	// A share just over what acme takes: an app of many short secrets, whose
	// fragment's bytes fit, is refused for what it takes sealed.
	share := counted + 64<<10
	svc.nodeBudget = 2 * share
	setSecretsOf(t, f, acme.ID, "many", 600)
	spec := secretsSpec("many", "", 600, 0, false)
	_, err = svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "many", DeployRequest{Spec: spec})
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, "share") {
		t.Fatalf("an app of many secrets over the share: %v", err)
	}
	if _, g := nodeAssignment(t, f, f.nodeID); g != gen {
		t.Errorf("the refused deploy recomposed the node: generation %d, was %d", g, gen)
	}
	after, _ := nodeAssignment(t, f, f.nodeID)
	if got := sealedPart(t, after, acme.ID); got > share {
		t.Errorf("acme takes %d bytes of the sealed assignment, more than its share %d", got, share)
	}
	// The default organisation deploys within its own share.
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
}

// What lets a deploy grow an organisation's part after the share was
// counted is bounded where it is set: a backup target's repo, a password of
// _platform, a target's password named after a secret a setting keeps, a
// backup schedule.
func TestWhatGrowsBackupJobsIsBounded(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(acme.ID, SourceCLI)
	save := func(t config.TargetConf) error {
		b, err := json.Marshal([]config.TargetConf{t})
		if err != nil {
			return err
		}
		_, _, err = f.settings.Commit(ctx, "owner", allApps(f.st, acme.ID), map[string]json.RawMessage{"backup.targets": b})
		return err
	}
	longRepo := acmeNAS
	longRepo.Repo = "sftp:acmenas:/" + strings.Repeat("a", settings.MaxRepoBytes)
	if err := save(longRepo); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("a repo over %d bytes: %v", settings.MaxRepoBytes, err)
	}
	kept := acmeNAS
	kept.PasswordSecret = settings.RegistryPullTokenVault
	if err := save(kept); err == nil || !strings.Contains(err.Error(), "a setting keeps") {
		t.Errorf("a target's password kept by a setting: %v", err)
	}
	if _, err := svc.SetSecret(ctx, owner, backup.PlatformApp, acmeNAS.PasswordSecret, strings.Repeat("p", MaxPlatformSecretValue+1)); kindOf(err) != KindInvalid {
		t.Errorf("a _platform secret over %d bytes: %v", MaxPlatformSecretValue, err)
	}
	if _, err := svc.SetBackupSecret(ctx, owner, acmeNAS.PasswordSecret, strings.Repeat("p", MaxPlatformSecretValue+1)); kindOf(err) != KindInvalid {
		t.Errorf("a backup password over %d bytes: %v", MaxPlatformSecretValue, err)
	}
	if pw, err := f.vault.Resolve(ctx, allApps(f.st, acme.ID), backup.PlatformApp, acmeNAS.PasswordSecret); err != nil || pw != acmeNASPassword {
		t.Errorf("the backup password changed: %v", err)
	}
	sched := strings.Replace(acmeShopSpec, "      owner: \"1000:1000\"\n", "      owner: \"1000:1000\"\n    backup:\n      schedule: \"0 3 * * *"+strings.Repeat(" ", 300)+"\"\n", 1)
	if _, err := svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: sched}); kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "schedule") {
		t.Errorf("a backup schedule over 256 bytes: %v", err)
	}
}
