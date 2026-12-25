package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A value a node refuses for its whole assignment, every organisation's
// apps on it included, is refused before anything is stored: a volume's
// owner the node can't read, a NUL byte in an env value, a secret, an
// override or a backup repository, a secret too long for a container's
// environment. What is on the node stays as it was.
func TestNoValueANodeRefusesIsStored(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(acme.ID, SourceCLI)
	before, gen := nodeAssignment(t, f, f.nodeID)

	refused := func(what string, err error, want string) {
		t.Helper()
		if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal naming %q", what, err, want)
		}
	}
	deploy := func(spec string) error {
		_, err := svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: spec})
		return err
	}
	refused("an owner the node can't read", deploy(strings.Replace(acmeShopSpec, `"1000:1000"`, `"x"`, 1)), `volume owner "x"`)
	refused("an env value with a NUL byte", deploy(strings.Replace(acmeShopSpec, "    image: nginx:1.27\n",
		"    image: nginx:1.27\n    env: {GREETING: \"hi\\0there\"}\n", 1)), "services.web.env.GREETING holds a NUL byte")
	refused("a mount at a relative path", deploy(strings.Replace(acmeShopSpec, "/data: files", "data: files", 1)), `mount path "data"`)

	_, err := svc.SetSecret(ctx, owner, "shop", "TOKEN", "abc\x00def")
	refused("a secret with a NUL byte", err, "NUL")
	_, err = svc.SetSecret(ctx, owner, "shop", "TOKEN", strings.Repeat("v", MaxSecretValue+1))
	refused("a secret too long", err, "at most")
	_, err = svc.SetSecret(ctx, owner, backup.PlatformApp, acmeNAS.PasswordSecret, "pw\x00")
	refused("a backup password with a NUL byte", err, "NUL")
	if _, err := f.vault.Resolve(ctx, allApps(f.st, acme.ID), "shop", "TOKEN"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the refused secret was stored: %v", err)
	}
	if pw, err := f.vault.Resolve(ctx, allApps(f.st, acme.ID), backup.PlatformApp, acmeNAS.PasswordSecret); err != nil || pw != acmeNASPassword {
		t.Errorf("the backup password changed: %v", err)
	}
	refused("an override with a NUL byte", svc.SetEnv(ctx, owner, "shop", "web.GREETING", "hi\x00"), "NUL")
	if ovr, err := allApps(f.st, acme.ID).Overrides(ctx, "shop"); err != nil || len(ovr) != 0 {
		t.Errorf("overrides = %+v, %v", ovr, err)
	}
	_, err = svc.SaveSettings(ctx, owner, settingsRequest(t, map[string]any{
		"backup.targets": []config.TargetConf{{Name: acmeNAS.Name, Repo: "sftp:acmenas:/a\x00b", PasswordSecret: acmeNAS.PasswordSecret, Offbox: true}}}), false)
	refused("a backup repository with a NUL byte", err, "NUL")

	// A secret stored before this release with such a value: the app's next
	// deploy is refused, naming the variable, not the value.
	if err := f.vault.Set(ctx, allApps(f.st, acme.ID), "shop", "TOKEN", "canary\x00value", "owner"); err != nil {
		t.Fatal(err)
	}
	withSecret := strings.Replace(acmeShopSpec, "    image: nginx:1.27\n", "    image: nginx:1.27\n    secrets: [TOKEN]\n", 1)
	err = deploy(withSecret)
	refused("a stored secret with a NUL byte", err, "env TOKEN")
	if err != nil && strings.Contains(err.Error(), "canary") {
		t.Errorf("the refusal carries the value: %v", err)
	}

	after, genAfter := nodeAssignment(t, f, f.nodeID)
	if genAfter != gen || len(after.Containers) != len(before.Containers) {
		t.Errorf("the node's assignment changed: generation %d -> %d", gen, genAfter)
	}
	// The other organisation deploys on as before.
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
}
