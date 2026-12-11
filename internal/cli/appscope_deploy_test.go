package cli

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// xBuildSpec is app x with a service that builds.
const xBuildSpec = `name: x
services:
  web:
    build:
      context: .
`

// Against a real server, a deploy of x that builds reads the registry it
// pushes to (GET /v1/info) as an app-scoped member (deployer on x alone,
// signed in with login) and as a token limited to x: neither is refused at
// organisation scope: both build, push to the organisation's registry and
// start the deployment.
func TestBuildingDeployAsAppScopedPrincipal(t *testing.T) {
	// The organisation's registry (what a build pushes to) and domain.
	s := newSignInServer(t, func(o *api.Options) {
		o.Settings = settings.NewHolder(api.DefaultOrg, func(context.Context, string) (*settings.Snapshot, error) {
			return settings.Build(map[string]json.RawMessage{"registry": json.RawMessage(`"registry.test/team"`),
				"domain": json.RawMessage(`"example.test"`)}, nil)
		})
	})
	ctx := context.Background()
	owner := api.OwnerActor(api.DefaultOrg, audit.SourceCLI)
	for _, app := range []string{"x", "y"} {
		if _, err := allApps(s.st, api.DefaultOrg).EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	// A machine to deploy to.
	join, err := api.CreateJoinToken(ctx, s.st, s.log, api.DefaultOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.NewClient(s.h.url, "").Register(ctx, join, api.NodeInfo{Name: "box", Arch: "amd64", Location: "datacenter",
		Availability: "always-on", CPUs: 4, MemoryMB: 8192}, ""); err != nil {
		t.Fatal(err)
	}
	const tag = "registry.test/team/x-web:abc1234"
	s.h.runner.head = "abc1234" + strings.Repeat("0", 33) // a full commit: the server checks it
	s.h.runner.digests = map[string]string{tag: "sha256:aaa"}
	dir := writeSpec(t, xBuildSpec)

	deploy := func(who string) {
		t.Helper()
		s.h.stdout.Reset()
		s.h.stderr.Reset()
		builds := len(s.h.runner.builds)
		code := s.h.run("deploy", "--dir", dir, "--no-wait")
		out := s.h.stdout.String() + s.h.stderr.String()
		if code != 0 || !strings.Contains(out, "deployment ") {
			t.Errorf("%s: deploy: exit %d: %s, want the deployment started", who, code, out)
		}
		if len(s.h.runner.builds) != builds+1 || !slices.Contains(s.h.runner.builds[builds].args, tag) {
			t.Errorf("%s: deploy built %+v, want one build of %s (exit %d: %s)", who, s.h.runner.builds[builds:], tag, code, out)
		}
	}

	// pat: deployer on x alone, signed in with login.
	secret := s.account(t, "pat", api.RoleViewer)
	if _, err := s.svc.SetMemberAccess(ctx, owner, "pat", api.AccessRequest{Role: api.RoleDeployer, Apps: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.RemoveMemberAccess(ctx, owner, "pat", ""); err != nil {
		t.Fatal(err)
	}
	s.h.cli.Stdin = strings.NewReader("pat\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login of an app-scoped member: exit %d: %s", code, s.h.stderr)
	}
	deploy("pat (deployer on x)")

	// An integration token limited to x, as docs/agents.md makes one for CI.
	tok, err := s.svc.CreateToken(ctx, owner, api.TokenRequest{Name: "ci-x", Scopes: []api.Scope{api.ScopeDeploy},
		Integration: true, Apps: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.h.tokenFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deploy("a token limited to x")
}
