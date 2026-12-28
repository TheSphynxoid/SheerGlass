package api

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// gateLine is what an approval says of the token of entry n of app gate's
// service web, in the list where (the spec file, or the access override).
func gateLine(name string, n int, where string) string {
	return "`" + name + "` is the token of entry " + string(rune('0'+n)) + " of `gate/web`'s list in the " + where + ", at `gate.example.test`: whoever holds its value may reach it"
}

// An agent's set, fill-in or deletion of a secret that a list of the app
// names as a token is held, whether the secret is set, was deleted or was
// never set, by the file's list or a person's override, and the approval
// says which service and entry the token admits. A secret no list names
// is no gate token.
func TestAgentChangeOfAGateTokenIsHeld(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	markDone(t, f, "gate")
	svc := f.srv.Service()
	own := OwnerActor(org, SourceCLI)
	a := agentOf(putMember(t, f.st, org, "vera", RoleOwner, false).ID)
	set := func(name string) Risk {
		t.Helper()
		return assess(t, f, a, "SetSecret", held(t, "PUT", "PUT /v1/apps/{app}/secrets/{name}", pathOf("app", "gate", "name", name), nil,
			SecretValueRequest{Value: "an0ther-gate-t0ken-0123456789abcdef0123"}))
	}
	wantHeld := func(what string, r Risk, summary string, lines ...string) {
		t.Helper()
		if got := strings.Split(holdSummary(r), "\n"); !r.Risky || got[0] != summary || !slices.Equal(got[1:], lines) {
			t.Errorf("%s: risky %v\n%s\nwant\n%s", what, r.Risky, strings.Join(got, "\n"), strings.Join(append([]string{summary}, lines...), "\n"))
		}
	}

	// Deleted by a person, to cut a token off: the agent sets it again.
	p, err := svc.PlanDeleteSecret(ctx, own, "gate", "GATE")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteSecret(ctx, own, "gate", "GATE", p.Digest); err != nil {
		t.Fatal(err)
	}
	wantHeld("a deleted token set", set("GATE"), "set the gate token `GATE` of `gate`", gateLine("GATE", 2, "spec file"))
	wantHeld("a set token replaced", set("OPS"), "set the gate token `OPS` of `gate`", gateLine("OPS", 3, "spec file"))

	// A deletion says it too.
	p, err = svc.PlanDeleteSecret(ctx, own, "gate", "OPS")
	if err != nil {
		t.Fatal(err)
	}
	r := assess(t, f, a, "DeleteSecret", held(t, "DELETE", "DELETE /v1/apps/{app}/secrets/{name}", pathOf("app", "gate", "name", "OPS"), url.Values{"plan": {p.Digest}}, nil))
	if !r.Risky || !strings.Contains(holdSummary(r), "the token of entry 3 of `web.expose.allow`") {
		t.Errorf("a deletion says\n%s", holdSummary(r))
	}

	// Never set: a list the stored spec has names it.
	never := strings.Replace(gatedSpec("gate", domain), "        - token: GATE\n", "        - token: GATE\n        - token: NEVER\n", 1)
	if _, err := allApps(f.st, org).PutSpec(ctx, "gate", []byte(never)); err != nil {
		t.Fatal(err)
	}
	wantHeld("a token never set", set("NEVER"), "set the gate token `NEVER` of `gate`", gateLine("NEVER", 3, "spec file"))

	// A person's override names it.
	if err := allApps(f.st, org).PutOverride(ctx, "gate", accessPath("web"), `{"everybody":false,"allow":[{"ips":["203.0.113.0/24"]},{"token":"OVERRIDDEN"}]}`, "x"); err != nil {
		t.Fatal(err)
	}
	wantHeld("an override's token", set("OVERRIDDEN"), "set the gate token `OVERRIDDEN` of `gate`", gateLine("OVERRIDDEN", 2, "access override"))
	// The file's list, under the override, still names its own.
	wantHeld("a file's token under an override", set("NEVER"), "set the gate token `NEVER` of `gate`", gateLine("NEVER", 3, "spec file"))

	// A fill-in request says it too.
	wantHeld("a fill-in", assess(t, f, a, "RequestSecretFill", held(t, "POST", "POST /v1/apps/{app}/secrets/{name}/fill", pathOf("app", "gate", "name", "OVERRIDDEN"), nil, nil)),
		"ask you to fill in the secret `OVERRIDDEN` of `gate`", gateLine("OVERRIDDEN", 2, "access override"))
	// No list names it: a first value, free.
	if r := set("UNRELATED"); r.Risky {
		t.Errorf("an unrelated secret is held: %s", holdSummary(r))
	}

	// An override that can't be read may name it: held, saying so.
	if err := allApps(f.st, org).PutOverride(ctx, "gate", accessPath("web"), `{"everybody":false,"allow":[]}`, "x"); err != nil {
		t.Fatal(err)
	}
	wantHeld("an unreadable override", set("UNRELATED"), "set the gate token `UNRELATED` of `gate`",
		"the access of `gate` can't be read: an override of who may reach a service of it, or of its domain, can't be read or no longer fits its spec; its lists may name `UNRELATED` as a token")
}

// damageOverride makes the stored value of app's override at path one that
// no key opens.
func damageOverride(t *testing.T, f *fixture, path string) {
	t.Helper()
	ctx := context.Background()
	q := store.Unscoped(f.st, "damage an override")
	var v []byte
	if err := q.QueryRowContext(ctx, `SELECT value_enc FROM overrides WHERE org_id=? AND path=?`, org, path).Scan(&v); err != nil {
		t.Fatal(err)
	}
	v[len(v)-1] ^= 1
	if _, err := q.ExecContext(ctx, `UPDATE overrides SET value_enc=? WHERE org_id=? AND path=?`, v, org, path); err != nil {
		t.Fatal(err)
	}
}

// gateHeld fails unless r is held with summary and lines.
func gateHeld(t *testing.T, what string, r Risk, summary string, lines ...string) {
	t.Helper()
	if got := strings.Split(holdSummary(r), "\n"); !r.Risky || got[0] != summary || !slices.Equal(got[1:], lines) {
		t.Errorf("%s: risky %v\n%s\nwant\n%s", what, r.Risky, strings.Join(got, "\n"), strings.Join(append([]string{summary}, lines...), "\n"))
	}
}

// An agent's copy of another secret onto a gate token's name is held, and
// its approval says which service and entry the token admits: whoever holds
// the source's value may then reach it.
func TestAgentPipeOntoAGateTokenSaysIt(t *testing.T) {
	f, _ := gateBox(t, nil)
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	markDone(t, f, "gate")
	a := agentOf(putMember(t, f.st, org, "vera", RoleOwner, false).ID)
	pipe := func(name string) Risk {
		t.Helper()
		return assess(t, f, a, "SetSecret", held(t, "PUT", "PUT /v1/apps/{app}/secrets/{name}", pathOf("app", "gate", "name", name), nil,
			SecretValueRequest{From: "other/DB"}))
	}
	gateHeld(t, "a pipe onto a token", pipe("GATE"), "copy `DB` from `other` to `gate` as `GATE`", gateLine("GATE", 2, "spec file"))
	gateHeld(t, "a pipe onto another name", pipe("UNRELATED"), "copy `DB` from `other` to `gate` as `UNRELATED`")
}

// When an override of the app's access can't be read, a domain's or a
// list's, an agent's set, fill-in or copy of any secret of the app is held
// (its lists may name it), and the approval says the app's access can't be
// read; it never falls back to "no token" for the tokens only the override
// names.
func TestDamagedOverrideHoldsEverySecret(t *testing.T) {
	const unreadLine = "the access of `gate` can't be read: an override of who may reach a service of it, or of its domain, can't be read or no longer fits its spec; its lists may name `%s` as a token"
	for _, damaged := range []string{"web" + resolve.DomainOverrideSuffix, accessPath("web")} {
		t.Run(damaged, func(t *testing.T) {
			f, _ := gateBox(t, nil)
			ctx := context.Background()
			deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
			markDone(t, f, "gate")
			a := agentOf(putMember(t, f.st, org, "vera", RoleOwner, false).ID)
			apps := allApps(f.st, org)
			if err := apps.PutOverride(ctx, "gate", accessPath("web"), `{"everybody":false,"allow":[{"ips":["203.0.113.0/24"]},{"token":"OVERRIDDEN"}]}`, "x"); err != nil {
				t.Fatal(err)
			}
			if err := apps.PutOverride(ctx, "gate", "web"+resolve.DomainOverrideSuffix, "moved.example.test", "x"); err != nil {
				t.Fatal(err)
			}
			damageOverride(t, f, damaged)
			put := func(name string, body SecretValueRequest) Risk {
				t.Helper()
				return assess(t, f, a, "SetSecret", held(t, "PUT", "PUT /v1/apps/{app}/secrets/{name}", pathOf("app", "gate", "name", name), nil, body))
			}
			value := SecretValueRequest{Value: "an0ther-gate-t0ken-0123456789abcdef0123"}
			line := func(name string) string { return strings.Replace(unreadLine, "%s", name, 1) }
			// What the override that can be read names is said, at a domain
			// that can't be told when the domain's override is the damaged one.
			want := map[string][]string{"UNRELATED": {line("UNRELATED")}, "OVERRIDDEN": {line("OVERRIDDEN")}}
			if damaged != accessPath("web") {
				want["OVERRIDDEN"] = []string{"`OVERRIDDEN` is the token of entry 2 of `gate/web`'s list in the access override, at a domain whose override can't be read: whoever holds its value may reach it", line("OVERRIDDEN")}
			}
			for _, name := range []string{"UNRELATED", "OVERRIDDEN"} {
				gateHeld(t, "set "+name, put(name, value), "set the gate token `"+name+"` of `gate`", want[name]...)
				gateHeld(t, "fill "+name, assess(t, f, a, "RequestSecretFill", held(t, "POST", "POST /v1/apps/{app}/secrets/{name}/fill", pathOf("app", "gate", "name", name), nil, nil)),
					"ask you to fill in the secret `"+name+"` of `gate`", want[name]...)
				gateHeld(t, "copy onto "+name, put(name, SecretValueRequest{From: "other/DB"}), "copy `DB` from `other` to `gate` as `"+name+"`", want[name]...)
			}
		})
	}
}
