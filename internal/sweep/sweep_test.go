package sweep

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	_ "modernc.org/sqlite"
)

// The marked-secret sweep: one server (the real service, store, vault,
// settings and audit log over HTTP, and the UI), one agent (internal/agent
// with a fake Docker), and a fresh marker sent through the features below.
// Then every form of it is looked for: in the raw bytes of state.db, its
// -wal and -shm, both state folders and the node's data; in every value of
// every column of every table, read through SQL; in the server's and the
// agent's logs; in every answer the API gave (to writes, and to the agent's
// polls); and in every GET route's answer and every UI page, as the owner
// and as an app member. Upgrades and rollbacks are root's and run real
// programs: Task 23's trial runs Search and SearchDB after them.
//
// Tool text in the agent's journal is covered too (root review F3): the
// import step below makes pg_dump fail with text that quotes the secret,
// and the agent's log is searched. The server's intake redacts a node's
// result again (redactWith), so the server's side was safe before; the
// agent's own log line was not, and the backup scheduler now scrubs it
// with the held assignment's values, opened for that error only.

// The sweep uses two markers. The secret one goes where a secret goes: a
// vault secret, a run's --env value, a channel's URL, a backup repository's
// password, an agent's held value and a typed fill-in, Docker's and a tool's
// text quoting a value, a volume's file. The plain one goes where the person
// writes plain configuration: a literal env value, an override, a command;
// members who read the app see those by design, and a value that looks like
// a password is warned of at deploy.

// allowance is a place where a marker may be: in these forms only (review
// M4), and why.
type allowance struct {
	forms []string
	why   string
}

// allowedSecret are the places where the secret marker may be. A finding
// anywhere else fails the sweep: it is a bug to fix, not an entry here.
// (Docker's own records are the fake's, in memory.)
var allowedSecret = map[string]allowance{
	"answer to POST /v1/apps/{app}/secrets/{name}/reveal": {[]string{"as it is"},
		"the reveal's own answer, to whoever holds secrets.read on the app"},
	"GET /v1/apps/{app}/volumes/{volume}/files": {[]string{"as it is"},
		"a volume's own file, copied out to whoever holds secrets.read on the app"},
	"answer to POST /v1/apps/{app}/secrets/export": {[]string{"as it is"},
		"the export's own answer, the app's .env file, to whoever holds secrets.read on the app"},
}

// allowedPlain are the places where the plain marker may be.
var allowedPlain = map[string]allowance{
	"GET /v1/apps/{app}": {[]string{"as it is"},
		"the app's spec, to whoever reads the app: plain configuration the person wrote"},
	"GET /v1/apps/{app}/env": {[]string{"as it is"},
		"plain env values and overrides, to whoever reads the app; a secret's value is masked there"},
	"GET /v1/apps/{app}/runs": {[]string{"as it is"},
		"a run's own command, to whoever may read the run: the person who ran it typed it"},
	"GET /v1/runs/{id}": {[]string{"as it is"}, "a run's own command, to whoever may read the run"},
	"GET /v1/runs/{id}/output": {[]string{"as it is", "base64, aligned 0", "base64, aligned 1", "base64, aligned 2"},
		"a run's own output, to whoever may read the run: the program printed it; the answer carries it in base64"},
	"GET /v1/audit":                      {specDigest, specDigestWhy},
	"UI GET /audit":                      {specDigest, specDigestWhy},
	"UI GET /apps/{app}/audit":           {specDigest, specDigestWhy},
	"answer to POST /v1/apps/{app}/runs": {[]string{"as it is"}, "the run's own command, to the person who started it"},
	"answer to POST /v1/apps/{app}/jobs/{job}/run": {[]string{"as it is"},
		"the job's own command, to the person who ran it, who may read the app's spec"},
	"answer to GET /v1/nodes/{id}/assignment": {[]string{"as it is"},
		"the node's assignment holds plain env as Docker will; secret values in it are sealed to the node's key"},
	"answer to GET /v1/nodes/{id}/runs": {[]string{"as it is"},
		"a run's command and plain env, to the node that runs it; secret values are sealed to its key"},
	"agent/assignment.json":          {[]string{"as it is"}, "the node's assignment, as its answer above"},
	"agent/assignment.json.applying": {[]string{"as it is"}, "the same assignment, while it is applied"},
	"UI GET /apps/{app}":             {[]string{"as it is"}, "the app's page shows what GET /v1/apps/{app} answers"},
	"UI GET /apps/{app}/env":         {[]string{"as it is"}, "the env page shows what GET /v1/apps/{app}/env answers"},
	"UI GET /apps/{app}/secrets/{name}/delete": {[]string{"as it is"},
		"the env page with the deletion's dialog over it: the page shows what GET /v1/apps/{app}/env answers, the dialog names only"},
	"UI GET /apps/{app}/settings": {[]string{"as it is"},
		"the app's settings show its env as GET /v1/apps/{app}/env does, to whoever holds app.read and env.read"},
	"UI GET /apps/{app}/runs":      {[]string{"as it is"}, "the runs page shows what GET /v1/apps/{app}/runs answers"},
	"UI GET /apps/{app}/runs/{id}": {[]string{"as it is"}, "a run's page shows what GET /v1/runs/{id} answers"},
	"UI GET /apps/{app}/runs/{id}/output": {[]string{"as it is"},
		"a run's output, as GET /v1/runs/{id}/output answers it"},
}

// specDigest are the forms of the spec's plain SHA-256 in spec.put: whole,
// and its first 8 bytes (the sweep's form of old repository names, which
// any hex of the digest starts with).
var specDigest = []string{"SHA-256 of the spec, hex", "SHA-256 of the spec, first 8 bytes"}

const specDigestWhy = "the spec's digest in spec.put, to whoever reads the app's log; every grant of audit.read holds " +
	"app.read too (TestAuditReadersReadTheSpec), so whoever sees the digest may read the spec itself; an app that is not in " +
	"the organisation any more (moved away, deleted) has its digest hidden (TestMovedAwayAppsSpecDigestHidden)"

// allowed says whether f is in one of allow's places, in a form it names.
func allowed(allow map[string]allowance, f Finding, base string) bool {
	place := f.Place
	if rel, err := filepath.Rel(base, place); err == nil && !strings.HasPrefix(rel, "..") {
		place = filepath.ToSlash(rel)
	}
	return slices.Contains(allow[place].forms, f.Form)
}

// sweepCalls are the entries of api.WriteSurface that TestSecretSweep sends
// the marker through; it checks that each ran.
var sweepCalls = []string{
	"method SaveSettings", "route PUT /v1/settings", "method SetSecret", "route PUT /v1/apps/{app}/secrets/{name}",
	"method Deploy", "route POST /v1/apps/{app}/deploy", "method SetEnv", "route PUT /v1/apps/{app}/env/{name}",
	"method StartRun", "route POST /v1/apps/{app}/runs", "method RunJob", "route POST /v1/apps/{app}/jobs/{job}/run",
	"route POST /v1/nodes/{id}/runs/{run}/started", "route POST /v1/nodes/{id}/runs/{run}/output",
	"route POST /v1/nodes/{id}/runs/{run}/finish", "route POST /v1/nodes/{id}/report",
	"route GET /v1/nodes/{id}/assignment", "route GET /v1/nodes/{id}/runs",
	"method RevealSecret", "route POST /v1/apps/{app}/secrets/{name}/reveal",
	"method ExportSecrets", "route POST /v1/apps/{app}/secrets/export", "method DBQuery", "route POST /v1/apps/{app}/db/query",
	"method CreateChannel", "route POST /v1/notify/channels", "method RenameApp", "route POST /v1/apps/{app}/rename",
	"method MoveApp", "route POST /v1/apps/{app}/move",
	"route POST /v1/nodes/register",
	"method ApproveHold", "method DenyHold", "method FillSecret", "method RequestSecretFill",
	"route POST /v1/apps/{app}/secrets/{name}/fill",
	"method Import", "route POST /v1/apps/{app}/resources/{resource}/import", "route POST /v1/nodes/{id}/imports",
	"method MakeApp", "method DeleteSecret", "route DELETE /v1/apps/{app}/secrets/{name}", "method RemoveApp", "route POST /v1/apps/{app}/remove",
	"method DeleteBackupSecret", "route DELETE /v1/backups/secrets/{name}",
	"method CopyOut", "route GET /v1/apps/{app}/volumes/{volume}/files", "route POST /v1/nodes/{id}/copies/{copy}",
	"method ProveOperator",
}

// rotateKeys rotates the data keys: every value is sealed again.
func rotateKeys(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	if _, err := st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		left, err := st.RotateStep(ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			return
		}
	}
}

// TestSecretSweep sends a fresh marker through every feature, then finds it
// nowhere but where it must be.
func TestSecretSweep(t *testing.T) {
	m, p := New(), New()
	b := newSweepBox(t, m, p)
	ctx := context.Background()
	mk, pl := m.Value, p.Value
	spec := "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    env:\n      LITERAL: " + pl +
		"\n      DATABASE_URL: ${resources.db.url}\n    secrets: [API_KEY]\n    mounts:\n      /data: files\n" +
		"resources:\n  db:\n    postgres: \"17\"\n  files:\n    volume:\n      owner: \"1000:1000\"\n" +
		"jobs:\n  nightly:\n    service: web\n    command: [echo, " + pl + "]\n    schedule: \"0 3 * * *\"\n    env:\n      FOO: " + pl + "\n"
	p.Contain("the spec", []byte(spec))

	cl := b.client(b.ownerTok)
	b.step(t, []string{"method SaveSettings", "route PUT /v1/settings"}, func() error {
		for _, vals := range []map[string]any{{"domain": "example.net", "registry": "ghcr.io/example"}, {"ingress.node": "box"}} {
			if _, err := cl.PutSettings(ctx, settingsReq(t, vals).Values, false); err != nil {
				return err
			}
		}
		return nil
	})
	b.step(t, []string{"method SetSecret", "route PUT /v1/apps/{app}/secrets/{name}"}, func() error {
		return cl.SetSecret(ctx, "shop", "API_KEY", mk)
	})
	b.step(t, []string{"method Deploy", "route POST /v1/apps/{app}/deploy"}, func() error {
		id, err := cl.Deploy(ctx, "shop", spec, nil)
		b.ids["GET /v1/deployments/{id}"] = id
		return err
	})
	// A pipe: the secret copied into another app's vault, by reference.
	b.step(t, []string{"pipe"}, func() error { return cl.CopySecret(ctx, "blog", "API_KEY", "shop/API_KEY") })
	b.appliedWith(t, "LITERAL="+pl)
	b.appliedWith(t, "API_KEY="+mk)
	testwait.For(t, "the deploy done", func() bool {
		d, err := b.svc.Deployment(ctx, b.owner, b.ids["GET /v1/deployments/{id}"])
		return err == nil && d.State == api.DeployDone
	})
	// A gate token (expose.allow): its deploy keeps the token's keyed hash
	// in the app's fragment, for the ingress node's verifier, and nothing
	// of the token itself.
	b.step(t, []string{"gate token"}, func() error {
		if err := cl.SetSecret(ctx, "gate", "GATE", mk+"-gate-token-padding"); err != nil {
			return err
		}
		_, err := cl.Deploy(ctx, "gate", "version: 2\nname: gate\nservices:\n  web:\n    image: nginx:1.27\n    expose:\n      port: 8080\n"+
			"      domain: gate.example.net\n      allow:\n        - token: GATE\n", nil)
		return err
	})
	b.step(t, []string{"method SetEnv", "route PUT /v1/apps/{app}/env/{name}"}, func() error { return cl.SetEnv(ctx, "shop", "web.OVERRIDE", pl) })
	// The override goes out with the next deploy (the failing one below).

	var runID string
	b.step(t, []string{"method StartRun", "route POST /v1/apps/{app}/runs"}, func() error {
		cmd := []string{"echo", pl}
		argv, _ := json.Marshal(cmd)
		p.Contain("the run's command", argv)
		r, err := cl.StartRun(ctx, "shop", api.RunRequest{Service: "web", Command: cmd, Env: map[string]string{"RUN_ENV": mk}})
		runID = r.ID
		return err
	})
	testwait.For(t, "the run ended", func() bool {
		r, err := b.svc.RunInfo(ctx, b.owner, runID)
		return err == nil && (r.State == store.RunSucceeded || r.State == store.RunFailed || r.State == store.RunTimedOut || r.State == store.RunStopped)
	})
	b.step(t, []string{"method RunJob", "route POST /v1/apps/{app}/jobs/{job}/run"}, func() error {
		_, err := cl.RunJob(ctx, "shop", "nightly")
		return err
	})
	// The node ran both, through its own routes, and polled for them.
	for _, c := range []string{"route POST /v1/nodes/{id}/runs/{run}/started", "route POST /v1/nodes/{id}/runs/{run}/output",
		"route POST /v1/nodes/{id}/runs/{run}/finish", "route POST /v1/nodes/{id}/report",
		"route GET /v1/nodes/{id}/assignment", "route GET /v1/nodes/{id}/runs"} {
		b.did[c] = true
	}
	b.step(t, []string{"method RevealSecret", "route POST /v1/apps/{app}/secrets/{name}/reveal"}, func() error {
		v, err := cl.RevealSecret(ctx, "shop", "API_KEY")
		if err == nil && v != mk {
			err = errors.New("the reveal gave another value")
		}
		return err
	})

	// The export answers the values to its caller, and nowhere else.
	b.step(t, []string{"method ExportSecrets", "route POST /v1/apps/{app}/secrets/export"}, func() error {
		out, err := cl.ExportSecrets(ctx, "shop")
		if err == nil && !strings.Contains(out.Env, "API_KEY="+mk+"\n") {
			err = errors.New("the export does not hold the value")
		}
		return err
	})

	// An agent's request, held for its person and approved with a session
	// that proved its authenticator just now; another, denied.
	dana := b.signIn(t, "dana", api.DefaultOrg, "")
	agentTok := b.agentToken(t, dana, api.DefaultOrg)

	// A query whose SQL holds data, by the owner, and by an agent: held,
	// approved and used, and denied. The SQL goes to the node with the run's
	// sealed env; the record and the log keep its fingerprint.
	b.step(t, []string{"method DBQuery", "route POST /v1/apps/{app}/db/query"}, func() error {
		body := `{"sql":"select * from t where k = '` + mk + `'"}`
		if code, out := b.call(t, b.ownerTok, "POST", "/v1/apps/shop/db/query", body, nil); code/100 != 2 {
			return fmt.Errorf("the owner's query answered %d %s", code, out)
		}
		id := b.held(t, agentTok, "POST", "/v1/apps/shop/db/query", body)
		if err := b.svc.ApproveHold(ctx, dana.actor, dana.actor.SessionHash, id); err != nil {
			return err
		}
		if code, out := b.call(t, agentTok, "POST", "/v1/apps/shop/db/query", body, map[string]string{"Approval": id}); code/100 != 2 {
			return fmt.Errorf("the approved query answered %d %s", code, out)
		}
		denied := b.held(t, agentTok, "POST", "/v1/apps/shop/db/query", body)
		return b.svc.DenyHold(ctx, dana.actor, dana.actor.SessionHash, denied)
	})
	b.step(t, []string{"method ApproveHold", "method DenyHold"}, func() error {
		body := `{"value":"` + mk + `"}`
		// A new secret is the agent's to set; one the app uses is held.
		if code, out := b.call(t, agentTok, "PUT", "/v1/apps/shop/secrets/AGENT_KEY", body, nil); code/100 != 2 {
			return fmt.Errorf("the agent's new secret answered %d %s", code, out)
		}
		id := b.held(t, agentTok, "PUT", "/v1/apps/shop/secrets/API_KEY", body)
		b.ids["GET /v1/approvals/{id}"] = id
		if err := b.svc.ApproveHold(ctx, dana.actor, dana.actor.SessionHash, id); err != nil {
			return err
		}
		if code, out := b.call(t, agentTok, "PUT", "/v1/apps/shop/secrets/API_KEY", body, map[string]string{"Approval": id}); code/100 != 2 {
			return fmt.Errorf("the approved request answered %d %s", code, out)
		}
		denied := b.held(t, agentTok, "PUT", "/v1/apps/shop/secrets/API_KEY", body)
		return b.svc.DenyHold(ctx, dana.actor, dana.actor.SessionHash, denied)
	})
	// A fill-in: the agent asks, the person types the value.
	b.step(t, []string{"method FillSecret", "method RequestSecretFill", "route POST /v1/apps/{app}/secrets/{name}/fill"}, func() error {
		// A person's request is refused: only an agent asks.
		if code, out := b.call(t, b.ownerTok, "POST", "/v1/apps/shop/secrets/FILLED/fill", "", nil); code != 400 {
			return fmt.Errorf("a person's fill-in request answered %d %s", code, out)
		}
		id := b.held(t, agentTok, "POST", "/v1/apps/shop/secrets/FILLED/fill", "")
		// The person types the value into the UI's form (sweep re-review
		// N2): first onto a request that asks for an approval, which is
		// refused and shows the page again, then onto the fill-in.
		if code := b.uiPost(t, "/approvals/"+b.ids["GET /v1/approvals/{id}"]+"/fill", url.Values{"value": {mk}}, dana.cookie); code/100 != 4 {
			return fmt.Errorf("a value typed onto an approval's request answered %d, want refused", code)
		}
		if code := b.uiPost(t, "/approvals/"+id+"/fill", url.Values{"value": {mk}}, dana.cookie); code != http.StatusSeeOther {
			return fmt.Errorf("the typed value answered %d", code)
		}
		return nil
	})

	// A new app made with its first secret, which is then deleted, and the
	// app removed; an organisation's own secret set and deleted (main's
	// v0.19 writes): what is left names them, never the value.
	b.step(t, []string{"method MakeApp", "method DeleteSecret", "route DELETE /v1/apps/{app}/secrets/{name}", "method RemoveApp", "route POST /v1/apps/{app}/remove",
		"method DeleteBackupSecret", "route DELETE /v1/backups/secrets/{name}"}, func() error {
		if err := cl.MakeApp(ctx, "fresh2", "FIRST", mk); err != nil {
			return err
		}
		p, err := cl.PlanDeleteSecret(ctx, "fresh2", "FIRST")
		if err != nil {
			return err
		}
		if err := cl.DeleteSecret(ctx, "fresh2", "FIRST", p.Digest); err != nil {
			return err
		}
		rp, err := cl.PlanRemoveApp(ctx, "fresh2")
		if err != nil {
			return err
		}
		if _, err := cl.RemoveApp(ctx, "fresh2", rp.Digest); err != nil {
			return err
		}
		if err := cl.SetBackupSecret(ctx, "OLD_PW", mk); err != nil {
			return err
		}
		bp, err := cl.PlanDeleteBackupSecret(ctx, "OLD_PW")
		if err != nil {
			return err
		}
		return cl.DeleteBackupSecret(ctx, "OLD_PW", bp.Digest)
	})

	// An import into the app's database: first pg_dump fails with text that
	// quotes the secret, then it writes a dump that holds it.
	b.step(t, []string{"method Import", "route POST /v1/apps/{app}/resources/{resource}/import", "route POST /v1/nodes/{id}/imports"}, func() error {
		req := api.ImportRequest{Kind: backup.ImportPostgres, FromContainer: "legacy-postgres-1", Database: "legacy", User: "legacy"}
		b.docker.mu.Lock()
		b.docker.dumpErr = errors.New(`pg_dump: error: connection to server failed: FATAL: password authentication failed (password "` + mk + `")`)
		b.docker.mu.Unlock()
		if err := b.importAndWait(t, cl, req, api.ImportFailed); err != nil {
			return err
		}
		b.docker.mu.Lock()
		b.docker.dumpErr, b.docker.dump = nil, []byte("PGDMP\x00 INSERT INTO items VALUES ('"+mk+"')")
		b.docker.mu.Unlock()
		return b.importAndWait(t, cl, req, api.ImportDone)
	})

	// A volume's file that holds the secret, copied out.
	b.step(t, []string{"method CopyOut", "route GET /v1/apps/{app}/volumes/{volume}/files", "route POST /v1/nodes/{id}/copies/{copy}"}, func() error {
		file, err := b.volumeFile("files", "secret.txt", mk)
		if err != nil {
			return err
		}
		defer os.Remove(file)
		rc, _, err := cl.CopyOut(ctx, "shop", "files", "secret.txt", 4096)
		if err != nil {
			return err
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err == nil && !bytes.Contains(got, []byte(mk)) {
			err = fmt.Errorf("the copy gave %q", got)
		}
		return err
	})

	b.step(t, []string{"method CreateChannel", "route POST /v1/notify/channels"}, func() error {
		_, err := cl.CreateChannel(ctx, api.ChannelRequest{Name: "ops", Service: "ntfy", URL: "ntfy://ntfy.example.net/" + mk})
		return err
	})
	b.step(t, []string{"method SaveSettings"}, func() error {
		repo := "rest:https://backup:" + mk + "@backup.example.net/shop"
		m.Contain("the repository's URL", []byte(repo))
		res, err := b.svc.SaveSettings(ctx, b.owner, settingsReq(t, map[string]any{
			"backup.targets": []config.TargetConf{{Name: "offsite", Repo: repo, PasswordSecret: "RESTIC_OFFSITE", Offbox: true}}}), false)
		b.rec.seeValue("answer of method SaveSettings", res)
		return err
	})

	// A deploy that fails on the node, with Docker's text quoting the marker.
	b.docker.mu.Lock()
	b.docker.applyErr = errors.New("Error response from daemon: invalid env " + mk)
	b.docker.mu.Unlock()
	b.step(t, []string{"method Deploy"}, func() error {
		res, err := b.svc.Deploy(ctx, b.owner, "shop", api.DeployRequest{Spec: strings.Replace(spec, "nginx:1.27", "nginx:1.28", 1)})
		b.rec.seeValue("answer of method Deploy", res)
		return err
	})
	testwait.For(t, "the node tried the failing deploy", func() bool {
		b.docker.mu.Lock()
		defer b.docker.mu.Unlock()
		for _, a := range b.docker.applied {
			for _, c := range a.Containers {
				if c.Image == "nginx:1.28" {
					return true
				}
			}
		}
		return false
	})
	b.docker.mu.Lock()
	b.docker.applyErr = nil
	b.docker.mu.Unlock()

	b.step(t, []string{"method RenameApp", "route POST /v1/apps/{app}/rename"}, func() error {
		// Refused while the failed deploy is still being reported.
		testwait.ForErr(t, "the rename", func() error {
			_, err := cl.RenameApp(ctx, "shop", "store")
			return err
		})
		return nil
	})

	// The node's key is rotated: its assignment is sealed again to the new one.
	b.step(t, []string{"node key rotation"}, func() error {
		id, err := agent.RotateKey(b.agentDir)
		if err != nil {
			return err
		}
		testwait.For(t, "the node's new key in use", func() bool {
			_, have, err := b.st.NodeKey(ctx, b.nodeID)
			if err != nil || have != id {
				return false
			}
			raw, err := os.ReadFile(filepath.Join(b.agentDir, "assignment.json"))
			var as struct {
				SealedTo string `json:"sealed_to"`
			}
			return err == nil && json.Unmarshal(raw, &as) == nil && as.SealedTo == id
		})
		return nil
	})

	rotateKeys(t, b.st)
	if env := b.docker.env(); !strings.Contains(env, mk) || !strings.Contains(env, pl) {
		t.Fatal("the node never got the marker: the sweep proves nothing")
	}

	found := map[*Marker][]Finding{}
	// Every GET route and every UI page, as the owner and as an app member.
	vera := b.signIn(t, "vera", api.DefaultOrg, "store")
	memberTok := b.personalToken(t, vera, api.DefaultOrg, "read")
	for _, mm := range []*Marker{m, p} {
		found[mm] = append(found[mm], b.getRoutes(t, mm, "the owner", b.ownerTok, "store", runID, true)...)
		found[mm] = append(found[mm], b.getRoutes(t, mm, "an app member", memberTok, "store", runID, false)...)
		found[mm] = append(found[mm], b.uiPages(t, mm, "the owner", dana, "store", runID)...)
		found[mm] = append(found[mm], b.uiPages(t, mm, "an app member", vera, "store", runID)...)
	}
	// The hold, as its agent and its person read it.
	for _, mm := range []*Marker{m, p} {
		code, body := b.get(t, b.hs.URL+"/v1/approvals/"+b.ids["GET /v1/approvals/{id}"], "Bearer "+agentTok, "")
		b.answered["GET /v1/approvals/{id}?"] = append(b.answered["GET /v1/approvals/{id}?"], code)
		if code != 200 {
			t.Errorf("GET /v1/approvals/{id} as its agent answered %d", code)
		}
		found[mm] = append(found[mm], mm.Find("GET /v1/approvals/{id}", body)...)
		found[mm] = append(found[mm], b.getRoutes(t, mm, "an owner's account", b.personalToken(t, dana, api.DefaultOrg, "admin"), "store", runID, false)...)
	}
	// A move into another organisation, by an operator who owns both: every
	// sealed value of the app is sealed again under its keys. Then its routes
	// and pages there are read too.
	var olga *person
	var olgaTok string
	b.step(t, []string{"method MoveApp", "route POST /v1/apps/{app}/move"}, func() error {
		var err error
		olga, olgaTok, err = b.moveAway(t, "store")
		return err
	})
	// The operator types a code on a platform page: the marker, refused.
	b.step(t, []string{"method ProveOperator"}, func() error {
		// A seed of olga's own, as an enrolment leaves it.
		seeds := b.st.For(store.NewScope("_platform", store.AppSet{All: true}))
		if err := b.vault.Set(ctx, seeds, "_accounts", "TOTP_"+strings.ToUpper(olga.id), base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdefghij")), "olga"); err != nil {
			return err
		}
		err := b.svc.ProveOperator(ctx, olga.actor, olga.actor.SessionHash, mk)
		if err == nil {
			return fmt.Errorf("the marker was taken as a code")
		}
		if !strings.Contains(err.Error(), "code") || strings.Contains(err.Error(), mk) {
			return fmt.Errorf("the code was not checked: %v", err)
		}
		return nil
	})
	for _, mm := range []*Marker{m, p} {
		found[mm] = append(found[mm], b.getRoutes(t, mm, "the owner there", olgaTok, "store", runID, false)...)
		found[mm] = append(found[mm], b.uiPages(t, mm, "the owner there", olga, "store", runID)...)
	}
	// Every GET route and page was read by one reader at least, or is listed
	// with why none can.
	b.checkUnread(t)
	// The keys are rotated again, after the move.
	rotateKeys(t, b.st)
	b.stopAgent()
	for _, mm := range []*Marker{m, p} {
		found[mm] = append(found[mm], b.rec.findings(mm)...)
		found[mm] = append(found[mm], mm.Find("the server's log", b.serverLog.Bytes())...)
		found[mm] = append(found[mm], mm.Find("the agent's log", b.agentLg.Bytes())...)
		// The files as they lie: the database with its free pages, its WAL,
		// both state folders and the node's data.
		more, err := mm.Search(b.stateDir, b.agentDir, b.dataDir)
		if err != nil {
			t.Fatal(err)
		}
		found[mm] = append(found[mm], more...)
	}
	// Once more after the WAL is written back into the file, and every value
	// of the database through SQL (review I1: a form across two overflow
	// pages is not in the raw file).
	if err := b.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, mm := range []*Marker{m, p} {
		more, err := mm.Search(b.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		found[mm] = append(found[mm], more...)
		more, err = mm.SearchDB(filepath.Join(b.stateDir, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		found[mm] = append(found[mm], more...)
	}
	base := filepath.Dir(b.stateDir)
	for mm, allow := range map[*Marker]map[string]allowance{m: allowedSecret, p: allowedPlain} {
		kind := "secret"
		if mm == p {
			kind = "plain"
		}
		for _, f := range found[mm] {
			if !allowed(allow, f, base) {
				t.Errorf("the %s marker is where it must not be: %s", kind, f)
			}
		}
	}
	if os.Getenv("SWEEP_SHOW") != "" {
		t.Logf("agent log:\n%s", b.agentLg.Bytes())
	}
	for _, c := range sweepCalls {
		if !b.did[c] {
			t.Errorf("%s is listed as swept and was not called", c)
		}
	}
	// Kept for the tests of its values, run here on it: as subtests they
	// run whatever -run or -shuffle does to the package's tests.
	db, err := os.ReadFile(filepath.Join(b.stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, "state.db"), db, 0o600); err != nil {
		t.Fatal(err)
	}
	sweepDB = filepath.Join(keepDir, "state.db")
	t.Run("NoUnsaltedAuditHash", testNoUnsaltedAuditHash)
	t.Run("ColumnValuesMatchTheirKind", testColumnValuesMatchTheirKind)
}

func settingsReq(t *testing.T, vals map[string]any) api.SettingsRequest {
	t.Helper()
	req := api.SettingsRequest{Values: map[string]json.RawMessage{}}
	for k, v := range vals {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		req.Values[k] = raw
	}
	return req
}

// importAndWait asks for an import and waits until it is in state want.
func (b *sweepBox) importAndWait(t *testing.T, cl *api.Client, req api.ImportRequest, want string) error {
	t.Helper()
	ctx := context.Background()
	var id string
	testwait.ForErr(t, "the import's request", func() error { // the node has the app's database first
		var err error
		id, err = cl.Import(ctx, "shop", "db", req)
		return err
	})
	b.ids["GET /v1/imports/{id}"] = id
	var st api.ImportStatus
	testwait.For(t, "the import ended", func() bool {
		var err error
		st, err = b.svc.ImportStatus(ctx, b.owner, id)
		return err == nil && st.State != api.ImportPending
	})
	if st.State != want {
		return fmt.Errorf("import %s: %s (%s), want %s", id, st.State, st.Error, want)
	}
	return nil
}

// volumeFile writes a file holding text into the node's directory of the
// volume name, as an app would, and returns its path.
func (b *sweepBox) volumeFile(name, file, text string) (string, error) {
	as := b.docker.last()
	if as == nil {
		return "", errors.New("no assignment")
	}
	for _, v := range as.Volumes {
		if !strings.HasSuffix(v.Path, "/"+name) { // the resource's, by its path
			continue
		}
		dir, err := volume.Dir(b.dataDir, v)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		path := filepath.Join(dir, file)
		return path, os.WriteFile(path, []byte(text), 0o600)
	}
	return "", fmt.Errorf("no volume %s in the assignment", name)
}

// personalToken is a personal API token of p in org with scopes, stored as
// SheerGlass stores one (the hash of a random token).
func (b *sweepBox) personalToken(t *testing.T, p *person, org string, scopes ...string) string {
	t.Helper()
	tok := "sgp_" + randomToken()
	sc := b.st.For(store.NewScope(org, store.AppSet{All: true}))
	if _, err := sc.PutAPIToken(context.Background(), store.APIToken{Hash: hashOf(tok), OrgID: org, AccountID: p.id,
		Kind: "personal", Name: "laptop", Scopes: scopes}); err != nil {
		t.Fatal(err)
	}
	return tok
}

// moveAway moves app to a second organisation (an app moves at most once in
// this release), through the API, as an operator who owns both, and returns
// that operator, signed in there, and a token of it there.
func (b *sweepBox) moveAway(t *testing.T, app string) (*person, string, error) {
	t.Helper()
	ctx := context.Background()
	acme, err := b.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		return nil, "", err
	}
	here := b.signIn(t, "olga", api.DefaultOrg, "")
	if err := b.st.SetAccountOperator(ctx, here.id, true); err != nil {
		return nil, "", err
	}
	there := b.signIn(t, "olga", acme.ID, "")
	hereTok := b.personalToken(t, here, api.DefaultOrg, "admin")
	thereTok := b.personalToken(t, there, acme.ID, "admin")
	if err := b.st.GrantNode(ctx, b.nodeID, acme.ID, "test", time.Now()); err != nil {
		return nil, "", err
	}
	cl := b.client(hereTok)
	var plan *api.MovePlan
	testwait.ForErr(t, "a move's plan", func() error {
		var err error
		plan, err = cl.PlanMove(ctx, app, "acme", "")
		return err
	})
	if _, err := cl.MoveApp(ctx, app, "acme", "", plan.Digest); err != nil {
		return nil, "", fmt.Errorf("to acme: %w", err)
	}
	return there, thereTok, nil
}

// sweepDB is the database TestSecretSweep left, for the tests of its values,
// in keepDir, which outlives each test and goes with the test binary.
var sweepDB, keepDir string

func TestMain(m *testing.M) {
	var err error
	if keepDir, err = os.MkdirTemp("", "sheerglass-sweep-"); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(keepDir)
	os.Exit(code)
}

// Each form, planted in each kind of place the sweep searches, is found: a
// file deep in a folder, a log or an answer, the WAL, and a free page of a
// database, which SQL no longer shows.
func TestSweepFindsPlantedMarkers(t *testing.T) {
	m := Of(`mk<"/+ é>`)
	m.Contain("the spec", []byte("spec holding "+m.Value))
	forms := m.Forms()
	names := map[string]bool{}
	for _, f := range forms {
		names[f.Name] = true
	}
	for _, want := range []string{"as it is", "base64, aligned 0", "base64, aligned 1", "base64, aligned 2",
		"hex", "HEX", "URL-encoded", "URL path-encoded", "JSON-escaped", "SHA-256, hex", "SHA-256, base64",
		"SHA-256 of the spec, hex", "SHA-256 of the spec, first 8 bytes"} {
		if !names[want] {
			t.Errorf("no form %q", want)
		}
	}
	for _, f := range forms {
		t.Run(f.Name, func(t *testing.T) {
			dir := t.TempDir()
			blob := append(append([]byte("prefix:"), f.Bytes...), ":suffix"...)
			if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "a", "b", "file"), blob, 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := m.Search(dir); err != nil || len(got) == 0 {
				t.Errorf("in a file: %v %v", got, err)
			}
			if got := m.Find("log", blob); len(got) == 0 {
				t.Error("in a log or an answer: not found")
			}
			db := filepath.Join(t.TempDir(), "x.db")
			d, err := sql.Open("sqlite", db)
			if err != nil {
				t.Fatal(err)
			}
			d.SetMaxOpenConns(1)
			for _, q := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA secure_delete=OFF`, `CREATE TABLE t (v BLOB)`} {
				if _, err := d.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := d.Exec(`INSERT INTO t VALUES (?)`, blob); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec(`DELETE FROM t`); err != nil {
				t.Fatal(err)
			}
			if got, err := m.Search(db + "-wal"); err != nil || len(got) == 0 {
				t.Errorf("in the WAL: %v %v", got, err)
			}
			if _, err := d.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
				t.Fatal(err)
			}
			var n int
			if err := d.QueryRow(`SELECT COUNT(*) FROM t`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("rows %d %v", n, err)
			}
			d.Close()
			if got, err := m.Search(db); err != nil || len(got) == 0 {
				t.Errorf("in a free page of the file: %v %v", got, err)
			}
		})
	}
	// base64 of the marker inside longer values, at each offset, is found.
	for k := range 6 {
		for _, enc := range []func([]byte) string{b64std, b64url} {
			s := enc(append(bytes.Repeat([]byte{0xA5}, k), append([]byte(m.Value), "tail"...)...))
			if got := m.Find("b64", []byte(s)); len(got) == 0 {
				t.Errorf("base64 at offset %d: not found", k)
			}
		}
	}
}

// TestSweepCoversEveryWrite: each entry of api.WriteSurface is sent the
// marker by TestSecretSweep, or is listed in notSwept with the code that
// keeps the marker out of it; no entry is listed that no longer exists.
func TestSweepCoversEveryWrite(t *testing.T) {
	surface := api.WriteSurface()
	accounted := map[string]string{}
	for _, c := range sweepCalls {
		accounted[c] = "swept"
	}
	for _, g := range notSwept {
		if len(strings.Fields(g.why)) < 6 || !strings.Contains(g.why, "(") {
			t.Errorf("the reason %q names no code that holds it", g.why)
		}
		for _, e := range strings.Split(g.entries, "\n") {
			if e = strings.TrimSpace(e); e == "" {
				continue
			}
			if was, ok := accounted[e]; ok {
				t.Errorf("%s is listed twice (%s)", e, was)
			}
			accounted[e] = g.why
		}
	}
	for _, e := range surface {
		if accounted[e] == "" {
			t.Errorf("%s writes, and is neither swept nor listed with a reason", e)
		}
	}
	for e := range accounted {
		if !slices.Contains(surface, e) {
			t.Errorf("%s is accounted for and is no write any more", e)
		}
	}
}

// openSweepDB opens the database TestSecretSweep left, read-only and raw.
func openSweepDB(t *testing.T) *sql.DB {
	t.Helper()
	if sweepDB == "" {
		t.Fatal("TestSecretSweep left no database: the tests of its values run inside it, after it is kept")
	}
	d, err := sql.Open("sqlite", "file:"+filepath.ToSlash(sweepDB)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// digestSalted is the first digest version whose hashes are salted (Task 33,
// on the branch audit-chain): older entries keep their hashes sealed only.
const digestSalted = 4

// testNoUnsaltedAuditHash (TestSecretSweep/NoUnsaltedAuditHash): in the
// sweep's database every filled audit.hash is of a salted version's entry,
// and no filled prev_hash follows an older version's entry.
func testNoUnsaltedAuditHash(t *testing.T) {
	d := openSweepDB(t)
	rows, err := d.Query(`SELECT org_id, seq, digest_version, hash, prev_hash FROM audit ORDER BY org_id, seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	prevVersion := map[string]int{}
	n := 0
	for rows.Next() {
		var org, hash, prev string
		var seq int64
		var v int
		if err := rows.Scan(&org, &seq, &v, &hash, &prev); err != nil {
			t.Fatal(err)
		}
		n++
		if hash != "" && v < digestSalted {
			t.Errorf("%s entry %d (version %d) has an unsalted hash in the clear", org, seq, v)
		}
		if pv, ok := prevVersion[org]; prev != "" && ok && pv < digestSalted {
			t.Errorf("%s entry %d's prev_hash is the unsalted hash of a version %d entry", org, seq, pv)
		}
		prevVersion[org] = v
	}
	if n == 0 {
		t.Fatal("no audit entry: the sweep wrote nothing")
	}
}

// testColumnValuesMatchTheirKind (TestSecretSweep/ColumnValuesMatchTheirKind):
// in the sweep's database, keyed hashes start with h1., hashes of random
// tokens are 64 hex characters, and encrypted values are in SheerGlass's
// format.
func testColumnValuesMatchTheirKind(t *testing.T) {
	d := openSweepDB(t)
	checked := map[string]int{}
	for table, cs := range store.Columns {
		for col, c := range cs {
			if c.Kind == store.KindPublic {
				continue
			}
			rows, err := d.Query(`SELECT ` + col + ` FROM ` + table + ` WHERE ` + col + ` IS NOT NULL AND ` + col + ` <> ''`)
			if err != nil {
				t.Fatalf("%s.%s: %v", table, col, err)
			}
			for rows.Next() {
				var v []byte
				if err := rows.Scan(&v); err != nil {
					t.Fatal(err)
				}
				checked[c.Kind]++
				switch c.Kind {
				case store.KindKeyedHash:
					if !bytes.HasPrefix(v, []byte("h1.")) {
						t.Errorf("%s.%s: a keyed hash that doesn't start with h1.", table, col)
					}
				case store.KindRandomHash:
					if _, err := hex.DecodeString(string(v)); err != nil || len(v) != 64 {
						t.Errorf("%s.%s: a value that isn't 64 hex characters", table, col)
					}
				case store.KindEncrypted:
					if table != "data_keys" && (len(v) < 3 || v[0] != 'S' || v[1] != 'G' || v[2] < 1 || v[2] > 31) {
						t.Errorf("%s.%s: a value that isn't SheerGlass's format", table, col)
					}
				}
			}
			rows.Close()
		}
	}
	for _, k := range []string{store.KindEncrypted, store.KindRandomHash} {
		if checked[k] == 0 {
			t.Errorf("no value of kind %s was looked at", k)
		}
	}
}

// A marker in a long value is found through SQL wherever it lies, across
// the boundary of two overflow pages too, where the raw file has a pointer
// in the middle of it (review I1).
func TestSearchDBFindsMarkersAcrossPages(t *testing.T) {
	m := New()
	db := filepath.Join(t.TempDir(), "x.db")
	d, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	const rows, stride, length = 700, 7, 6000
	for i := range rows {
		off := i * stride
		v := strings.Repeat("a", off) + m.Value + strings.Repeat("b", length-off)
		if _, err := d.Exec(`INSERT INTO t VALUES (?)`, v); err != nil {
			t.Fatal(err)
		}
	}
	d.Close()
	got, err := m.SearchDB(db)
	if err != nil {
		t.Fatal(err)
	}
	if n := countForm(got, "as it is"); n != rows {
		t.Errorf("SearchDB found %d of %d", n, rows)
	}
	raw, err := m.Search(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the raw file shows the marker in %d places of %d rows (Find reports one a file)", len(raw), rows)
}

func countForm(fs []Finding, form string) int {
	n := 0
	for _, f := range fs {
		if f.Form == form {
			n++
		}
	}
	return n
}
