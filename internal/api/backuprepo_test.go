package api

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// nodeAssignments is every node's stored assignment and generation.
func nodeAssignments(t *testing.T, st *store.Store) map[string]struct {
	a   model.Assignment
	gen int64
} {
	t.Helper()
	ctx := context.Background()
	nodes, err := st.AllNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]struct {
		a   model.Assignment
		gen int64
	}{}
	for _, n := range nodes {
		b, g, err := st.Assignment(ctx, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		var a model.Assignment
		if err := json.Unmarshal(b, &a); err != nil {
			t.Fatal(err)
		}
		out[n.ID] = struct {
			a   model.Assignment
			gen int64
		}{a, g}
	}
	return out
}

// The fixture's targets carry passwords in their URLs: once they are in the
// vault, every node gets the identical URL, and no generation rises.
func TestNodeGetsTheSameURL(t *testing.T) {
	f, _, _ := upgradedServer(t)
	ctx := context.Background()
	org := f.srv.settings.DefaultOrg()
	all := f.st.For(store.NewScope(org, store.AppSet{All: true}))
	snap, err := f.settings.Snapshot(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	withPassword := false
	for _, tg := range snap.Backup.Targets {
		if _, _, ok := settings.SplitRepo(tg.Repo); ok {
			withPassword = true
		}
	}
	if !withPassword {
		t.Fatal("the fixture has no target with a password in its URL")
	}
	nodes, err := f.st.AllNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}
	if _, err := f.srv.recompose(ctx, ids, nil, false); err != nil {
		t.Fatal(err)
	}
	beforeTargets, err := f.srv.backupTargets(ctx, org, snap, false)
	if err != nil {
		t.Fatal(err)
	}
	before := nodeAssignments(t, f.st)
	if moved, err := f.settings.MoveRepoPasswords(ctx, all); err != nil || !moved {
		t.Fatalf("moved %v, %v", moved, err)
	}
	snap, err = f.settings.Snapshot(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.settings.Set(org, snap)
	afterTargets, err := f.srv.backupTargets(ctx, org, snap, false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterTargets, beforeTargets) {
		t.Error("the targets differ")
	}
	if _, err := f.srv.recompose(ctx, ids, nil, false); err != nil {
		t.Fatal(err)
	}
	after := nodeAssignments(t, f.st)
	for id, b := range before {
		if a := after[id]; a.gen != b.gen || !reflect.DeepEqual(a.a, b.a) {
			t.Errorf("node %s: generation %d to %d, or another assignment", id, b.gen, a.gen)
		}
	}
}

// A REPO_PW_ name is the settings' own: the secrets routes refuse it, and the
// API shows the targets with the password masked.
func TestRepoPasswordOnlyThroughSettings(t *testing.T) {
	f, dana, _ := upgradedServer(t)
	ctx := context.Background()
	all := f.st.For(store.NewScope(dana.Org, store.AppSet{All: true}))
	if _, err := f.settings.MoveRepoPasswords(ctx, all); err != nil {
		t.Fatal(err)
	}
	if snap, err := f.settings.Snapshot(ctx, all); err == nil {
		f.srv.settings.Set(dana.Org, snap)
	}
	for _, set := range []func() (string, error){
		func() (string, error) {
			return f.srv.SetSecret(ctx, dana, "_platform", "REPO_PW_0011223344556677", "x")
		},
		func() (string, error) { return f.srv.SetBackupSecret(ctx, dana, "REPO_PW_0011223344556677", "x") },
	} {
		if _, err := set(); err == nil || !strings.Contains(err.Error(), "backup.targets") {
			t.Errorf("err = %v", err)
		}
	}
	snap, err := f.settings.Snapshot(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	var b []byte
	b, _ = json.Marshal(snap.Backup.Targets)
	shown := string(settings.Mask("backup.targets", b))
	for _, tg := range snap.Backup.Targets {
		if _, pw, ok := settings.SplitRepo(tg.Repo); ok && (strings.Contains(shown, pw) || !strings.Contains(shown, settings.RepoPasswordMask)) {
			t.Errorf("shown: %s", shown)
		}
	}
	if strings.Contains(shown, "repo_password_secret") {
		t.Errorf("the secret's name is shown: %s", shown)
	}
}
