package settings

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// SplitRepo and JoinRepo give back the URL byte for byte.
func TestSplitJoinExact(t *testing.T) {
	for _, c := range []struct{ repo, without, pw string }{
		{"rest:https://u:p@h/", "rest:https://u@h/", "p"},
		{"rest:https://user:s%40cr%3At@backup.example.net:8000/repo", "rest:https://user@backup.example.net:8000/repo", "s%40cr%3At"},
		{"rest:https://user:p@ss:w@rd@h/r", "rest:https://user@h/r", "p@ss:w@rd"},
		{"rest:https://u:p@[2001:db8::1]:8000/", "rest:https://u@[2001:db8::1]:8000/", "p"},
		{"s3:https://key:secret@s3.example.net/bucket", "s3:https://key@s3.example.net/bucket", "secret"},
		{"rest:https://u:p@h?x=1#f", "rest:https://u@h?x=1#f", "p"},
	} {
		without, pw, ok := SplitRepo(c.repo)
		if !ok || without != c.without || pw != c.pw {
			t.Errorf("%q: %q %q %v", c.repo, without, pw, ok)
		}
		if got := JoinRepo(without, pw); got != c.repo {
			t.Errorf("%q: joined to %q", c.repo, got)
		}
	}
	for _, repo := range []string{"sftp:backup@example.net:/srv/restic", "rest:https://h/", "rest:https://user@h/", "rest:https://user:@h/",
		"/srv/sheerglass/backups", "s3:s3.example.net/bucket", "local"} {
		if without, pw, ok := SplitRepo(repo); ok || without != repo || pw != "" {
			t.Errorf("%q has no password, but: %q %q %v", repo, without, pw, ok)
		}
	}
}

func (f storeFixture) rawTargets(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	rows, err := readRows(ctx, allApps(f.st, "default"), f.vault)
	if err != nil {
		t.Fatal(err)
	}
	return string(rows["backup.targets"].stored)
}

func (f storeFixture) repoSecrets(t *testing.T) map[string]string {
	t.Helper()
	ctx := context.Background()
	sc := allApps(f.st, "default")
	ms, err := f.vault.List(ctx, sc, PlatformApp)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, m := range ms {
		if IsRepoPasswordName(m.Name) {
			v, err := f.vault.Resolve(ctx, sc, PlatformApp, m.Name)
			if err != nil {
				t.Fatal(err)
			}
			out[m.Name] = v
		}
	}
	return out
}

func (f storeFixture) save(t *testing.T, v json.RawMessage) error {
	t.Helper()
	_, _, err := f.s.Commit(context.Background(), "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": v})
	return err
}

// The row holds the URL without its password and the name of the vault secret
// that holds it; everything that reads the settings gets the URL as saved.
func TestRepoPasswordInTheVault(t *testing.T) {
	f := newStoreFixture(t)
	repo := "rest:https://user:" + testRepoPassword + "@backup.example.test/repo"
	if err := f.save(t, targetsJSON(repo, 0.006)); err != nil {
		t.Fatal(err)
	}
	raw := f.rawTargets(t)
	if strings.Contains(raw, testRepoPassword) || !strings.Contains(raw, RepoPasswordPrefix) {
		t.Errorf("stored: %s", raw)
	}
	if s := f.repoSecrets(t); len(s) != 1 {
		t.Errorf("vault: %d", len(s))
	}
	snap, err := f.s.Snapshot(context.Background(), allApps(f.st, "default"))
	if err != nil || snap.Backup.Targets[0].Repo != repo || snap.Backup.Targets[0].RepoPasswordSecret != "" {
		t.Errorf("snapshot: %+v, %v", snap.Backup.Targets, err)
	}
}

// A save of the masked value keeps the password and its secret's name.
func TestMaskedSaveKeepsThePassword(t *testing.T) {
	f := newStoreFixture(t)
	repo := "rest:https://user:" + testRepoPassword + "@backup.example.test/repo"
	if err := f.save(t, targetsJSON(repo, 0.006)); err != nil {
		t.Fatal(err)
	}
	before := f.repoSecrets(t)
	if err := f.save(t, targetsJSON(MaskRepo(repo), 0.007)); err != nil {
		t.Fatal(err)
	}
	after := f.repoSecrets(t)
	if len(after) != 1 || len(before) != 1 {
		t.Fatalf("%v %v", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v || v != testRepoPassword {
			t.Error("the password or its name changed")
		}
	}
}

// A new password replaces the stored one under the same name.
func TestNewPasswordReplaces(t *testing.T) {
	f := newStoreFixture(t)
	if err := f.save(t, targetsJSON("rest:https://user:first-pw@backup.example.test/repo", 0)); err != nil {
		t.Fatal(err)
	}
	before := f.repoSecrets(t)
	if err := f.save(t, targetsJSON("rest:https://user:second-pw@backup.example.test/repo", 0)); err != nil {
		t.Fatal(err)
	}
	after := f.repoSecrets(t)
	for k := range before {
		if after[k] != "second-pw" || len(after) != 1 {
			t.Errorf("after: %d secrets", len(after))
		}
	}
	snap, _ := f.s.Snapshot(context.Background(), allApps(f.st, "default"))
	if snap.Backup.Targets[0].Repo != "rest:https://user:second-pw@backup.example.test/repo" {
		t.Error(snap.Backup.Targets[0].Repo)
	}
}

// A target removed, a password taken out of its URL, or the setting reset
// deletes the secret.
func TestRemovedTargetDropsItsPassword(t *testing.T) {
	for name, then := range map[string]json.RawMessage{
		"removed":       json.RawMessage(`[]`),
		"password gone": targetsJSON("rest:https://user@backup.example.test/repo", 0),
		"setting reset": json.RawMessage(`null`),
	} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			if err := f.save(t, targetsJSON("rest:https://user:pw@backup.example.test/repo", 0)); err != nil {
				t.Fatal(err)
			}
			if err := f.save(t, then); err != nil {
				t.Fatal(err)
			}
			if s := f.repoSecrets(t); len(s) != 0 {
				t.Errorf("%d secrets left", len(s))
			}
		})
	}
}

// A person can't name the secret: SheerGlass sets it.
func TestRepoPasswordSecretIsSheerGlasss(t *testing.T) {
	f := newStoreFixture(t)
	b, _ := json.Marshal([]map[string]any{{"name": "offsite", "repo": "rest:https://user@h/", "password_secret": "OFFSITE_PW",
		"repo_password_secret": "REPO_PW_0000000000000000"}})
	if err := f.save(t, b); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "repo_password_secret") {
		t.Errorf("err = %v", err)
	}
}

// A database whose row still holds the password (before v0.20.0): the first
// start moves it into the vault, once; run again it changes nothing, and the
// settings read the same before and after.
func TestRepoPasswordMoved(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	sc := allApps(f.st, "default")
	repo := "rest:https://user:" + testRepoPassword + "@backup.example.test/repo"
	if err := sc.Tx(ctx, func(in *store.Scoped) error {
		return putRow(ctx, in, "backup.targets", string(targetsJSON(repo, 0)), 1, "old")
	}); err != nil {
		t.Fatal(err)
	}
	before, err := f.s.Snapshot(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		moved, err := f.s.MoveRepoPasswords(ctx, sc)
		if err != nil || moved != (i == 0) {
			t.Fatalf("run %d: moved %v, %v", i, moved, err)
		}
	}
	if raw := f.rawTargets(t); strings.Contains(raw, testRepoPassword) {
		t.Errorf("still in the row: %s", raw)
	}
	after, err := f.s.Snapshot(ctx, sc)
	if err != nil || after.Backup.Targets[0].Repo != before.Backup.Targets[0].Repo {
		t.Errorf("the settings read differently: %v", err)
	}
	if len(f.repoSecrets(t)) != 1 {
		t.Error("not one secret")
	}
}

// A password with /, ? or # as they are can't be told from the URL's path:
// refused, asking for percent-encoding, and the repo isn't echoed.
func TestUnencodedPasswordRefused(t *testing.T) {
	f := newStoreFixture(t)
	for _, pw := range []string{"pa/ss", "pa?ss", "pa#ss"} {
		err := f.save(t, targetsJSON("rest:https://user:"+pw+"@backup.example.test/repo", 0))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "percent-encode") || strings.Contains(err.Error(), pw) {
			t.Errorf("%q: %v", pw, err)
		}
	}
	if err := f.save(t, targetsJSON("rest:https://user:pa%2Fss@backup.example.test/repo", 0)); err != nil {
		t.Errorf("an encoded one: %v", err)
	}
}

// A repo URL that could be shown with another host than the one backups go
// to is refused: one with a password and an @ after its host, and one that
// doesn't parse (a user name with an @, a password with a /). Neither the
// repo nor its password is echoed. An @ after the host without a password,
// or percent-encoded, is taken.
func TestRepoURLReadForOneHostOnly(t *testing.T) {
	f := newStoreFixture(t)
	for _, repo := range []string{
		"rest:https://u:pw-one@evil.example/x@backup.company.example/repo",
		"rest:https://u:pw-two@host.example/a@b",
		"rest:https://me@corp.example:pw-three/cd@host.example/r",
		"s3:https://u:pw-four@minio.example/bucket@x",
	} {
		err := f.save(t, targetsJSON(repo, 0))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "percent-encode") || strings.Contains(err.Error(), "pw-") ||
			strings.Contains(err.Error(), "example") {
			t.Errorf("%q: %v", repo, err)
		}
	}
	for _, repo := range []string{
		"rest:https://u@host.example/a@b",
		"rest:https://u:pw@host.example/a%40b",
		"rest:https://me%40corp.example:p%2Fw@host.example:8000/r",
		"sftp:backup@example.com:/srv/restic",
	} {
		if err := f.save(t, targetsJSON(repo, 0)); err != nil {
			t.Errorf("%q: %v", repo, err)
		}
	}
}

// A move that fails at its last step leaves the row and the vault as they
// were.
func TestRepoPasswordMoveFailsWhole(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	sc := allApps(f.st, "default")
	repo := "rest:https://user:" + testRepoPassword + "@backup.example.test/repo"
	if err := sc.Tx(ctx, func(in *store.Scoped) error {
		return putRow(ctx, in, "backup.targets", string(targetsJSON(repo, 0)), 1, "old")
	}); err != nil {
		t.Fatal(err)
	}
	before := f.rawTargets(t)
	old := moveHook
	t.Cleanup(func() { moveHook = old })
	moveHook = func() error { return errors.New("stopped before the row") }
	if _, err := f.s.MoveRepoPasswords(ctx, sc); err == nil {
		t.Fatal("no error")
	}
	if f.rawTargets(t) != before || len(f.repoSecrets(t)) != 0 {
		t.Error("the row or the vault changed")
	}
}
