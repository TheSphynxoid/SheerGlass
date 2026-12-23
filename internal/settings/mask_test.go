package settings

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const testRepoPassword = "r3po-p4ss"

func TestMaskRepo(t *testing.T) {
	for in, want := range map[string]string{
		"rest:https://user:" + testRepoPassword + "@backup.example.test/repo": "rest:https://user:" + RepoPasswordMask + "@backup.example.test/repo",
		"rest:https://user:a@b@host:8000/":                                    "rest:https://user:" + RepoPasswordMask + "@host:8000/",
		"rest:https://user@backup.example.test/":                              "rest:https://user@backup.example.test/",
		"s3:https://s3.example.com/bucket":                                    "s3:https://s3.example.com/bucket",
		"sftp:backup@backup.example.test:/srv/restic":                         "sftp:backup@backup.example.test:/srv/restic",
		"/mnt/nas/restic":            "/mnt/nas/restic",
		"rest:https://host/path@x:y": "rest:https://host/path@x:y",
	} {
		if got := MaskRepo(in); got != want {
			t.Errorf("MaskRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

func targetsJSON(repo string, price float64) json.RawMessage {
	b, _ := json.Marshal([]map[string]any{{"name": "offsite", "repo": repo, "password_secret": "OFFSITE_PW",
		"offbox": true, "price_per_gb_month": price}})
	return b
}

// A repository URL's password is stored, but the audit entry of the save
// shows it masked, old and new.
func TestTargetsPasswordMaskedInAudit(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	repo := "rest:https://user:" + testRepoPassword + "@backup.example.test/repo"
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": targetsJSON(repo, 0.006)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": targetsJSON(repo, 0.007)}); err != nil {
		t.Fatal(err)
	}
	snap, err := f.s.Snapshot(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Backup.Targets[0].Repo != repo {
		t.Errorf("stored repo = %q, want the password kept", snap.Backup.Targets[0].Repo)
	}
	es := f.entries(t, "default", ActionChange)
	if len(es) != 2 {
		t.Fatalf("%d change entries", len(es))
	}
	for _, e := range es {
		b, _ := json.Marshal(e.Data)
		if strings.Contains(string(b), testRepoPassword) {
			t.Errorf("audit entry #%d carries the repo password: %s", e.Seq, b)
		}
		if !strings.Contains(string(b), RepoPasswordMask) {
			t.Errorf("audit entry #%d does not show the masked repo: %s", e.Seq, b)
		}
	}
}

// A save that sends the targets back as the views show them (password
// masked) keeps the stored password; a masked repo that matches no stored
// target is refused, so the mask is never stored.
func TestTargetsMaskedSaveKeepsPassword(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	repo := "rest:https://user:" + testRepoPassword + "@backup.example.test/repo"
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": targetsJSON(repo, 0.006)}); err != nil {
		t.Fatal(err)
	}
	masked := MaskRepo(repo)
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": targetsJSON(masked, 0.007)}); err != nil {
		t.Fatal(err)
	}
	snap, err := f.s.Snapshot(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Backup.Targets[0]; got.Repo != repo || got.PricePerGBMonth != 0.007 {
		t.Errorf("target = %+v, want the password kept and the price saved", got)
	}
	other := MaskRepo("rest:https://user:x@elsewhere.example.test/repo")
	_, _, err = f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": targetsJSON(other, 0.007)})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "masked password") {
		t.Errorf("a masked repo of another host: err = %v", err)
	}
	if snap, _ := f.s.Snapshot(ctx, allApps(f.st, "default")); snap.Backup.Targets[0].Repo != repo {
		t.Errorf("stored repo = %q after the refusal", snap.Backup.Targets[0].Repo)
	}
}

// A repo URL read leniently (keptIfStored) whose password holds a / as it is
// shows it masked as any other's. A password of digits, then a / (u:2024/x),
// reads as a port and a path would: the text can't tell them apart, so that
// part is masked too, a port with it. A password with an @ before its /, ?
// or # is masked whole, up to the last @ before the host.
func TestLenientRepoPasswordMasked(t *testing.T) {
	for in, want := range map[string]string{
		"rest:https://u:pa/ss@host/r":                      "rest:https://u:" + RepoPasswordMask + "@host/r",
		"rest:https://u:p?w#x@host:8000/r":                 "rest:https://u:" + RepoPasswordMask + "@host:8000/r",
		"rest:https://u:2024/x@host/r":                     "rest:https://u:" + RepoPasswordMask + "@host/r",
		"rest:https://u:2024/x/y@host:8000/r":              "rest:https://u:" + RepoPasswordMask + "@host:8000/r",
		"rest:http://backup.lan:8000/alice@example.com/sg": "rest:http://backup.lan:" + RepoPasswordMask + "@example.com/sg",
		"s3:http://minio.lan:9000/bucket/box@home":         "s3:http://minio.lan:" + RepoPasswordMask + "@home",
		"rest:http://backup.lan:8000/sg":                   "rest:http://backup.lan:8000/sg",
		"rest:https://u:p@ss/x@host/r":                     "rest:https://u:" + RepoPasswordMask + "@host/r",
		"rest:https://u:p@s#s@host":                        "rest:https://u:" + RepoPasswordMask + "@host",
		"rest:https://u:ab?c@d@host":                       "rest:https://u:" + RepoPasswordMask + "@host",
		"rest:https://host/p:x@y":                          "rest:https://host/p:x@y",
	} {
		if got := MaskRepo(in); got != want {
			t.Errorf("MaskRepo(%q) = %q, want %q", in, got, want)
		}
	}
	for _, repo := range []string{"rest:https://u:pa/ss@host/r", "rest:https://u:2024/x@host/r"} {
		v := Mask("backup.targets", targetsJSON(repo, 0))
		pw := repo[strings.Index(repo, "u:")+2 : strings.Index(repo, "@")]
		if strings.Contains(string(v), pw) {
			t.Errorf("the settings view shows the password %q: %s", pw, v)
		}
	}
}
