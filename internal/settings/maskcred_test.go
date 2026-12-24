package settings

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Every credential a repository string can carry is masked where it is
// shown: an rclone connection string's options (pass, key, token, secret
// and any other but the few that only say where it goes), with quotes and
// a URL in them; a password in an sftp repository's user part; a URL's
// query and fragment. Where it goes stays readable.
func TestMaskRepoHidesEveryCredential(t *testing.T) {
	m := RepoPasswordMask
	for in, want := range map[string]string{
		"rclone::sftp,host=nas.lan,user=bk,pass=" + testRepoPassword + ":/srv/restic":                                  "rclone::sftp,host=nas.lan,user=bk,pass=" + m + ":/srv/restic",
		"rclone:nas,pass=" + testRepoPassword + ":/srv":                                                                "rclone:nas,pass=" + m + ":/srv",
		"rclone::b2,account=0012ab,key=" + testRepoPassword + ":bucket/sg":                                             "rclone::b2,account=" + m + ",key=" + m + ":bucket/sg",
		"rclone::s3,provider=Minio,endpoint=minio.lan,secret_access_key=" + testRepoPassword + ",access_key_id=AK:b/p": "rclone::s3,provider=Minio,endpoint=minio.lan,secret_access_key=" + m + ",access_key_id=" + m + ":b/p",
		`rclone::sftp,host=h,pass="a,b:` + testRepoPassword + `":/p`:                                                   "rclone::sftp,host=h,pass=" + m + ":/p",
		`rclone::sftp,host=h,pass='it''s:` + testRepoPassword + `',user=u:/p`:                                          "rclone::sftp,host=h,pass=" + m + ",user=u:/p",
		`rclone::sftp,host=h,pass="` + testRepoPassword:                                                                "rclone::sftp,host=h,pass=" + m,
		`rclone::webdav,url='https://u:` + testRepoPassword + `@dav.example.test/x',vendor=other:/p`:                   `rclone::webdav,url='https://u:` + m + `@dav.example.test/x',vendor=` + m + `:/p`,
		"rclone::sftp,host=h,key_pem=" + testRepoPassword + ",Token=" + testRepoPassword + ":/p":                       "rclone::sftp,host=h,key_pem=" + m + ",Token=" + m + ":/p",
		"rclone:remote:bucket/path":                     "rclone:remote:bucket/path",
		"rclone::local:/mnt/restic":                     "rclone::local:/mnt/restic",
		"sftp:bk:" + testRepoPassword + "@nas.lan:/srv": "sftp:bk:" + m + "@nas.lan:/srv",
		"sftp:bk@nas.lan:/srv":                          "sftp:bk@nas.lan:/srv",
		"rest:https://backup.example.test/repo?token=" + testRepoPassword + "&x=" + testRepoPassword: "rest:https://backup.example.test/repo?token=" + m + "&x=" + m,
		"rest:https://u:" + testRepoPassword + "@backup.example.test/repo?" + testRepoPassword:       "rest:https://u:" + m + "@backup.example.test/repo?" + m,
		"s3:https://s3.example.test/bucket#" + testRepoPassword:                                      "s3:https://s3.example.test/bucket#" + m,
		"s3:https://s3.example.test/bucket":                                                          "s3:https://s3.example.test/bucket",
	} {
		got := MaskRepo(in)
		if got != want {
			t.Errorf("MaskRepo(%q) = %q, want %q", in, got, want)
		}
		if strings.Contains(got, testRepoPassword) {
			t.Errorf("MaskRepo(%q) shows the credential: %q", in, got)
		}
	}
}

// A save that sends an rclone repository back as the views show it keeps
// the stored one, and the audit entry of a save never shows its options'
// credentials.
func TestRcloneRepoMaskedInViewAuditAndSave(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	repo := "rclone::sftp,host=nas.lan,user=bk,pass=" + testRepoPassword + ":/srv/restic"
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": targetsJSON(repo, 0.006)}); err != nil {
		t.Fatal(err)
	}
	if v := Mask("backup.targets", targetsJSON(repo, 0.006)); strings.Contains(string(v), testRepoPassword) {
		t.Errorf("the settings view shows the rclone password: %s", v)
	}
	if _, _, err := f.s.Commit(ctx, "owner", allApps(f.st, "default"), map[string]json.RawMessage{"backup.targets": targetsJSON(MaskRepo(repo), 0.007)}); err != nil {
		t.Fatal(err)
	}
	snap, err := f.s.Snapshot(ctx, allApps(f.st, "default"))
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Backup.Targets[0]; got.Repo != repo || got.PricePerGBMonth != 0.007 {
		t.Errorf("target = %+v, want the stored repo kept and the price saved", got)
	}
	for _, e := range f.entries(t, "default", ActionChange) {
		b, _ := json.Marshal(e.Data)
		if strings.Contains(string(b), testRepoPassword) {
			t.Errorf("audit entry #%d carries the rclone password: %s", e.Seq, b)
		}
	}
}
