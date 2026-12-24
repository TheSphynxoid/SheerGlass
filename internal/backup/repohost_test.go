package backup

import "testing"

func TestRepoHost(t *testing.T) {
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	for repo, want := range map[string]string{
		"/srv/restic":  "",
		"restic/local": "",
		"rest:http://user:secret@10.99.0.4:8000/repo": "10.99.0.4",
		"rest:https://backup.example.com/":            "backup.example.com",
		"rest:http://[fd00::4]:8000/":                 "fd00::4",
		"sftp:backup@example.com:/srv/restic":         "example.com",
		"sftp:10.0.2.10:/srv":                         "10.0.2.10",
		"sftp://backup@[fd00::5]:2222/srv":            "fd00::5",
		"s3:s3.amazonaws.com/bucket":                  "s3.amazonaws.com",
		"s3:https://minio.lan:9000/bucket":            "minio.lan",
		"s3:10.0.0.9:9000/bucket":                     "10.0.0.9",
		"b2:bucket:path":                              "api.backblazeb2.com",
		"gs:bucket:/path":                             "storage.googleapis.com",
	} {
		got, known := RepoHost(repo, getenv)
		if !known || got != want {
			t.Errorf("%s: %q %v, want %q", repo, got, known, want)
		}
	}
	for _, repo := range []string{"rclone:remote:path", "swift:container:/p", "azure:container:/p", "unknown:x", "rest:", "s3:/bucket"} {
		if got, known := RepoHost(repo, getenv); known {
			t.Errorf("%s: %q told, want unknown", repo, got)
		}
	}
	env["OS_AUTH_URL"] = "https://keystone.lan:5000/v3"
	env["AZURE_ACCOUNT_NAME"] = "acct"
	if h, ok := RepoHost("swift:c:/p", getenv); !ok || h != "keystone.lan" {
		t.Errorf("swift: %q %v", h, ok)
	}
	if h, ok := RepoHost("azure:c:/p", getenv); !ok || h != "acct.blob.core.windows.net" {
		t.Errorf("azure: %q %v", h, ok)
	}
}
