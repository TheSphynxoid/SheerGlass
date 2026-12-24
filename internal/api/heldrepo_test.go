package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// An agent's save of the backup targets, held, shows the person who
// decides each repository with its credentials masked (a URL's password,
// an rclone connection string's options), where it goes readable; the
// approval is bound to the values themselves.
func TestHeldTargetsSaveShowsNoRepoCredential(t *testing.T) {
	f := newFixture(t, time.Second)
	a := agentOf("acct")
	const pw = "h3ld-r3po-p4ss"
	targets := func(pass string) HeldRequest {
		b, _ := json.Marshal([]map[string]any{
			{"name": "nas", "repo": "rclone::sftp,host=nas.example.test,user=bk,pass=" + pass + ":/srv/restic", "password_secret": "NAS_PW"},
			{"name": "rest", "repo": "rest:https://bk:" + pass + "@backup.example.test/repo", "password_secret": "REST_PW"},
		})
		return held(t, "PUT", "PUT /v1/settings", nil, nil, SettingsRequest{Values: map[string]json.RawMessage{"backup.targets": b}})
	}
	req := targets(pw)
	r := assess(t, f, a, "SaveSettings", req)
	if !r.Risky {
		t.Fatalf("an agent's save of backup.targets is not held: %+v", r)
	}
	masked, hash, err := heldForm(req, r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(masked), pw) {
		t.Errorf("the request shown carries a repository's credential: %s", masked)
	}
	for _, want := range []string{"host=nas.example.test", "@backup.example.test/repo", settings.RepoPasswordMask} {
		if !strings.Contains(string(masked), want) {
			t.Errorf("the request shown lacks %q: %s", want, masked)
		}
	}
	other := targets("an0ther-p4ss")
	if _, h2, err := heldForm(other, assess(t, f, a, "SaveSettings", other)); err != nil || h2 == hash {
		t.Errorf("another credential binds the same approval (%v)", err)
	}
}
