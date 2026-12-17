package ui

import (
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// A viewer reads no app logs: neither the sidebar nor an app's own one
// offers Logs, and a direct link answers as for any missing permission. A
// deployer keeps them.
func TestViewerSeesNoLogs(t *testing.T) {
	f := newSecretsFixture(t)
	vera := f.signInAs(t, f.account(t, "vera", api.RoleViewer))
	for _, path := range []string{"/", "/apps/galerie"} {
		if b := f.pageText(t, vera, path); strings.Contains(b, `href="/logs"`) || strings.Contains(b, `href="/apps/galerie/logs"`) {
			t.Errorf("%s offers logs to a viewer", path)
		}
	}
	// What any page needing a permission the session lacks answers.
	want := f.get(t, vera, "/apps/galerie/remove", nil).StatusCode
	for _, path := range []string{"/logs", "/apps/galerie/logs", "/logs/stream?app=galerie&since=1h", "/apps/galerie/logs/stream?service=api&since=1h"} {
		res := f.get(t, vera, path, nil)
		b := body(t, res)
		if res.StatusCode != http.StatusForbidden || res.StatusCode != want || !strings.Contains(b, "logs.read") {
			t.Errorf("%s = %d %.120s (a missing permission elsewhere: %d)", path, res.StatusCode, b, want)
		}
	}
	dee := f.signInAs(t, f.account(t, "dee", api.RoleDeployer))
	if b := f.pageText(t, dee, "/apps/galerie"); !strings.Contains(b, `href="/apps/galerie/logs"`) {
		t.Error("a deployer is not offered the app's logs")
	}
}
