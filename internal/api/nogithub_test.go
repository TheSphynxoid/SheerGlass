package api

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testnet"
)

// TestMain keeps this package's tests off GitHub: http.DefaultTransport
// (which the repository lookup and any client given no transport use)
// refuses every GitHub host before any packet leaves.
func TestMain(m *testing.M) {
	testnet.RefuseGitHub()
	os.Exit(m.Run())
}

func TestNoRealGitHubInTests(t *testing.T) {
	for _, host := range []string{"github.com", "api.github.com", "token.actions.githubusercontent.com"} {
		if _, err := http.Get("https://" + host + "/"); err == nil || !strings.Contains(err.Error(), "real GitHub host") {
			t.Errorf("GET https://%s/: err = %v, want the test transport's refusal", host, err)
		}
	}
}
