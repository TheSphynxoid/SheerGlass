package ciauth

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testnet"
)

// TestMain keeps this package's tests off GitHub: http.DefaultTransport
// (which http.DefaultClient and a Verifier given no client use) refuses
// every GitHub host before any packet leaves.
func TestMain(m *testing.M) {
	testnet.RefuseGitHub()
	os.Exit(m.Run())
}

func TestNoRealGitHubInTests(t *testing.T) {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport is %T, want *http.Transport (code clones it)", http.DefaultTransport)
	}
	for _, host := range []string{"github.com", "api.github.com", "token.actions.githubusercontent.com"} {
		t.Run(host, func(t *testing.T) {
			_, err := http.Get("https://" + host + "/")
			if err == nil || !strings.Contains(err.Error(), host) || !strings.Contains(err.Error(), "real GitHub host") {
				t.Errorf("GET https://%s/: err = %v, want a refusal naming the host", host, err)
			}
			conn, err := tr.DialContext(context.Background(), "tcp", host+":443")
			if conn != nil {
				conn.Close()
			}
			if err == nil || !strings.Contains(err.Error(), host) || !strings.Contains(err.Error(), "real GitHub host") {
				t.Errorf("dial %s:443: err = %v, want a refusal naming the host", host, err)
			}
		})
	}
}
