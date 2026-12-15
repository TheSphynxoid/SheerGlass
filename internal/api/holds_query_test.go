package api

import (
	"strings"
	"testing"
	"time"
)

// TestAgentRepeatedQueryKeyRefused: an approval binds a request's query
// values without their order, while a handler reads a key's first value.
// An agent's request that gives a key twice is refused before it is judged
// or held, so the person never approves a value the handler would not use.
func TestAgentRepeatedQueryKeyRefused(t *testing.T) {
	f := deployedGalerie(t)
	p := putMember(t, f.st, org, "dana", RoleAdmin, false)
	agent := putAgent(t, f.st, org, p.ID, []string{"read", "secrets"}, time.Time{})
	code, _, body := f.call(t, agent.Token, "GET", "/v1/apps/galerie/volumes/media/files?path=public/a.txt&path=private/b.db", "", nil)
	if code != 400 || strings.Contains(body, "approval_required") {
		t.Fatalf("a repeated key: %d %s, want 400 and nothing held", code, body)
	}
	// One value per key is judged as before (copying out is never an agent's).
	code, _, body = f.call(t, agent.Token, "GET", "/v1/apps/galerie/volumes/media/files?path=public/a.txt", "", nil)
	if code != 403 || !strings.Contains(body, CodeAgentRefused) {
		t.Fatalf("one value: %d %s, want 403 %s", code, body, CodeAgentRefused)
	}
}
