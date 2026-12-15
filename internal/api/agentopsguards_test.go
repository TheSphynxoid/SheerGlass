package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// TestAgentOpsPathsNeverLogSecrets is TestOAuthPathsNeverLogSecrets for
// the paths Release 2 added (the plan's Global Constraint: every new path
// joins it): an agent proposes with a vault value in its diagnosis and an
// action's why and a secret pipe, its person refuses a wrong
// authenticator code and then approves, the worker dispatches the
// actions, and the agent reads the app's logs and its diagnosis with the
// vault value in a log line. Neither the server log, nor any audit entry,
// nor the stored proposal, nor any answer the agent got carries the
// value, the code or the agent's token.
func TestAgentOpsPathsNeverLogSecrets(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ctx := context.Background()
	d := newDecideFixture(t)
	f, svc := d.f, d.f.srv.Service()
	const wrongCode = "918273"
	secrets := []string{runExtraSecret, wrongCode, d.agent.Token, d.agent.Refresh}
	var answers strings.Builder

	// Propose: the value in the diagnosis and a why, a pipe from EXTRA.
	pipe := ProposedAction{Method: "PUT", Path: "/v1/apps/galerie/secrets/COPY",
		Body: json.RawMessage(`{"from":"galerie/EXTRA"}`), Why: "copy " + runExtraSecret}
	code, body := propose(t, f, d.agent.Token, "galerie", proposeBody(t, "logs show "+runExtraSecret, runNightly("it printed "+runExtraSecret), pipe))
	answers.WriteString(body)
	var p ProposalView
	if code != 201 || json.Unmarshal([]byte(body), &p) != nil {
		t.Fatalf("propose = %d %s", code, body)
	}
	// Decide: a token with no session and a wrong code, then the session.
	tok := d.dana
	tok.SessionHash, tok.TokenHash = "", "th-dana"
	if _, err := svc.DecideProposal(ctx, tok, p.ID, DecideRequest{Approve: []int{0, 1}, Code: wrongCode}); err == nil {
		t.Fatal("a wrong code decided the proposal")
	} else {
		answers.WriteString(err.Error())
	}
	d.approveAll(t, p)
	// The worker dispatches both actions.
	for range 3 {
		work(t, f)
	}
	sp := stored(t, f, p.ID)
	if s := storedStates(sp); s[1] != store.ProposalDone {
		t.Fatalf("the pipe action did not run: %v", s)
	}
	pv, err := svc.ProposalByID(ctx, d.dana, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal([]any{sp, pv})
	answers.Write(b)

	// The agent's logs and diagnosis, with the value in a log line.
	line := lineAt(time.Now().Add(-time.Minute), "token "+runExtraSecret) + "\n"
	for _, path := range []string{"/v1/apps/galerie/logs?since=1h", "/v1/apps/galerie/diagnose"} {
		done := make(chan string, 1)
		go func() {
			code, _, out := f.call(t, d.agent.Token, "GET", path, "", nil)
			if code != 200 {
				t.Errorf("GET %s = %d %s", path, code, out)
			}
			done <- out
		}()
		r := nextLogs(t, f.node, f.nodeID)
		if err := <-answerAsync(f.node, f.nodeID, r.ID, strings.NewReader(line)); err != nil {
			t.Fatal(err)
		}
		select {
		case out := <-done:
			if !strings.Contains(out, "token ") {
				t.Errorf("GET %s did not reach the log line: %s", path, out)
			}
			answers.WriteString(out)
		case <-time.After(10 * time.Second):
			t.Fatalf("GET %s did not end", path)
		}
	}

	var trail strings.Builder
	rows, err := store.Unscoped(f.st, "test").QueryContext(ctx, `SELECT org_id||' '||actor||' '||action||' '||target||' '||data FROM audit`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		trail.WriteString(s + "\n")
	}
	rows.Close()
	for _, want := range []string{"proposal.create", "approval.reauth.refused", "proposal.decide"} {
		if !strings.Contains(trail.String(), want) {
			t.Errorf("the scenario did not reach %s", want)
		}
	}
	for _, s := range secrets {
		for _, v := range []string{s, hashToken(s)} {
			if strings.Contains(logs.String(), v) {
				t.Errorf("server log carries a secret (%d chars)", len(s))
			}
			if strings.Contains(trail.String(), v) {
				t.Errorf("audit log carries a secret (%d chars)", len(s))
			}
			if strings.Contains(answers.String(), v) {
				t.Errorf("an answer carries a secret (%d chars)", len(s))
			}
		}
	}
}
