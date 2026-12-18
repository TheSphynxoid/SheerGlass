package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// agentNode is a node named name, granted to orgs, that last polled at seen.
func (s *secFixture) agentNode(t *testing.T, name string, seen time.Time, orgs ...string) string {
	t.Helper()
	ctx := context.Background()
	id := "node-" + name
	if err := s.st.UpsertNode(ctx, store.Node{ID: id, Name: name, LastSeen: seen}); err != nil {
		t.Fatal(err)
	}
	for _, o := range orgs {
		if err := s.st.GrantNode(ctx, id, o, "owner", s.now); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// polls makes node poll as version at s.now.
func (s *secFixture) polls(t *testing.T, node, version string) {
	t.Helper()
	if err := s.st.TouchNode(context.Background(), node, s.now); err != nil {
		t.Fatal(err)
	}
	s.svc.follow.seen(nodeKey(node), version, aliveYes, s.now)
}

func (s *secFixture) agentWarnings(t *testing.T) []Warning {
	t.Helper()
	st, err := s.svc.Status(context.Background(), adminOf(org))
	if err != nil {
		t.Fatal(err)
	}
	return warningsOf(st.Warnings, WarnSecurityAgent)
}

// What each kind of agent makes of a server that has no problem itself.
func TestAgentsCount(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, s *secFixture)
		state   string
		agents  int
		warns   int
		says    []string
	}{
		{"as new as the server", func(t *testing.T, s *secFixture) { s.polls(t, s.agentNode(t, "nas", s.now, org), "v0.4.5") }, "not_affected", 0, 0, nil},
		{"older, without the problem", func(t *testing.T, s *secFixture) { s.polls(t, s.agentNode(t, "nas", s.now, org), "v0.3.9") }, "not_affected", 0, 0, nil},
		{"affected", func(t *testing.T, s *secFixture) { s.polls(t, s.agentNode(t, "nas", s.now, org), "v0.4.4") }, "affected", 1, 1,
			[]string{"Node nas: its agent runs v0.4.4, which has a known security problem (high): " + flawTitle + ".", "follows the server by itself", "sheerglass-agent-update"}},
		{"says no version", func(t *testing.T, s *secFixture) { s.polls(t, s.agentNode(t, "nas", s.now, org), "") }, "unknown", 1, 1,
			[]string{"Node nas: its agent does not say which release it runs", "by hand"}},
		{"not heard from since the update", func(t *testing.T, s *secFixture) { s.agentNode(t, "nas", s.now.Add(-5*time.Hour), org) }, "unknown", 1, 1,
			[]string{"Node nas has not been heard from since", "`sheerglass platform nodes revoke nas <org>`"}},
		{"never heard from", func(t *testing.T, s *secFixture) { s.agentNode(t, "nas", time.Time{}, org) }, "unknown", 1, 1,
			[]string{"Node nas has never been heard from"}},
		{"the server has just started", func(t *testing.T, s *secFixture) { s.agentNode(t, "nas", s.now.Add(-time.Minute), org) }, "unknown", 1, 0,
			[]string{"Node nas: SheerGlass has just started, and this node has not polled yet, so it is not known whether its agent has a security problem. Look again in a few minutes."}},
		{"silent, last heard from with the problem", func(t *testing.T, s *secFixture) {
			nas := s.agentNode(t, "nas", s.now.Add(-5*time.Hour), org)
			if err := allApps(s.st, org).PutNotifyState(context.Background(), store.NotifyState{Key: agentVersionKey(nas), Data: []byte("v0.4.4")}); err != nil {
				t.Fatal(err)
			}
		}, "unknown", 1, 1, []string{"Node nas has not been heard from since", "Its agent ran v0.4.4 then.", "Start the node"}},
		{"its token is refused", func(t *testing.T, s *secFixture) {
			nas := s.agentNode(t, "nas", s.now.Add(-5*time.Hour), org)
			s.svc.nodeTokenRefused(nas, s.now.Add(-time.Minute))
		}, "unknown", 1, 1, []string{"Node nas has not been heard from since", "a token this server does not know",
			"sheerglassd join-token --replace nas"}},
		{"newer than the server", func(t *testing.T, s *secFixture) { s.polls(t, s.agentNode(t, "nas", s.now, org), "v0.5.0") }, "affected", 1, 1,
			[]string{"Node nas: its agent runs v0.5.0, which has", "It is not older than the server, so it does not follow it. Upgrade the server to a version without the problem that is newer than the agent's: the agent then follows by itself. If there is none yet, install one without the problem on that node by hand: see"}},
		{"gone, and taken from every organisation", func(t *testing.T, s *secFixture) { s.agentNode(t, "nas", s.now.Add(-5*time.Hour)) }, "not_affected", 0, 0, nil},
		{"in no organisation, and still polling", func(t *testing.T, s *secFixture) { s.polls(t, s.agentNode(t, "nas", s.now), "v0.4.4") }, "affected", 1, 1, nil},
		{"two, the worst first", func(t *testing.T, s *secFixture) {
			s.agentNode(t, "a", s.now.Add(-5*time.Hour), org)
			s.polls(t, s.agentNode(t, "b", s.now, org), "v0.4.4")
		}, "affected", 2, 2, []string{"Node b: its agent runs v0.4.4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSecFixture(t, "v0.4.5", nil)
			s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
			tc.prepare(t, s)
			st, w := s.state(t), s.agentWarnings(t)
			if st.State != tc.state || len(st.Agents) != tc.agents || len(w) != tc.warns || len(st.Fixes) != 0 {
				t.Fatalf("%+v, %+v", st, w)
			}
			for _, want := range tc.says {
				if !strings.Contains(st.Agents[0].Message, want) {
					t.Errorf("no %q in %+v", want, st.Agents[0])
				}
			}
			if len(w) > 0 && w[0].Message != st.Agents[0].Message {
				t.Errorf("status %q, the answer %q", w[0].Message, st.Agents[0].Message)
			}
			if _, check := s.warnings(t); len(check) != 0 {
				t.Errorf("the check is blamed: %+v", check)
			}
		})
	}
}

// An agent with the server's own problem is not listed beside it: it follows.
func TestAgentsOfAnAffectedServer(t *testing.T) {
	s := newSecFixture(t, "v0.4.0", nil)
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	s.polls(t, s.agentNode(t, "nas", s.now, org), "v0.4.0")
	if st := s.state(t); st.State != "affected" || len(st.Fixes) != 1 || len(st.Agents) != 0 {
		t.Errorf("%+v", st)
	}
}

// The alert leaves an agent the time to follow, and security.fixed waits for
// the last one, also for one that has gone silent.
func TestAgentAlert(t *testing.T) {
	s := newSecFixture(t, "v0.4.4", nil)
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	nas := s.agentNode(t, "nas", s.now, org)
	s.polls(t, nas, "v0.4.4")
	step := func(when string, d time.Duration, version string, want ...string) {
		t.Helper()
		s.checkedLater(t, d)
		s.polls(t, s.nodeID, s.svc.version)
		if version != "" {
			s.polls(t, nas, version)
		}
		if got := s.pass(t); !slices.Equal(got, want) {
			t.Errorf("%s: raised %v, want %v", when, got, want)
		}
	}
	step("the server is affected", 0, "v0.4.4", "security.affected:"+flawID)
	s.svc.version = "v0.4.5"
	step("the server is updated, the agent is not", 10*time.Minute, "v0.4.4")
	step("an hour later, the alert is still open", 70*time.Minute, "v0.4.4")
	step("the node goes silent", 2*time.Hour, "")
	restartWatch(s.svc)
	s.svc.follow.nodes = nil
	step("after a restart", 10*time.Minute, "")
	step("the agent has followed", 10*time.Minute, "v0.4.5", "security.fixed:"+flawID)
	// It is off when the server restarts: it was heard from as v0.4.5.
	s.svc.follow.nodes = nil
	step("off since", 5*time.Hour, "")
	if st := s.state(t); st.State != "not_affected" {
		t.Errorf("off since the update: %+v", st)
	}
}

// With no alert open, one comes after agentFollowWait, names the node, and
// none comes for an agent that followed before.
func TestAgentAlertWaits(t *testing.T) {
	for _, follows := range []bool{true, false} {
		s := newSecFixture(t, "v0.4.5", nil)
		s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
		nas := s.agentNode(t, "nas", s.now, org)
		s.polls(t, nas, "v0.4.4")
		for d := time.Duration(0); d < agentFollowWait; d += 10 * time.Minute {
			if got := s.pass(t); len(got) != 0 {
				t.Fatalf("after %s: %v", d, got)
			}
			if d == 30*time.Minute && follows {
				s.polls(t, nas, "v0.4.5")
			} else if !follows || d < 30*time.Minute {
				s.polls(t, nas, "v0.4.4")
			}
			s.checkedLater(t, 10*time.Minute)
		}
		watchAt(t, s.svc, s.now)
		es := pendingOf(t, s.fixture, org, true, "security.affected")
		if follows {
			if len(es) != 0 {
				t.Errorf("followed: %+v", es)
			}
			continue
		}
		if len(es) != 1 || !strings.Contains(es[0].Title, "nas") || strings.Contains(es[0].Title, "this server") ||
			!strings.Contains(es[0].Body, "Node nas: its agent runs v0.4.4") || !strings.Contains(es[0].Body, flawDo) || !strings.Contains(es[0].Body, "The server, SheerGlass v0.4.5, does not have it") {
			t.Errorf("alert: %+v", es)
		}
	}
}

// The default organisation's readers learn no name of a node it is not
// granted, other organisations nothing, and an operator everything.
func TestAgentAudience(t *testing.T) {
	s := newSecFixture(t, "v0.4.5", nil)
	s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
	s.polls(t, s.agentNode(t, "theirs", s.now, s.o1), "v0.4.4")
	s.polls(t, s.agentNode(t, "shared", s.now, org, s.o1), "v0.4.4")
	ctx := context.Background()
	text := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	status := func(a Actor) string {
		st, err := s.svc.Status(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		return text(append(warningsOf(st.Warnings, WarnSecurityAgent), warningsOf(st.Warnings, WarnSecurityProblem)...))
	}
	reader := status(adminOf(org)) + text(s.state(t))
	if strings.Contains(reader, "theirs") || !strings.Contains(reader, "Node shared") || !strings.Contains(reader, "A node of another organisation") {
		t.Errorf("a reader of the default organisation: %s", reader)
	}
	if got := status(adminOf(s.o1)); strings.Contains(got, "agent") {
		t.Errorf("another organisation: %s", got)
	}
	op := adminOf(s.o1)
	op.Operator = true
	if got := status(op); !strings.Contains(got, "theirs") || !strings.Contains(got, "shared") {
		t.Errorf("an operator: %s", got)
	}
}

// A node's poll with a token the server doesn't know is noted for that node,
// and "Start the node" is not what status says of it.
func TestRefusedNodeTokenIsNoted(t *testing.T) {
	f := newFixture(t, time.Second)
	code := nodeCall(t, f, http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment", "sgn_not-a-token-this-server-knows", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("a poll with an unknown token = %d", code)
	}
	if _, ok := f.srv.Service().refusedNodeToken(f.nodeID); !ok {
		t.Error("the refused poll was not noted for the node")
	}
	if code := nodeCall(t, f, http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment", "", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("a poll with no token = %d", code)
	}
}
