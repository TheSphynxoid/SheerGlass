package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// accessServer fakes galerie's access routes on h: web is everybody from
// the file until set; api has a dashboard list. The bodies are read into
// the server's own request type, whose decoding checks a list as the
// server does. changes holds each change made ("set ...", "clear"),
// never a dry run.
type accessServer struct {
	mu      sync.Mutex
	web     *[]api.AccessEntry // nil: everybody, the file's
	changes []string
	// refuse, when set, answers the change (not its plan) with this
	// status, code and message.
	refuse *api.ErrorBody
	status int
	// held answers the first change with approval_required, then wants
	// the ticket.
	held bool
	// gen counts the changes of web's list: its digest is web-<gen>. froms
	// holds the from each change was sent with; one that is not the
	// digest now is refused, plan_changed.
	gen   int
	froms []string
	// meddleAfterPlan: once a dry run is answered, another person changes
	// the list, between the plan and the change.
	meddleAfterPlan bool
}

// meddle is another person's change of web's list.
func (s *accessServer) meddle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meddleLocked()
}

func (s *accessServer) meddleLocked() {
	l := []api.AccessEntry{{IPs: []string{"192.0.2.0/24"}}}
	s.web = &l
	s.gen++
}

var gateList = []api.AccessEntry{{IPs: []string{"203.0.113.0/24"}}, {Token: "GATE", Header: "X-Gate"}}

func (s *accessServer) webAccess() api.ServiceAccess {
	a := api.ServiceAccess{Service: "web", Domain: "galerie.example.net", Everybody: true, FileEverybody: true, FileAllow: []api.AccessEntry{}, Allow: []api.AccessEntry{}}
	if s.web != nil {
		a.Everybody, a.Allow, a.Overridden = false, *s.web, true
	}
	a.Digest = fmt.Sprintf("web-%d", s.gen)
	return a
}

func toSpec(l []api.AccessEntry) []spec.AllowEntry {
	if l == nil {
		return nil
	}
	out := []spec.AllowEntry{}
	for _, e := range l {
		out = append(out, spec.AllowEntry{IPs: e.IPs, Token: e.Token, Header: e.Header})
	}
	return out
}

func serveAccess(t *testing.T, h *harness) *accessServer {
	s := &accessServer{}
	h.mux.HandleFunc("GET /v1/apps/galerie/access", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, []api.ServiceAccess{
			{Service: "api", Domain: "api.example.net", Allow: []api.AccessEntry{{IPs: []string{"198.51.100.0/24", "2001:db8::/48"}}, {Token: "API_GATE"}},
				FileEverybody: true, FileAllow: []api.AccessEntry{}, Overridden: true, Gate: api.GateTokenNotAdmitted},
			s.webAccess(),
		})
	})
	answer := func(w http.ResponseWriter, r *http.Request, to *[]api.AccessEntry, sent, what string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		from := s.webAccess()
		var fl, tl []api.AccessEntry
		if s.web != nil {
			fl = *s.web
		}
		toA := api.ServiceAccess{Service: "web", Domain: from.Domain, Everybody: true, FileEverybody: true}
		if to != nil {
			tl = *to
			toA.Everybody, toA.Allow, toA.Overridden = false, tl, true
		}
		opens, closes := spec.AllowDiff(toSpec(fl), toSpec(tl))
		plan := api.AccessPlan{Service: "web", From: from, To: toA, Opens: append([]string{}, opens...), Closes: append([]string{}, closes...)}
		plan.To.Digest = ""
		if r.URL.Query().Get("dry_run") == "true" {
			writeJSON(w, plan)
			if s.meddleAfterPlan {
				s.meddleAfterPlan = false
				s.meddleLocked()
			}
			return
		}
		s.froms = append(s.froms, sent)
		if s.held && r.Header.Get("Approval") == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "approval_required", "code": api.CodeApprovalRequired,
				"approval_id": "h-1", "approval_url": "/approvals/h-1"})
			return
		}
		if s.refuse == nil && sent != "" && sent != from.Digest {
			s.refuse, s.status = &api.ErrorBody{Error: "who may reach service \"web\" of app \"galerie\" was changed meanwhile, so nothing was changed: it is now " +
				"requests from `192.0.2.0/24`; plan the change again from that", Code: api.CodePlanChanged}, http.StatusConflict
			defer func() { s.refuse = nil }()
		}
		if s.refuse != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(s.status)
			_ = json.NewEncoder(w).Encode(s.refuse)
			return
		}
		s.web = to
		s.gen++
		s.changes = append(s.changes, what)
		writeJSON(w, api.AccessChangeResponse{DeployResponse: api.DeployResponse{DeploymentID: "d-1", Warnings: []string{"web.expose.allow is overridden"}}, Plan: plan})
	}
	h.mux.HandleFunc("PUT /v1/apps/galerie/access/web", func(w http.ResponseWriter, r *http.Request) {
		var req api.ServiceAccessRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, api.ErrorBody{Error: "bad request body: " + err.Error()})
			return
		}
		if req.Everybody {
			answer(w, r, nil, req.From, "set everybody")
			return
		}
		var parts []string
		for _, e := range toSpec(req.Allow) {
			parts = append(parts, e.String())
		}
		l := req.Allow
		answer(w, r, &l, req.From, "set "+strings.Join(parts, " "))
	})
	h.mux.HandleFunc("DELETE /v1/apps/galerie/access/web", func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, nil, r.URL.Query().Get("from"), "clear")
	})
	h.mux.HandleFunc("GET /v1/deployments/d-1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.DeploymentStatus{ID: "d-1", App: "galerie", State: "done"})
	})
	h.mux.HandleFunc("GET /v1/approvals/h-1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.ApprovalStateView{State: "approved"})
	})
	return s
}

func (s *accessServer) made() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.changes)
}

// changesSent are the requests sent that change something (no dry run, no
// read).
func changesSent(h *harness) []string {
	var out []string
	for _, r := range h.sent() {
		if !strings.HasPrefix(r, "GET ") && !strings.Contains(r, "dry_run=true") {
			out = append(out, r)
		}
	}
	return out
}

// access show, set and clear against a temporary server named by --server:
// the plan first, then the change and its redeploy.
func TestAccessCommands(t *testing.T) {
	h := newHarness(t)
	s := serveAccess(t, h)
	run := func(args ...string) int {
		h.reset()
		return h.run(append(args, "--server", h.url)...)
	}

	if code := run("access", "show", "galerie"); code != 0 {
		t.Fatalf("show: exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"web (galerie.example.net)", "everybody", "the spec file's",
		"api (api.example.net)", "ips=198.51.100.0/24+2001:db8::/48", "set in the dashboard",
		"! tokens refused (token-not-admitted): its entries without a token still admit"} {
		if !strings.Contains(out, w) {
			t.Errorf("show lacks %q:\n%s", w, out)
		}
	}
	if code := run("access", "show", "galerie", "web", "--json"); code != 0 {
		t.Fatalf("show --json: exit %d: %s", code, h.stderr)
	}
	var one api.ServiceAccess
	if err := json.Unmarshal(h.stdout.Bytes(), &one); err != nil || one.Service != "web" || !one.Everybody {
		t.Errorf("show web --json = %s (%v)", h.stdout, err)
	}
	if code := run("access", "show", "galerie", "worker"); code != exitNotFound || !strings.Contains(h.stderr.String(), `no exposed service "worker"`) {
		t.Errorf("an unknown service: exit %d: %s", code, h.stderr)
	}

	// set: the plan says what closes, then the change, its warning and its
	// redeploy, followed to the end.
	if code := run("access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24", "--entry", "token=GATE,header=X-Gate", "--yes"); code != 0 {
		t.Fatalf("set: exit %d: %s", code, h.stderr)
	}
	out = h.stdout.String()
	for _, w := range []string{"who may reach galerie/web", "now:   everybody", "after: ips=203.0.113.0/24", "token=GATE,header=X-Gate",
		"closes: everybody not in this list is cut off, live users included", "`203.0.113.0/24`",
		"deployment d-1 started", "warning: web.expose.allow is overridden", "deployment d-1 done"} {
		if !strings.Contains(out, w) {
			t.Errorf("set lacks %q:\n%s", w, out)
		}
	}
	if got := s.made(); !slices.Equal(got, []string{"set ips=203.0.113.0/24 token=GATE,header=X-Gate"}) {
		t.Fatalf("changes = %v", got)
	}

	// Another list: what opens and what closes, as the server says.
	if code := run("access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24+198.51.100.0/24", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("set again: exit %d: %s", code, h.stderr)
	}
	out = h.stdout.String()
	if !strings.Contains(out, "opens: ") || !strings.Contains(out, "`198.51.100.0/24`") || !strings.Contains(out, "closes: ") ||
		!strings.Contains(out, "`GATE`") || strings.Contains(out, "deployment d-1 done") {
		t.Errorf("set again:\n%s", out)
	}

	if code := run("access", "set", "galerie", "web", "--everybody", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("everybody: exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "after: everybody") || !strings.Contains(h.stdout.String(), "opens: opens it to everybody") {
		t.Errorf("everybody:\n%s", h.stdout)
	}
	if code := run("access", "clear", "galerie", "web", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("clear: exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "the spec file's") {
		t.Errorf("clear:\n%s", h.stdout)
	}
	if got := s.made(); len(got) != 4 || got[2] != "set everybody" || got[3] != "clear" {
		t.Errorf("changes = %v", got)
	}

	// A terminal: it asks; no is no.
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return true }
	h.cli.Stdin = strings.NewReader("n\n")
	if code := run("access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24"); code == 0 || len(s.made()) != 4 {
		t.Fatalf("answer no: exit %d, changes %v", code, s.made())
	}
	h.cli.Stdin = strings.NewReader("y\n")
	if code := run("access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24", "--no-wait"); code != 0 || len(s.made()) != 5 {
		t.Fatalf("answer yes: exit %d, changes %v: %s", code, s.made(), h.stderr)
	}
	stdinIsTerminal = func(io.Reader) bool { return false }

	// The server's refusals, plainly and with their exit codes: a list
	// someone replaced meanwhile, and one that can't be read.
	s.refuse, s.status = &api.ErrorBody{Error: "who may reach service \"web\" was changed meanwhile, so nothing was changed: it is now everybody; plan the change again from that",
		Code: api.CodePlanChanged}, http.StatusConflict
	if code := run("access", "set", "galerie", "web", "--entry", "ips=192.0.2.0/24", "--yes"); code != exitConflict {
		t.Errorf("plan_changed: exit %d: %s", code, h.stderr)
	}
	if e := h.stderr.String(); !strings.Contains(e, "was changed meanwhile, so nothing was changed: it is now everybody") ||
		!strings.Contains(e, "sheerglass access show galerie web") {
		t.Errorf("plan_changed says:\n%s", e)
	}
	s.refuse, s.status = &api.ErrorBody{Error: "the stored access override of service \"web\" of app \"galerie\" can't be read: set who may reach it again " +
		"(`sheerglass access set galerie web ...`) or go back to the spec file's (`sheerglass access clear galerie web`)", Code: api.CodeConflict}, http.StatusConflict
	if code := run("access", "set", "galerie", "web", "--entry", "ips=192.0.2.0/24", "--yes"); code != exitConflict ||
		!strings.Contains(h.stderr.String(), "can't be read: set who may reach it again") {
		t.Errorf("unreadable: exit %d: %s", code, h.stderr)
	}
	s.refuse = nil

	// A command given wrongly is a usage error (2); the group alone or an
	// unknown subcommand exits 1, as every group since v0.15.0 does
	// (TestEveryGroupKnowsAnUnknownSubcommand).
	for _, bad := range [][]string{{"access", "show"}, {"access", "set", "galerie", "web"},
		{"access", "set", "galerie", "web", "--everybody", "--entry", "ips=10.0.0.0/8"}, {"access", "set", "galerie"},
		{"access", "clear", "galerie"}, {"access", "clear", "galerie", "web", "--entry", "ips=10.0.0.0/8"}} {
		if code := run(bad...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", bad, code, exitUsage)
		}
	}
	for _, bad := range [][]string{{"access"}, {"access", "move"}} {
		if code := run(bad...); code != exitOther {
			t.Errorf("%v: exit %d, want %d", bad, code, exitOther)
		}
	}
	if len(s.made()) != 5 {
		t.Errorf("changes = %v", s.made())
	}
}

// An agent's change is held: the command says where to approve, waits, and
// sends it again with the person's ticket.
func TestAccessHeldForAnAgent(t *testing.T) {
	approvalPoll = 5 * time.Millisecond
	t.Cleanup(func() { approvalPoll = 0 })
	h := newHarness(t)
	s := serveAccess(t, h)
	s.held = true
	b, _ := json.Marshal(agentFileJSON{AccessToken: ownerToken, RefreshToken: "refresh-1", ExpiresAt: time.Now().Add(24 * time.Hour)})
	if err := os.WriteFile(h.tokenFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stderr.String(), "approval needed: /approvals/h-1") || strings.Contains(h.stdout.String(), "approval needed") {
		t.Errorf("stdout %q, stderr %q", h.stdout, h.stderr)
	}
	if got := s.made(); !slices.Equal(got, []string{"set ips=203.0.113.0/24"}) || !strings.Contains(h.stdout.String(), "deployment d-1 started") {
		t.Errorf("changes %v, out %s", got, h.stdout)
	}
}

// Without --yes and without a terminal to ask on, the plan is printed and
// nothing changes.
func TestAccessPlanWithoutTerminalChangesNothing(t *testing.T) {
	h := newHarness(t)
	s := serveAccess(t, h)
	for _, args := range [][]string{
		{"access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24"},
		{"access", "set", "galerie", "web", "--everybody"},
		{"access", "clear", "galerie", "web"},
	} {
		h.reset()
		if code := h.run(args...); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, h.stderr)
		}
		if out := h.stdout.String(); !strings.Contains(out, "who may reach galerie/web") || !strings.Contains(out, "nothing changed: pass --yes to apply") {
			t.Errorf("%v:\n%s", args, out)
		}
	}
	if len(s.made()) != 0 || len(changesSent(h)) != 0 {
		t.Errorf("changed without --yes: %v, sent %v", s.made(), changesSent(h))
	}
}

// A list the server would refuse is refused before any call, in the
// server's own words, and a value pasted where a condition goes is never
// repeated.
func TestAccessSetRefusesBadEntry(t *testing.T) {
	h := newHarness(t)
	serveAccess(t, h)
	for _, c := range []struct {
		entries []string
		want    string
	}{
		{[]string{"ips=10.0.0.1/8"}, "allow[0].ips: 10.0.0.1/8 has host bits set: write 10.0.0.1/32 for that one address, or 10.0.0.0/8 for the whole range"},
		{[]string{"ips=10.0.0.0/8", ""}, "allow[1] holds no condition: give it ips, token or tailnet"},
		{[]string{"token=GATE,header=Authorization"}, "allow[0].header: leave header out for Authorization: Bearer"},
		{[]string{"ips"}, "allow[0]: part 1 is not condition=value"},
		{[]string{"sk-live-0123456789abcdef0123456789abcdef"}, "allow[0]: part 1 is not condition=value"},
		{[]string{"token=sk-live-0123456789abcdef"}, "allow[0].token is not a secret's name"},
	} {
		h.reset()
		args := []string{"access", "set", "galerie", "web", "--yes"}
		for _, e := range c.entries {
			args = append(args, "--entry", e)
		}
		code := h.run(args...)
		e := h.stderr.String()
		if code != exitUsage || !strings.Contains(e, c.want) || strings.Contains(e, "sk-live") {
			t.Errorf("%v: exit %d: %s", c.entries, code, e)
		}
		if sent := h.sent(); len(sent) != 0 {
			t.Errorf("%v: sent %v", c.entries, sent)
		}
	}
}

// The local refusal is the server's: a real server refuses the same list
// with the same sentence.
func TestAccessRefusalIsTheServers(t *testing.T) {
	h, _ := realServer(t)
	cl := api.NewClient(h.url, "olive-test-token-value")
	for _, entries := range [][]string{{"ips=10.0.0.1/8"}, {"ips=10.0.0.0/8", "header=X-Gate"}, {"token=GATE,header=Cookie"}} {
		h.reset()
		args := []string{"access", "set", "galerie", "web", "--yes", "--server", h.url}
		var list []api.AccessEntry
		for _, e := range entries {
			args = append(args, "--entry", e)
			p := spec.AllowEntry{}
			for _, part := range strings.Split(e, ",") {
				k, v, _ := strings.Cut(part, "=")
				switch k {
				case "ips":
					p.IPs = strings.Split(v, "+")
				case "token":
					p.Token = v
				case "header":
					p.Header = v
				}
			}
			list = append(list, api.AccessEntry{IPs: p.IPs, Token: p.Token, Header: p.Header})
		}
		if code := h.run(args...); code != exitUsage {
			t.Fatalf("%v: exit %d: %s", entries, code, h.stderr)
		}
		local := strings.TrimSpace(strings.TrimPrefix(h.stderr.String(), "sheerglass: "))
		_, err := cl.PlanAccess(context.Background(), "galerie", "web", &api.ServiceAccessRequest{Allow: list})
		if err == nil || !strings.HasSuffix(err.Error(), local) {
			t.Errorf("%v: locally %q; the server says %v", entries, local, err)
		}
	}
}

// app <app> lists who may reach each exposed service: one line per entry,
// in the form access set takes, everybody with none, and why its tokens are
// refused when they are; a server that does not say gets no such lines.
func TestAppShowListsEntries(t *testing.T) {
	h := newHarness(t)
	detail := api.AppDetail{AppSummary: api.AppSummary{Name: "galerie", Status: "running"}, SpecVersion: 3,
		Exposed: []api.ExposedDomain{
			{Service: "api", Domain: "api.example.net", Access: api.ServiceAccess{Service: "api", Domain: "api.example.net", Everybody: true, FileEverybody: true}},
			{Service: "web", Domain: "galerie.example.net", Access: api.ServiceAccess{Service: "web", Domain: "galerie.example.net", Allow: gateList,
				FileEverybody: true, Overridden: true, Gate: api.GateAgentTooOld}},
			{Service: "admin", Domain: "admin.example.net", Access: api.ServiceAccess{Service: "admin", Domain: "admin.example.net", Overridden: true, Unreadable: true}},
		}}
	h.mux.HandleFunc("GET /v1/apps/galerie", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, detail) })
	if code := h.run("app", "galerie"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	lines := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		lines[strings.Join(strings.Fields(l), " ")] = true
	}
	for _, w := range []string{
		"ACCESS",
		"api api.example.net everybody file",
		"web galerie.example.net ips=203.0.113.0/24 dashboard",
		"web galerie.example.net token=GATE,header=X-Gate dashboard",
		"web galerie.example.net ! closed (agent-too-old): the ingress node can't check tokens, so every request gets 403; sheerglass status says what to do dashboard",
		"admin admin.example.net ! unknown: the dashboard's list can't be read (access-unreadable) dashboard",
	} {
		if !lines[w] {
			t.Errorf("app lacks the line %q:\n%s", w, out)
		}
	}

	// An older server tells nothing of who may reach a service.
	for i := range detail.Exposed {
		detail.Exposed[i].Access = api.ServiceAccess{}
	}
	h.reset()
	if code := h.run("app", "galerie"); code != 0 || strings.Contains(h.stdout.String(), "ACCESS") {
		t.Errorf("an older server: exit %d:\n%s", code, h.stdout)
	}
}

func (s *accessServer) sentFroms() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.froms)
}

// A change is sent with the digest of the plan shown (from), with --yes
// too, so that one made by somebody else between the plan and the change is
// refused (exit 5) and changes nothing.
func TestAccessSendsTheShownFrom(t *testing.T) {
	h := newHarness(t)
	s := serveAccess(t, h)
	if code := h.run("access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("set: exit %d: %s", code, h.stderr)
	}
	if code := h.run("access", "clear", "galerie", "web", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("clear: exit %d: %s", code, h.stderr)
	}
	if got := s.sentFroms(); !slices.Equal(got, []string{"web-0", "web-1"}) {
		t.Fatalf("froms sent = %q, want the shown plans' digests", got)
	}
	for _, args := range [][]string{
		{"access", "set", "galerie", "web", "--everybody", "--yes", "--no-wait"},
		{"access", "clear", "galerie", "web", "--yes", "--no-wait"},
	} {
		if args[1] == "clear" {
			s.meddle() // something to clear
		}
		was := len(s.made())
		s.mu.Lock()
		s.meddleAfterPlan = true
		s.mu.Unlock()
		h.reset()
		code := h.run(args...)
		if e := h.stderr.String(); code != exitConflict || !strings.Contains(e, "was changed meanwhile, so nothing was changed") ||
			!strings.Contains(e, "sheerglass access show galerie web") {
			t.Errorf("%v changed meanwhile: exit %d: %s", args, code, e)
		}
		if len(s.made()) != was {
			t.Errorf("%v: changed %v", args, s.made())
		}
	}
}

// meddlingReader is a person who answers yes while somebody else changes
// the list.
type meddlingReader struct {
	s    *accessServer
	done bool
}

func (m *meddlingReader) Read(p []byte) (int, error) {
	if m.done {
		return 0, io.EOF
	}
	m.done = true
	m.s.meddle()
	return copy(p, "y\n"), nil
}

// Asked on a terminal, the command plans again after the answer and sends
// nothing when that plan is not the one shown (exit 5).
func TestAccessReplansAfterTheAnswer(t *testing.T) {
	h := newHarness(t)
	s := serveAccess(t, h)
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return true }
	for _, args := range [][]string{
		{"access", "set", "galerie", "web", "--entry", "ips=203.0.113.0/24", "--no-wait"},
		{"access", "clear", "galerie", "web", "--no-wait"},
	} {
		before := len(changesSent(h))
		h.cli.Stdin = &meddlingReader{s: s}
		h.reset()
		code := h.run(args...)
		if e := h.stderr.String(); code != exitConflict || !strings.Contains(e, "changed while you were asked, so nothing was changed") {
			t.Errorf("%v: exit %d: %s", args, code, e)
		}
		if sent := changesSent(h); len(sent) != before {
			t.Errorf("%v sent a change after the plan moved: %v", args, sent[before:])
		}
	}
}

// A service the app does not expose is not found (exit 3) to set and clear
// as to show.
func TestAccessUnknownServiceIsNotFound(t *testing.T) {
	h := newHarness(t)
	serveAccess(t, h)
	notFound := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(api.ErrorBody{Error: `app "galerie" has no exposed service "worker"`, Code: api.CodeNotFound})
	}
	h.mux.HandleFunc("PUT /v1/apps/galerie/access/worker", notFound)
	h.mux.HandleFunc("DELETE /v1/apps/galerie/access/worker", notFound)
	for _, args := range [][]string{
		{"access", "show", "galerie", "worker"},
		{"access", "set", "galerie", "worker", "--everybody", "--yes"},
		{"access", "clear", "galerie", "worker", "--yes"},
	} {
		h.reset()
		if code := h.run(args...); code != exitNotFound || !strings.Contains(h.stderr.String(), `no exposed service "worker"`) {
			t.Errorf("%v: exit %d: %s", args, code, h.stderr)
		}
	}
}

// access show lists an app's routes with their lists, and names one by
// itself; a routes-only app is no app that "exposes no service".
func TestAccessShowListsRoutes(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/office/access", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.ServiceAccess{})
	})
	h.mux.HandleFunc("GET /v1/apps/office", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AppDetail{Routes: []api.RouteAccess{{Route: "back", Domain: "back.example.com", Port: 9100,
			Allow: []api.AccessEntry{{IPs: []string{"203.0.113.10/32"}}}, Gate: api.GatePortClash}}})
	})
	for _, args := range [][]string{{"access", "show", "office"}, {"access", "show", "office", "back"}} {
		h.reset()
		if code := h.run(append(args, "--server", h.url)...); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, h.stderr)
		}
		out := h.stdout.String()
		for _, w := range []string{"route back (back.example.com, port 9100 of the ingress host)", "ips=203.0.113.10/32",
			"! closed (verify-port-clash)", "the spec file's (routes.back.allow): it changes by the file alone"} {
			if !strings.Contains(out, w) {
				t.Errorf("%v lacks %q:\n%s", args, w, out)
			}
		}
		if strings.Contains(out, "exposes no service") {
			t.Errorf("%v: %s", args, out)
		}
	}
}

// access show <app> <route> --json finds the route, and prints it; without
// a name, --json is the services alone, as the API's answer.
func TestAccessShowRouteJSON(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/office/access", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.ServiceAccess{})
	})
	h.mux.HandleFunc("GET /v1/apps/office", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AppDetail{Routes: []api.RouteAccess{{Route: "back", Domain: "back.example.com", Port: 9100}}})
	})
	if code := h.run("access", "show", "office", "back", "--json", "--server", h.url); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	var got api.RouteAccess
	if err := json.Unmarshal(h.stdout.Bytes(), &got); err != nil || got.Route != "back" || got.Port != 9100 {
		t.Errorf("%v: %s", err, h.stdout)
	}
	h.reset()
	if code := h.run("access", "show", "office", "nope", "--json", "--server", h.url); code != exitNotFound {
		t.Errorf("an unknown name: exit %d: %s", code, h.stderr)
	}
}
