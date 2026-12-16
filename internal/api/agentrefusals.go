package api

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// An agent's deploy that is refused before anybody is asked is recorded as a
// person's refused deploy is, so that an owner sees an agent that keeps
// trying. An agent can try without end, and writes the text it is refused
// for: of each grant, at most maxAgentRefusals are written in an
// agentRefusalWindow, none twice, each cut to maxAuditedRefusal characters.
// The next one after the window says how many were not.
const (
	maxAgentRefusals   = 5
	agentRefusalWindow = 10 * time.Minute
	maxAuditedRefusal  = 300
)

// agentRefusals is what was recorded of each grant, by its id. It is lost
// with the server, and has an entry only for a grant that was refused.
type agentRefusals struct {
	mu     sync.Mutex
	grants map[string]*grantRefusals
}

type grantRefusals struct {
	since  time.Time
	said   map[string]bool
	unsaid int
}

// record reports whether to write what, refused to grant at now, and how many
// were not written in the window before.
func (r *agentRefusals) record(grant, what string, now time.Time) (write bool, unsaid int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.grants[grant]
	if g == nil || now.Sub(g.since) > agentRefusalWindow {
		if g != nil {
			unsaid = g.unsaid
		}
		if r.grants == nil {
			r.grants = map[string]*grantRefusals{}
		}
		g = &grantRefusals{since: now, said: map[string]bool{}}
		r.grants[grant] = g
	}
	if g.said[what] || len(g.said) >= maxAgentRefusals {
		g.unsaid++
		return false, 0
	}
	g.said[what] = true
	return true, unsaid
}

// auditAgentRefusal records that a's deploy of app was refused for msg.
func (s *Service) auditAgentRefusal(ctx context.Context, a Actor, app, msg string) error {
	msg = shorten(msg, maxAuditedRefusal)
	write, unsaid := s.refusals.record(a.GrantID, app+"\x00"+msg, s.now())
	if !write {
		return nil
	}
	data := map[string]any{"error": msg}
	if unsaid > 0 {
		data["not_recorded"] = unsaid
	}
	if _, err := s.log.Append(a.with(ctx), audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "deploy.failed", Target: app, App: app, Data: data}); err != nil {
		return fmt.Errorf("api: audit a refused deploy: %w", err)
	}
	return nil
}
