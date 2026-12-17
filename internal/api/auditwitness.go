package api

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
)

// Nodes remember too. Every agent keeps the newest head it saw of each audit log
// that it may see: the logs of the organisations it is granted, and the
// platform's on a node of the default organisation. It asks with numbers only,
// so the answer can't be shaped to what it holds, and checks the links itself.
// A head that a later log doesn't continue stays in its file for good, and it
// tells the server, which raises audit.broken with the node's name, unless its
// own log still has that head.

const (
	// witnessLinks is the most links of one log in an answer: one page.
	witnessLinks = 1000
	// maxWitnessKnown and maxWitnessConflicts bound what a node's request is
	// read of.
	maxWitnessKnown     = 1024
	maxWitnessConflicts = 64
)

// witnessed is how far the nodes said they hold each log, in memory: node id,
// then organisation.
type witnessed struct {
	mu   sync.Mutex
	seen map[string]map[string]witnessSeen
}

type witnessSeen struct {
	seq int64
	at  time.Time
}

func (w *witnessed) note(node string, known map[string]int64, at time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen == nil {
		w.seen = map[string]map[string]witnessSeen{}
	}
	m := map[string]witnessSeen{}
	for org, seq := range known {
		m[org] = witnessSeen{seq, at}
	}
	w.seen[node] = m
}

// witnessOrgs are the logs node may see: its organisations', and the
// platform's if the default organisation is one of them.
func (s *Service) witnessOrgs(ctx context.Context, node string) ([]string, error) {
	grants, err := s.st.NodeGrants(ctx, node)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(grants)
	if slices.Contains(grants, s.settings.DefaultOrg()) {
		out = append(out, platformOrg)
	}
	return out, nil
}

// auditWitness answers a node's request: it notes how far the node holds each
// log, judges its conflicts, and gives each log it may see from what it knows.
func (s *Service) auditWitness(ctx context.Context, node, nodeName string, in AuditWitnessRequest) (*AuditWitnessResponse, error) {
	orgs, err := s.witnessOrgs(ctx, node)
	if err != nil {
		return nil, err
	}
	now := s.now()
	known := map[string]int64{}
	for _, k := range in.Known[:min(len(in.Known), maxWitnessKnown)] {
		if slices.Contains(orgs, k.Org) && k.Seq >= 0 {
			known[k.Org] = k.Seq
		}
	}
	s.audits.witnesses.note(node, known, now)
	for _, c := range in.Conflicts[:min(len(in.Conflicts), maxWitnessConflicts)] {
		if !slices.Contains(orgs, c.Org) || c.Seq < 1 || !audit.IsHash(c.Hash) {
			continue
		}
		if err := s.witnessConflict(ctx, node, nodeName, c, now); err != nil {
			return nil, err
		}
	}
	out := &AuditWitnessResponse{Logs: []AuditProof{}}
	for _, org := range orgs {
		p, err := s.auditProof(ctx, s.systemScope(org), known[org], false)
		if err != nil {
			return nil, err
		}
		p.HeadLine = ""
		out.LogID = p.LogID
		out.Logs = append(out.Logs, *p)
	}
	return out, nil
}

// witnessConflict raises c, unless the log has the head that it claims.
func (s *Service) witnessConflict(ctx context.Context, node, nodeName string, c AuditWitnessConflict, now time.Time) error {
	sc := s.systemScope(c.Org)
	own, err := s.log.HashAt(ctx, sc, c.Seq)
	if err != nil {
		return err
	}
	if own == c.Hash {
		return nil // the node was shown something else, or erred: the log has it
	}
	e := notify.Event{Kind: notify.AuditBroken, Org: c.Org, Node: node, NodeName: nodeName, Subject: fmt.Sprintf("#%d", c.Seq),
		Severity: notify.Critical, Link: "/audit"}
	which := "this organisation's audit log"
	if c.Org == platformOrg {
		e.Kind, e.Org, e.Box, e.Link = notify.AuditBoxBroken, s.settings.DefaultOrg(), true, "/platform/audit"
		sc = s.systemScope(e.Org)
		which = "the platform's audit log"
	}
	if own == "" {
		e.Body = fmt.Sprintf("Node %s saw entry %d of %s, and the log has no such entry now: it was cut back, or replaced by another log, after the node saw it.", nodeName, c.Seq, which)
	} else {
		e.Body = fmt.Sprintf("Node %s saw entry %d of %s with another hash than the log has now: the entries up to it were changed after the node saw them.", nodeName, c.Seq, which)
	}
	e.Body += " The node keeps what it saw in the file audit-heads of its state folder (`sheerglass-agent audit-heads`)."
	if due, _, err := watchDue(ctx, sc, e, now); err != nil || !due {
		return err // told already
	}
	log.Printf("sheerglassd: audit: node %s saw entry %d of the log of %s, which the log doesn't have now", nodeName, c.Seq, c.Org)
	return s.raiseIfDue(ctx, sc, e, now)
}

// auditWitnesses lists how far each node holds each log, by node and
// organisation name.
func (s *Service) auditWitnesses(ctx context.Context, slug map[string]string) ([]PlatformAuditWitness, error) {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, err
	}
	w := &s.audits.witnesses
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []PlatformAuditWitness
	for _, n := range nodes {
		for org, seen := range w.seen[n.ID] {
			name := slug[org]
			if org == platformOrg {
				name = platformOrg
			} else if name == "" {
				continue // gone since
			}
			out = append(out, PlatformAuditWitness{Node: n.Name, Org: name, Seq: seen.seq, At: seen.at.UTC()})
		}
	}
	slices.SortFunc(out, func(a, b PlatformAuditWitness) int {
		return cmp.Or(cmp.Compare(a.Node, b.Node), cmp.Compare(a.Org, b.Org))
	})
	return out, nil
}

// handleAuditWitness answers POST /v1/nodes/{id}/audit-witness.
func (s *Server) handleAuditWitness(w http.ResponseWriter, r *http.Request, p principal) {
	var in AuditWitnessRequest
	if !readJSON(w, r, &in) {
		return
	}
	out, err := s.auditWitness(r.Context(), p.nodeID, p.nodeName, in)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
