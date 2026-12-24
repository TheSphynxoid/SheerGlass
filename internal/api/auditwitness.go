package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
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
	// witnessAsks is how often a node may ask in witnessWindow; its agent asks
	// every quarter of an hour.
	witnessAsks   = 20
	witnessWindow = 10 * time.Minute
	// witnessStale is how long a node may not ask before the page marks it.
	witnessStale = time.Hour
	// witnessSubject is the subject of a node's alert: one for each node and
	// log, whatever entries it names, until it names other entries after
	// witnessAgain.
	witnessSubject = "witness"
	// witnessAgain is how long after its last alert a node's claim of other
	// entries of the same log is told again. Claims that come together are
	// one alert; one that comes later is a new problem.
	witnessAgain = 24 * time.Hour
	// witnessToldMax bounds the entries kept as told, for each node and log:
	// the newest.
	witnessToldMax = 256
)

// witnessToldKey is the state that holds the entries of org's log that
// node's alert has named, so that a restart of the server tells nobody of them
// again, and other entries are told after witnessAgain.
func witnessToldKey(node, org string) string { return "audit/witness/" + node + "/" + org }

// errWitnessTooMany is a node that asks more often than witnessAsks allows.
var errWitnessTooMany = errors.New("this node asks too often; ask again in ten minutes")

// witnessed is how far the nodes said they hold each log, and the entries they
// said the log doesn't have as they saw them, in memory: node id, then
// organisation. Nothing in the database changes it.
type witnessed struct {
	mu     sync.Mutex
	seen   map[string]map[string]witnessSeen
	claims map[string]map[string][]int64
	asks   map[string][]time.Time
}

// allow reports whether node may ask at now, and counts the ask.
func (w *witnessed) allow(node string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.asks == nil {
		w.asks = map[string][]time.Time{}
	}
	recent := slices.DeleteFunc(w.asks[node], func(t time.Time) bool { return now.Sub(t) >= witnessWindow })
	if len(recent) >= witnessAsks {
		w.asks[node] = recent
		return false
	}
	w.asks[node] = append(recent, now)
	return true
}

// claim notes that node says org's log doesn't have entry seq as it saw it; new
// is whether it said so before.
func (w *witnessed) claim(node, org string, seq int64) (claimed []int64, new bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.claims == nil {
		w.claims = map[string]map[string][]int64{}
	}
	if w.claims[node] == nil {
		w.claims[node] = map[string][]int64{}
	}
	cs := w.claims[node][org]
	if !slices.Contains(cs, seq) && len(cs) < maxWitnessConflicts {
		cs = append(cs, seq)
		slices.Sort(cs)
		w.claims[node][org], new = cs, true
	}
	return slices.Clone(cs), new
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
// platform's if the default organisation is one of them; never one of an
// organisation whose approval of the node's key is awaited (unheldOrgs).
func (s *Service) witnessOrgs(ctx context.Context, node string) ([]string, error) {
	grants, err := s.st.NodeGrants(ctx, node)
	if err != nil {
		return nil, err
	}
	if grants, _, err = s.unheldOrgs(ctx, node, grants); err != nil {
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
	now := s.now()
	if !s.audits.witnesses.allow(node, now) {
		return nil, errWitnessTooMany
	}
	orgs, err := s.witnessOrgs(ctx, node)
	if err != nil {
		return nil, err
	}
	known := map[string]int64{}
	for _, k := range in.Known[:min(len(in.Known), maxWitnessKnown)] {
		if slices.Contains(orgs, k.Org) && k.Seq >= 0 {
			known[k.Org] = k.Seq
		}
	}
	s.audits.witnesses.note(node, known, now)
	claimed := map[string][]int64{}
	for _, c := range in.Conflicts[:min(len(in.Conflicts), maxWitnessConflicts)] {
		if !slices.Contains(orgs, c.Org) || c.Seq < 1 || !audit.IsHash(c.Hash) {
			continue
		}
		own, err := s.log.HashAt(ctx, s.systemScope(c.Org), c.Seq)
		if err != nil {
			return nil, err
		}
		if own == c.Hash {
			continue // the node was shown something else, or erred: the log has it
		}
		cs, new := s.audits.witnesses.claim(node, c.Org, c.Seq)
		if new {
			// Before any state of the database is read: nothing written there
			// silences this line.
			log.Printf("sheerglassd: audit: node %s saw entry %d of the log of %s, which the log doesn't have now as the node saw it", nodeName, c.Seq, store.Printed(c.Org))
		}
		claimed[c.Org] = cs
	}
	for _, org := range slices.Sorted(maps.Keys(claimed)) {
		if err := s.witnessAlert(ctx, node, nodeName, org, claimed[org], now); err != nil {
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

// witnessAlert tells org's people (the operators, for the platform's log) that
// node saw entries of the log that it doesn't have as the node saw them: one
// alert for each node and log, which names the entries.
func (s *Service) witnessAlert(ctx context.Context, node, nodeName, org string, seqs []int64, now time.Time) error {
	sc := s.systemScope(org)
	e := notify.Event{Kind: notify.AuditBroken, Org: org, Node: node, NodeName: nodeName, Subject: witnessSubject,
		Severity: notify.Critical, Link: "/audit"}
	which := "this organisation's audit log"
	if org == platformOrg {
		e.Kind, e.Org, e.Box, e.Link = notify.AuditBoxBroken, s.settings.DefaultOrg(), true, "/platform/audit"
		sc = s.systemScope(e.Org)
		which = "the platform's audit log"
	}
	what := "entry " + strconv.FormatInt(seqs[0], 10)
	if len(seqs) > 1 {
		var ns []string
		for _, n := range seqs[:min(len(seqs), 10)] {
			ns = append(ns, strconv.FormatInt(n, 10))
		}
		what = "entries " + strings.Join(ns, ", ")
		if len(seqs) > 10 {
			what += fmt.Sprintf(" and %d more", len(seqs)-10)
		}
	}
	e.Body = fmt.Sprintf("Node %s says that it saw %s of %s, and the log doesn't have them now as the node saw them. "+
		"A backup of the database that was put back (sheerglassd restore, or a rollback) explains that. Otherwise the log was cut back, "+
		"replaced or changed after the node saw it, or the node itself is wrong: a node that was changed or taken over can say this of any log it may see. "+
		"When only this node says so and the server's own check finds nothing, look at the node first. "+
		"The node keeps what it saw in its journal and in the file audit-heads of its state folder "+
		"(`sheerglass-agent audit-heads`), which nothing on this server can change; the Platform audit page shows what the nodes say.", nodeName, what, which)
	if says := s.wentBackSays(org, seqs); says != "" {
		e.Body += "\n\n" + says
	}
	toldKey := witnessToldKey(node, org)
	var told []int64
	if st, ok, err := sc.NotifyStateOf(ctx, toldKey); err != nil {
		return err
	} else if ok {
		_ = json.Unmarshal(st.Data, &told) // unreadable: nothing told
	}
	if !slices.ContainsFunc(seqs, func(n int64) bool { return !slices.Contains(told, n) }) {
		return s.raiseIfDue(ctx, sc, e, now)
	}
	// Other entries than those told: a new problem once the last alert is
	// witnessAgain old, which closes that one. Within that time they are
	// part of the problem told.
	key := throttleKey(e, e.Key())
	st, found, err := sc.NotifyStateOf(ctx, key)
	if err != nil {
		return err
	}
	if !found || !st.Open || now.Sub(st.LastSentAt) >= witnessAgain || st.LastSentAt.After(now) {
		if found && st.Open {
			st.Open = false
			if err := sc.PutNotifyState(ctx, st); err != nil {
				return err
			}
		}
		if err := s.raiseIfDue(ctx, sc, e, now); err != nil {
			return err
		}
	}
	for _, n := range seqs {
		if !slices.Contains(told, n) {
			told = append(told, n)
		}
	}
	slices.Sort(told)
	told = told[max(0, len(told)-witnessToldMax):]
	data, err := json.Marshal(told)
	if err != nil {
		return err
	}
	return sc.PutNotifyState(ctx, store.NotifyState{Key: toldKey, Data: data})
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
	now := s.now()
	var out []PlatformAuditWitness
	for _, n := range nodes {
		orgs := map[string]bool{}
		for org := range w.seen[n.ID] {
			orgs[org] = true
		}
		for org := range w.claims[n.ID] {
			orgs[org] = true
		}
		for org := range orgs {
			name := slug[org]
			if org == platformOrg {
				name = platformOrg
			} else if name == "" {
				continue // gone since
			}
			seen := w.seen[n.ID][org]
			row := PlatformAuditWitness{Node: n.Name, Org: name, Seq: seen.seq, At: seen.at.UTC(), Conflicts: slices.Clone(w.claims[n.ID][org])}
			var last time.Time
			for _, s := range w.seen[n.ID] {
				last = maxTime(last, s.at)
			}
			if len(w.asks[n.ID]) > 0 {
				last = maxTime(last, w.asks[n.ID][len(w.asks[n.ID])-1])
			}
			row.Stale = now.Sub(last) >= witnessStale
			out = append(out, row)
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
	if errors.Is(err, errWitnessTooMany) {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// wentBack is the server's record of the last rollback or restore
// (audit.WentBackFile); ok is false without one, or without a state folder.
func (s *Service) wentBack() (w audit.WentBack, ok bool, err error) {
	if s.atRest.StateDir == "" {
		return audit.WentBack{}, false, nil
	}
	return audit.ReadWentBackOf(s.atRest.StateDir, s.updatePaths.WentBack)
}

// wentBackSays is a sentence on whether the recorded rollback or restore
// explains that entries seqs of org's log are missing, or not as they were; ""
// without a record. It is said beside an alert and never holds one back: the
// record is the server's own word.
func (s *Service) wentBackSays(org string, seqs []int64) string {
	w, ok, err := s.wentBack()
	switch {
	case err != nil:
		return "The server's record of the last rollback or restore (" + audit.WentBackFile + ") can't be read, so nothing says whether one explains this."
	case !ok:
		return ""
	}
	return w.Says(org, seqs)
}

// auditWentBack is the record as far as it concerns org's log, for a proof.
func (s *Service) auditWentBack(org string) *AuditWentBack {
	w, ok, err := s.wentBack()
	if err != nil || !ok {
		return nil
	}
	out := &AuditWentBack{At: w.Time.UTC(), Cause: w.Cause, Carried: w.Carried, Lost: []AuditRange{},
		Confirmed: w.Word == audit.Confirmed, Differs: w.Word == audit.Differs}
	for _, r := range w.Lost {
		if r.Org == org {
			out.Lost = append(out.Lost, AuditRange{From: r.From, To: r.To})
		}
	}
	return out
}
