package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Image cleanup, the control plane's side. Each node's agent removes the
// images SheerGlass left behind (Task 16's work, in internal/agent); the
// server tells it when (the cleanup.* settings), what an operator asked
// for ("clean up now" requests, queued until a run answers them) and what
// a rollback needs (the deployment history of the apps on the node), and
// records what each run removed. Nodes are the box's, so all of it is the
// operators': the requests and runs are box-wide records, audited in the
// platform log.

// cleanupHistoryMax is how many of an app's latest deployments the node's
// history lists: cleanup.keep is at most 20.
const cleanupHistoryMax = 20

// cleanupStatusRuns is how many of each node's latest runs CleanupStatus
// shows.
const cleanupStatusRuns = 10

// Bounds on a node's report: what one cleanup run may claim.
const (
	cleanupMaxRemoved  = 10000
	cleanupMaxErrorLen = 2000
	cleanupMaxRefLen   = 512
	cleanupMaxKept     = 32 // reasons an image was kept
	// cleanupRunsKept is how many of a node's latest runs are kept, none
	// older than cleanupKept; its finished requests are kept as long.
	cleanupRunsKept = 100
	cleanupKept     = eventsKept
	// cleanupAuditRemoved is how many removed images the audit entry
	// lists by name; it counts the rest.
	cleanupAuditRemoved = 200
)

// cleanupIDRe is the form of a run's or request's id.
var cleanupIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// cleanupReasonRe is the form of a reason in CleanupResult.Kept.
var cleanupReasonRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// NodeCleanupView is one node's cleanup state for operators: its name, the
// "clean up now" requests still pending, and its latest runs, newest
// first.
type NodeCleanupView struct {
	Node    string                `json:"node"`
	Pending int                   `json:"pending"`
	Runs    []model.CleanupResult `json:"runs"`
}

// CleanupRequested answers a "clean up now": the request's id.
type CleanupRequested struct {
	Request string `json:"request"`
}

func newCleanupRequestID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "cr-" + hex.EncodeToString(b), nil
}

// RequestCleanup queues a "clean up now" of the node named node and
// returns the request's id. The node's agent runs it at its next check,
// whatever its disk, under the node's work lock; a request is never
// refused because a run is busy: it stays queued until a run answers it.
// Never an agent's: nodes are the box's.
func (s *Service) RequestCleanup(ctx context.Context, a Actor, node string) (string, error) {
	if err := refuseAgent(a, "RequestCleanup"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return "", err
	}
	nodeID, err := s.st.NodeIDByName(ctx, node)
	if errors.Is(err, store.ErrNotFound) {
		return "", serviceErr(KindNotFound, "no node named %q", node)
	}
	if err != nil {
		return "", err
	}
	id, err := newCleanupRequestID()
	if err != nil {
		return "", err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.PutCleanupRequest(ctx, id, nodeID, a.Name, s.now()); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "cleanup.request",
			Target: nodeID, Data: map[string]any{"node": node, "request": id}})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: request cleanup: %w", err)
	}
	return id, nil
}

// CleanupStatus lists every node's cleanup state: its pending requests
// and its latest runs, with the images they removed. The read is audited
// in the platform log, as the operators' other reads across the box are.
func (s *Service) CleanupStatus(ctx context.Context, a Actor) ([]NodeCleanupView, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: cleanup status: %w", err)
	}
	out := make([]NodeCleanupView, 0, len(nodes))
	for _, n := range nodes {
		pending, err := s.st.PendingCleanupRequests(ctx, n.ID)
		if err != nil {
			return nil, fmt.Errorf("api: cleanup status: %w", err)
		}
		runs, err := s.st.CleanupRuns(ctx, n.ID, cleanupStatusRuns)
		if err != nil {
			return nil, fmt.Errorf("api: cleanup status: %w", err)
		}
		out = append(out, NodeCleanupView{Node: n.Name, Pending: len(pending), Runs: runs})
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "platform.cleanup", Target: platformOrg,
		Data: map[string]any{"method": "CleanupStatus", "nodes": len(out)}}); err != nil {
		return nil, fmt.Errorf("api: cleanup status: %w", err)
	}
	return out, nil
}

// cleanupOrders is what node nodeID's agent reads before it cleans up: the
// box's policy (server settings) and the node's pending requests.
func (s *Service) cleanupOrders(ctx context.Context, nodeID string) (model.CleanupOrders, error) {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil {
		return model.CleanupOrders{}, err
	}
	reqs, err := s.st.PendingCleanupRequests(ctx, nodeID)
	if err != nil {
		return model.CleanupOrders{}, err
	}
	return model.CleanupOrders{
		Policy:   model.CleanupPolicy{Time: snap.Cleanup.Time, Threshold: snap.Cleanup.Threshold, Keep: snap.Cleanup.Keep},
		Requests: reqs,
	}, nil
}

// cleanupHistory is the deployment history of the apps with a fragment on
// nc's node, in the organisations it is granted to: per (organisation,
// app, service), the image ref each of the app's latest done deployments
// (at most cleanupHistoryMax) named, newest first, and apart from them those
// of its running ones. A service's ref is the
// image the deployment was given (a build's, by digest), else the spec's
// image at the deployment's spec version; a postgres resource's is its
// version's image, under "resource:<name>" as the agent records it. An
// app with a deployment whose spec is gone or no longer parses is also
// listed in Incomplete, so the agent keeps all its images (fail closed);
// each such spec version is logged once, by name only. An app no longer on
// the node is not listed: its old images stay where they are.
func (s *Service) cleanupHistory(ctx context.Context, nc *store.NodeScoped) (model.CleanupPlanInput, error) {
	in := model.CleanupPlanInput{History: []model.ImageHistory{}, Incomplete: []model.AppRef{}}
	ds, err := nc.NodeDeployments(ctx, cleanupHistoryMax)
	if err != nil {
		return in, err
	}
	type key struct{ org, app, service string }
	byKey := map[key]*model.ImageHistory{}
	for _, d := range ds { // newest first within each app
		refs := map[string]string{}
		if sp, err := spec.Parse(d.Spec); err == nil && len(d.Spec) > 0 {
			for name, svc := range sp.Services {
				if svc.Image != "" {
					refs[name] = svc.Image
				}
			}
			for name, r := range sp.Resources {
				if r.Postgres != "" {
					refs["resource:"+name] = postgres.Image(r.Postgres)
				}
			}
		} else {
			if app := (model.AppRef{Org: d.Org, App: d.App}); !slices.Contains(in.Incomplete, app) {
				in.Incomplete = append(in.Incomplete, app)
			}
			if _, seen := s.badSpecs.LoadOrStore(fmt.Sprintf("%s/%s/%d", d.Org, d.App, d.SpecVersion), true); !seen {
				// The parse error may quote the spec: it is left out.
				log.Printf("sheerglassd: cleanup: spec version %d of app %s in organisation %s (deployment %s) cannot be read: cleanup keeps every image of the app",
					d.SpecVersion, d.App, d.Org, d.ID)
			}
		}
		for svc, img := range d.Images {
			if img != "" {
				refs[svc] = img
			}
		}
		for _, svc := range slices.Sorted(maps.Keys(refs)) {
			k := key{d.Org, d.App, svc}
			h := byKey[k]
			if h == nil {
				h = &model.ImageHistory{Org: d.Org, App: d.App, Service: svc, Refs: []string{}}
				byKey[k] = h
			}
			if d.Running {
				h.Running = append(h.Running, refs[svc])
				continue
			}
			h.Refs = append(h.Refs, refs[svc])
		}
	}
	for _, h := range byKey {
		in.History = append(in.History, *h)
	}
	slices.SortFunc(in.History, func(a, b model.ImageHistory) int {
		return strings.Compare(a.Org+"\x00"+a.App+"\x00"+a.Service, b.Org+"\x00"+b.App+"\x00"+b.Service)
	})
	return in, nil
}

// checkCleanupResult refuses a report no cleanup run makes.
func checkCleanupResult(r *model.CleanupResult) error {
	if !cleanupIDRe.MatchString(r.RunID) {
		return errors.New("run_id must be 1 to 64 letters, digits, dots, dashes or underscores")
	}
	if r.RequestID != "" && !cleanupIDRe.MatchString(r.RequestID) {
		return errors.New("request_id must be 1 to 64 letters, digits, dots, dashes or underscores")
	}
	if len(r.Removed) > cleanupMaxRemoved {
		return fmt.Errorf("a run removes at most %d images", cleanupMaxRemoved)
	}
	if r.FreedBytes < 0 {
		return errors.New("freed_bytes must not be negative")
	}
	for _, ri := range r.Removed {
		if ri.Ref == "" || len(ri.Ref) > cleanupMaxRefLen || len(ri.ID) > cleanupMaxRefLen || ri.SizeBytes < 0 {
			return errors.New("each removed image needs a ref and an id of at most 512 bytes and a size not negative")
		}
	}
	if len(r.Kept) > cleanupMaxKept {
		return fmt.Errorf("kept has at most %d reasons", cleanupMaxKept)
	}
	for reason, n := range r.Kept {
		if !cleanupReasonRe.MatchString(reason) || n < 0 {
			return errors.New("each reason in kept must be lower case letters, digits or underscores, with a count not negative")
		}
	}
	if r.OK {
		r.Error = ""
	}
	return nil
}

// recordCleanup stores node nodeID's cleanup run r, finishes the request
// it answers (the node's own only: another node's id is KindNotFound and
// nothing changes), audits cleanup.run in the platform log, and on a
// failed run raises cleanup.failed to the operators with the agent's
// error, redacted of the node's secret values and then cut to
// cleanupMaxErrorLen. A run already recorded (a retried report) changes nothing.
func (s *Service) recordCleanup(ctx context.Context, nodeID, nodeName, actor string, r model.CleanupResult) error {
	now := s.now()
	if r.Finished.IsZero() {
		r.Finished = now
	}
	if r.Started.IsZero() {
		r.Started = r.Finished
	}
	errDup := errors.New("already recorded")
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		if r.RequestID != "" {
			if err := tx.FinishCleanupRequest(ctx, nodeID, r.RequestID, now); errors.Is(err, store.ErrNotFound) {
				return serviceErr(KindNotFound, "no cleanup request %q for this node", r.RequestID)
			} else if err != nil {
				return err
			}
		}
		r.Error = s.redactNodeError(ctx, tx, nodeID, r.Error)
		if cut := cleanupMaxErrorLen; len(r.Error) > cut {
			for cut > 0 && !utf8.RuneStart(r.Error[cut]) {
				cut--
			}
			r.Error = r.Error[:cut]
		}
		switch err := tx.PutCleanupRun(ctx, nodeID, r); {
		case errors.Is(err, store.ErrExists):
			return errDup
		case errors.Is(err, store.ErrNotFound):
			return serviceErr(KindNotFound, "no cleanup run %q for this node", r.RunID)
		case err != nil:
			return err
		}
		if err := tx.PruneCleanup(ctx, nodeID, cleanupRunsKept, now.Add(-cleanupKept)); err != nil {
			return err
		}
		removed := make([]map[string]any, 0, min(len(r.Removed), cleanupAuditRemoved))
		for _, ri := range r.Removed[:min(len(r.Removed), cleanupAuditRemoved)] {
			removed = append(removed, map[string]any{"ref": ri.Ref, "size_bytes": ri.SizeBytes})
		}
		data := map[string]any{"node": nodeName, "run": r.RunID, "ok": r.OK, "removed": removed, "freed_bytes": r.FreedBytes}
		if more := len(r.Removed) - len(removed); more > 0 {
			data["removed_more"] = more
		}
		if len(r.Kept) > 0 {
			data["kept"] = r.Kept
		}
		if r.RequestID != "" {
			data["request"] = r.RequestID
		}
		if !r.OK {
			data["error"] = r.Error
		}
		if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actor, Action: "cleanup.run",
			Target: nodeID, Data: data}); err != nil {
			return err
		}
		if !r.OK {
			s.raise(ctx, tx, notify.Event{Kind: notify.CleanupFailed, Box: true, Node: nodeID, NodeName: nodeName,
				Body: r.Error, Link: "/platform/cleanup"})
		}
		return nil
	})
	if errors.Is(err, errDup) {
		return nil
	}
	return err
}

// The HTTP handlers. The node routes act on the calling node's own id
// alone (p.nodeID); the platform routes are the operators'.

// handleCleanupOrders answers GET /v1/nodes/{id}/cleanup.
func (s *Server) handleCleanupOrders(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.cleanupOrders(r.Context(), p.nodeID)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCleanupImages answers GET /v1/nodes/{id}/cleanup/images.
func (s *Server) handleCleanupImages(w http.ResponseWriter, r *http.Request, p principal) {
	in, err := s.cleanupHistory(r.Context(), s.nodeScope(p))
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, in)
}

// handleCleanupResult answers POST /v1/nodes/{id}/cleanup.
func (s *Server) handleCleanupResult(w http.ResponseWriter, r *http.Request, p principal) {
	var res model.CleanupResult
	if !readJSON(w, r, &res) {
		return
	}
	if err := checkCleanupResult(&res); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.recordCleanup(r.Context(), p.nodeID, p.nodeName, p.actor(), res); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePlatformCleanup answers GET /v1/platform/cleanup.
func (s *Server) handlePlatformCleanup(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.CleanupStatus(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleRequestCleanup answers POST /v1/platform/cleanup/{node}.
func (s *Server) handleRequestCleanup(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := s.RequestCleanup(r.Context(), p.as(r.Context()), r.PathValue("node"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, CleanupRequested{Request: id})
}
