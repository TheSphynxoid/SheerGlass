package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// PSFilter narrows PS: to one app and/or one node (by name or id).
type PSFilter struct{ App, Node string }

// PSRow is one container of a ps listing. The JSON carries the table's
// fields and, for PlatformPS alone, the organisation.
type PSRow struct {
	Org       string `json:"org,omitempty"` // PlatformPS only
	App       string `json:"app"`
	Service   string `json:"service"` // or the resource
	Container string `json:"container"`
	Node      string `json:"node"`
	State     string `json:"state"`
	Up        string `json:"up"`         // since started_at, rounded to the second; "" when not running
	ReportAge string `json:"report_age"` // how long ago the node sent the report this is read from
	// Digest is the registry's digest of the image it runs, as its node
	// reported it for the container's deployment; "" when none was.
	Digest string `json:"digest"`
}

// PS lists the containers of the organisation's nodes that belong to the
// apps the actor may read (app.read), as the nodes last reported them: the
// organisation's own, through the same filter every reader of a shared
// node uses (reportedContainers). The box's platform containers show only
// to a reader of every app of the default organisation. Another
// organisation's containers on a shared node are never in it, and an app
// outside the actor's scope answers as one that does not exist.
func (s *Service) PS(ctx context.Context, a Actor, f PSFilter) ([]PSRow, error) {
	ctx = a.with(ctx)
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	rows, err := s.psRows(ctx, sc, f, "")
	return rows, s.orOldName(ctx, a, f.App, err)
}

// PlatformPS lists the containers of every organisation, each with its
// organisation's slug (operators only). Audited as ps.all_orgs in the
// platform log: it names organisations.
func (s *Service) PlatformPS(ctx context.Context, a Actor, f PSFilter) ([]PSRow, error) {
	ctx = a.with(ctx)
	// GET /v1/platform/ps is operatorOnly: the route refuses anyone else,
	// and audits the refusal as auth.refuse, before this runs.
	if err := needOperator(a); err != nil {
		return nil, err
	}
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: ps: %w", err)
	}
	if f.Node != "" {
		all, err := s.st.AllNodes(ctx)
		if err != nil {
			return nil, fmt.Errorf("api: ps: %w", err)
		}
		if !slices.ContainsFunc(all, func(n store.Node) bool { return n.Name == f.Node || n.ID == f.Node }) {
			return nil, serviceErr(KindNotFound, "node %q not found", f.Node)
		}
	}
	out := []PSRow{}
	for _, o := range orgs {
		rows, err := s.psRows(ctx, s.systemScope(o.ID), PSFilter{Node: f.Node}, o.Slug)
		if err != nil {
			return nil, fmt.Errorf("api: ps: %w", err)
		}
		out = append(out, rows...)
	}
	if f.App != "" {
		out = slices.DeleteFunc(out, func(r PSRow) bool { return r.App != f.App })
	}
	sortPS(out)
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "ps.all_orgs", Target: platformOrg,
		Data: map[string]any{"method": "PlatformPS", "rows": len(out), "app": f.App, "node": f.Node}}); err != nil {
		return nil, fmt.Errorf("api: ps: %w", err)
	}
	return out, nil
}

// psRows is the listing of sc's organisation's containers, each marked org
// ("" for none).
func (s *Service) psRows(ctx context.Context, sc *store.Scoped, f PSFilter, org string) ([]PSRow, error) {
	if f.App != "" {
		apps, err := specApps(ctx, sc)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(apps, f.App) {
			return nil, appNotFound(f.App)
		}
	}
	nodes, err := s.st.Nodes(ctx, sc.Org())
	if err != nil {
		return nil, err
	}
	if !sc.AppSet().All {
		// Like Status: an app-scoped member knows only the nodes holding
		// their apps, so any other node answers as one that does not exist.
		frags, err := fragmentRows(ctx, sc) // their places only
		if err != nil {
			return nil, err
		}
		held := map[string]bool{}
		for _, fr := range frags {
			held[fr.node] = true
		}
		nodes = slices.DeleteFunc(nodes, func(n store.Node) bool { return !held[n.ID] })
	}
	names := map[string]string{} // node id -> name
	granted := map[string]bool{}
	for _, n := range nodes {
		names[n.ID] = n.Name
		granted[n.ID] = true
	}
	if f.Node != "" {
		i := slices.IndexFunc(nodes, func(n store.Node) bool { return n.Name == f.Node || n.ID == f.Node })
		if i < 0 {
			if org != "" {
				return nil, nil // PlatformPS: the node is another organisation's
			}
			return nil, serviceErr(KindNotFound, "node %q not found", f.Node)
		}
		granted = map[string]bool{nodes[i].ID: true}
	}
	// Every granted node's last report counts, an offline node's included:
	// its report age says how old that is.
	cs, _, err := s.reportedContainers(ctx, sc, granted)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := make([]PSRow, 0, len(cs))
	byDeployment := map[string]map[string]string{}
	digests := func(id string) map[string]string {
		if d, ok := byDeployment[id]; ok {
			return d
		}
		d, err := sc.Deployment(ctx, id)
		if err != nil {
			d = store.Deployment{} // gone, or out of reach: no digest
		}
		byDeployment[id] = d.Digests
		return d.Digests
	}
	for _, c := range cs {
		app := c.App
		if c.Platform {
			app = resolve.PlatformApp
		}
		if f.App != "" && app != f.App {
			continue
		}
		if c.Service == "" {
			// The node's assignment no longer names it: an old copy, which
			// the agent removes, and no service of any app.
			continue
		}
		r := PSRow{Org: org, App: app, Service: c.Service, Container: c.Name, Node: names[c.NodeID], State: c.State}
		if c.State == "running" && !c.StartedAt.IsZero() {
			r.Up = max(now.Sub(c.StartedAt), 0).Round(time.Second).String()
		}
		if !c.ReportedAt.IsZero() {
			r.ReportAge = max(now.Sub(c.ReportedAt), 0).Round(time.Second).String()
		}
		if !c.Platform && c.deployment != "" {
			r.Digest = recordedDigest(digests(c.deployment), c.Service)
		}
		out = append(out, r)
	}
	sortPS(out)
	return out, nil
}

// recordedDigest is the digest digests, a deployment's, records for name: "" when
// none.
func recordedDigest(digests map[string]string, name string) string {
	_, d, _ := strings.Cut(digests[name], "@")
	return d
}

func sortPS(rows []PSRow) {
	slices.SortFunc(rows, func(a, b PSRow) int {
		return strings.Compare(a.Org+"\x00"+a.App+"\x00"+a.Container+"\x00"+a.Node, b.Org+"\x00"+b.App+"\x00"+b.Container+"\x00"+b.Node)
	})
}

func (s *Server) handlePS(w http.ResponseWriter, r *http.Request, p principal) {
	q := r.URL.Query()
	out, err := s.PS(r.Context(), p.as(r.Context()), PSFilter{App: q.Get("app"), Node: q.Get("node")})
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePlatformPS(w http.ResponseWriter, r *http.Request, p principal) {
	q := r.URL.Query()
	out, err := s.PlatformPS(r.Context(), p.as(r.Context()), PSFilter{App: q.Get("app"), Node: q.Get("node")})
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
