package ui

import (
	"net/http"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The operator's Cleanup page: each node's image cleanup, its latest runs
// (what they removed and the space freed) and a "Clean up now" button,
// each one service call like its API route and CLI command (platform
// cleanup, platform cleanup run). The platform guard answers anyone but an
// operator 404, and both service methods check the operator flag again.

// platformCleanupPage is /platform/cleanup.
func (u *UI) platformCleanupPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.platformCleanupWith(w, r, q, http.StatusOK, nil)
}

// platformCleanupWith renders the cleanup page with a note or a refusal.
func (u *UI) platformCleanupWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	views, err := u.svc.CleanupStatus(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.PlatformCleanupProps{Layout: u.platformShell(r, q, "Cleanup", "platform-cleanup"), CSRF: q.csrf(), Notice: n}
	for _, v := range views {
		node := pages.CleanupNode{Name: v.Node, Pending: v.Pending}
		for _, run := range v.Runs {
			row := pages.CleanupRun{Finished: stamp(run.Finished, "-"), OK: run.OK,
				Error: strings.Join(strings.Fields(run.Error), " "), Freed: volume.Human(run.FreedBytes)}
			for _, ri := range run.Removed {
				row.Removed = append(row.Removed, ri.Ref+" ("+volume.Human(ri.SizeBytes)+")")
			}
			node.Runs = append(node.Runs, row)
		}
		p.Nodes = append(p.Nodes, node)
	}
	render(w, r, code, pages.PlatformCleanup(p))
}

// platformRequestCleanup asks the node to clean up its images now.
func (u *UI) platformRequestCleanup(w http.ResponseWriter, r *http.Request, q *request) {
	node := r.PathValue("node")
	_, err := u.svc.RequestCleanup(r.Context(), q.actor, node)
	u.platformAnswer(w, r, q, err, "Asked "+node+" to clean up now: it runs at the node's next check.",
		u.answerOn(w, r, q, func(code int, n *pages.Notice) { u.platformCleanupWith(w, r, q, code, n) }))
}
