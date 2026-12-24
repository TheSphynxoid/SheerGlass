package ui

import (
	"io"
	"log"
	"net/http"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Nodes page: every node with its health, registry login and data
// volume, and the one place a join token is minted and shown.

// nodeRow is node n as the page shows it.
func nodeRow(n api.NodeStatus, v api.DataVolume, now time.Time) pages.NodeRow {
	c := nodeCard(n, v, now)
	r := pages.NodeRow{Name: n.Name, ID: n.ID, Arch: n.Arch, Location: n.Location, Availability: n.Availability,
		Online: c.Online, Seen: c.Seen, Login: "unknown", Used: c.Used, Size: c.Size, HasSize: c.HasSize, Pct: c.Pct,
		KeyApproval: n.KeyApproval}
	if n.RegistryLogin != nil {
		r.Login = "no"
		if *n.RegistryLogin {
			r.Login = "yes"
		}
	}
	return r
}

// nodeRows reads the page's rows.
func (u *UI) nodeRows(r *http.Request, a api.Actor) ([]pages.NodeRow, error) {
	ns, err := u.svc.Nodes(r.Context(), a.Org)
	if err != nil {
		return nil, err
	}
	vols, err := u.svc.DataVolumes(r.Context(), a)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	rows := make([]pages.NodeRow, 0, len(ns))
	for _, n := range ns {
		rows = append(rows, nodeRow(n, vols[n.ID], now))
	}
	return rows, nil
}

// nodesPage lists the nodes.
func (u *UI) nodesPage(w http.ResponseWriter, r *http.Request, q *request) {
	rows, err := u.nodeRows(r, q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	u.nodesPageWith(w, r, q, http.StatusOK, rows, nil, nil)
}

// nodesPageWith renders the page with a freshly minted token or a refusal.
// A token page is never cached.
func (u *UI) nodesPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, rows []pages.NodeRow, tok *pages.MintedToken, n *pages.Notice) {
	if tok != nil {
		w.Header().Set("Cache-Control", "no-store")
	}
	render(w, r, code, pages.Nodes(pages.NodesProps{Layout: u.shell(r, q, "Nodes", "nodes"), CSRF: q.csrf(), Rows: rows, Token: tok, Notice: n, Proved: u.proved(q)}))
}

// mintJoinToken mints a join token and answers with it, once: the answer is
// the only response that carries the token, and it is never cached. A plain
// post renders the page (not a redirect) so the token is in the response
// itself; htmx gets the copy box. The token is never logged.
func (u *UI) mintJoinToken(w http.ResponseWriter, r *http.Request, q *request) {
	replace := formValue(r, "replace")
	// A plain post renders the page: read what it shows before minting, so a
	// read error cannot leave a live, audited token nobody was shown.
	var rows []pages.NodeRow
	if !isHTMX(r) {
		var err error
		if rows, err = u.nodeRows(r, q.actor); err != nil {
			internalError(w, err)
			return
		}
	}
	err := u.proveTyped(r, q)
	var tok string
	if err == nil {
		tok, err = u.svc.MintJoinToken(r.Context(), u.actor(q), replace)
	}
	if err != nil {
		code, _ := api.ErrorStatus(err)
		n := appNotice("mint", err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
		if !isHTMX(r) {
			u.nodesPageWith(w, r, q, code, rows, nil, &n)
			return
		}
		w.Header().Set("HX-Retarget", "#mint-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
		io.WriteString(w, clearSlot("mint-result"))
		return
	}
	m := pages.MintedToken{Token: tok, What: "registers a new node name", Validity: api.JoinTokenValidity}
	if replace != "" {
		m.What = "re-registers " + replace + "; its old node token stops working"
	}
	if !isHTMX(r) {
		u.nodesPageWith(w, r, q, http.StatusOK, rows, &m, nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	render(w, r, http.StatusOK, pages.TokenResult(m))
	io.WriteString(w, clearSlot("mint-notice"))
}

// clearSlot is an out-of-band swap that empties the element id, so an answer
// never leaves the other answer (a token beside a refusal) standing.
func clearSlot(id string) string {
	return `<div id="` + id + `" hx-swap-oob="innerHTML"></div>`
}

// approveNodeKey approves, for the organisation, the key a node re-registered
// with (an owner's act), and answers with the page and what it did.
func (u *UI) approveNodeKey(w http.ResponseWriter, r *http.Request, q *request) {
	node := r.PathValue("node")
	err := u.proveTyped(r, q)
	if err == nil {
		err = u.svc.ApproveNodeKey(r.Context(), u.actor(q), node, formValue(r, "key_id"))
	}
	n := pages.Notice{Section: "mint", Message: "Approved the new key of " + node + " for this organisation. Once every organisation on it has, the node is served again."}
	code := http.StatusOK
	if err != nil {
		code, _ = api.ErrorStatus(err)
		n = appNotice("mint", err)
		if code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
	}
	rows, rerr := u.nodeRows(r, q.actor)
	if rerr != nil {
		internalError(w, rerr)
		return
	}
	u.nodesPageWith(w, r, q, code, rows, nil, &n)
}
