package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Approvals page: the requests an agent holds for a person's say. The
// person re-proves their authenticator, then approves or denies. The page
// shows the request as it will run, with every secret value masked (the
// service stores no value): never a value, a code or a token.

const secApprovals = "approvals"

// holdID is the shape of a hold's id, checked before it is put in a path.
var holdID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// approvalRow is v as the page shows it. The masked request is the whole
// canonical document (method, route, path, query, body); a body that is not
// JSON is in it only as a hash, and the page says it is not shown.
func approvalRow(v api.HoldView) pages.ApprovalRow {
	row := pages.ApprovalRow{ID: v.ID, Agent: v.Agent, Person: v.Person, Summary: v.Summary,
		Created: stamp(v.Created, ""), Expires: stamp(v.Expires, ""), CanDecide: v.CanDecide,
		Fill: v.Fill, App: v.App, Name: v.Name}
	for _, im := range v.Images {
		row.Images = append(row.Images, pages.ApprovalImage{Service: im.Service, Old: im.Old, New: im.New, Change: im.Change})
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(v.Masked, &doc); err != nil {
		row.BodyHidden = true
		return row
	}
	if _, ok := doc["body_sha256"]; ok {
		row.BodyHidden = true
		delete(doc, "body_sha256")
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		row.BodyHidden = true
		return row
	}
	var out bytes.Buffer
	if json.Indent(&out, raw, "", "  ") != nil {
		row.BodyHidden = true
		return row
	}
	row.Body = escapeFormat(out.String())
	return row
}

// escapeFormat writes each bidirectional or other invisible format
// character of s (and each that is ignorable or selects a variant) as
// \uXXXX, so that the body reads as it is: such a character could
// reorder or hide the text around it. The JSON stays valid.
func escapeFormat(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			if r > 0xFFFF {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&b, "\\u%04X\\u%04X", r1, r2)
			} else {
				fmt.Fprintf(&b, "\\u%04X", r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// approvalsPage lists what waits for the person.
func (u *UI) approvalsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.approvalsPageWith(w, r, q, http.StatusOK, nil)
}

func (u *UI) approvalsPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	hs, err := u.svc.Approvals(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.ApprovalsProps{Layout: u.shell(r, q, "Approvals", "approvals"), Notice: n}
	for _, h := range hs {
		p.Rows = append(p.Rows, approvalRow(h))
	}
	render(w, r, code, pages.Approvals(p))
}

// approvalPage shows one request. One that no longer waits shows what
// became of it, if it is the person's own; anyone else's is a 404.
func (u *UI) approvalPage(w http.ResponseWriter, r *http.Request, q *request) {
	var n *pages.Notice
	if r.URL.Query().Get("notice") == fillPendingWord {
		n = &pages.Notice{Section: secApprovals, Message: fillPendingNote}
	}
	u.approvalPageWith(w, r, q, r.PathValue("id"), http.StatusOK, n)
}

func (u *UI) approvalPageWith(w http.ResponseWriter, r *http.Request, q *request, id string, code int, n *pages.Notice) {
	hs, err := u.svc.Approvals(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.ApprovalProps{Layout: u.shell(r, q, "Approval", "approvals"), CSRF: q.csrf(), ID: id, Notice: n}
	for _, h := range hs {
		if h.ID == id {
			row := approvalRow(h)
			p.Row = &row
		}
	}
	if p.Row == nil {
		st, err := u.svc.ApprovalState(r.Context(), q.actor, id)
		var se *api.ServiceError
		if errors.As(err, &se) && se.Kind == api.KindNotFound {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			internalError(w, err)
			return
		}
		p.State, p.Summary = st.State, st.Summary
	}
	render(w, r, code, pages.Approval(p))
}

// approvalAgain shows the page an approvals action came from (the request's
// own, or the list) with the answer.
func (u *UI) approvalAgain(w http.ResponseWriter, r *http.Request, q *request, id string, err error) {
	u.refused(w, r, q, secApprovals, err, func(code int, n *pages.Notice) {
		if id == "" {
			u.approvalsPageWith(w, r, q, code, n)
			return
		}
		u.approvalPageWith(w, r, q, id, code, n)
	})
}

// approvalReauth checks the authenticator code the person typed and goes
// back to the request (or the list). The code is never echoed.
func (u *UI) approvalReauth(w http.ResponseWriter, r *http.Request, q *request) {
	id := formValue(r, "id")
	if id != "" && !holdID.MatchString(id) {
		id = ""
	}
	if err := u.svc.Reauthenticate(r.Context(), u.actor(q), q.sess.IDHash, formValue(r, "code")); err != nil {
		u.approvalAgain(w, r, q, id, err)
		return
	}
	to := "/approvals"
	if id != "" {
		to += "/" + id
	}
	redirect(w, r, to)
}

// approveHold approves the person's request: it needs a recent code.
func (u *UI) approveHold(w http.ResponseWriter, r *http.Request, q *request) {
	id := r.PathValue("id")
	if err := u.svc.ApproveHold(r.Context(), u.actor(q), q.sess.IDHash, id); err != nil {
		u.approvalAgain(w, r, q, id, err)
		return
	}
	redirect(w, r, "/approvals/"+id)
}

// fillHold stores the value the person typed for an agent's fill-in request:
// it needs a recent code, and goes to the vault and nowhere else. The value
// is never put back in a page, whatever the answer. It redirects, so that a
// refresh posts nothing again; a notice (the ingress node not told yet) is
// said on the request's page, by its fixed word (fillRedirect).
func (u *UI) fillHold(w http.ResponseWriter, r *http.Request, q *request) {
	id := r.PathValue("id")
	notice, err := u.svc.FillSecret(r.Context(), u.actor(q), q.sess.IDHash, id, r.PostFormValue("value"))
	if err != nil {
		u.approvalAgain(w, r, q, id, err)
		return
	}
	redirect(w, r, fillRedirect(id, notice))
}

// fillPendingWord is the word the request's page reads from its link after
// a fill-in whose ingress node could not be told, and fillPendingNote what
// it says then: the link carries nothing else that is shown.
const (
	fillPendingWord = "gate-pending"
	fillPendingNote = "The value is set, and the ingress node is not told yet: until its gate table is updated, the old value is still admitted (and the new one refused). Each poll of the node tries again, and `sheerglass status` says `gate-pending` until then."
)

// fillRedirect is where a fill-in of request id goes once its value is
// stored: the request's page, with the fixed word when there was a notice.
func fillRedirect(id, notice string) string {
	if notice == "" {
		return "/approvals/" + id
	}
	return "/approvals/" + id + "?notice=" + fillPendingWord
}

// denyHold denies the person's request.
func (u *UI) denyHold(w http.ResponseWriter, r *http.Request, q *request) {
	id := r.PathValue("id")
	if err := u.svc.DenyHold(r.Context(), u.actor(q), q.sess.IDHash, id); err != nil {
		u.approvalAgain(w, r, q, id, err)
		return
	}
	redirect(w, r, "/approvals/"+id)
}
