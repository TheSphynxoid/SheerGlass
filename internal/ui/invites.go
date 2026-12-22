package ui

import (
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// openInviteRows are vs as the invite listings show them.
func openInviteRows(vs []api.InviteView) []pages.OpenInvite {
	out := []pages.OpenInvite{}
	for _, v := range vs {
		out = append(out, pages.OpenInvite{ID: v.ID, Role: v.Role, By: v.By, Apps: v.Apps,
			Expires: v.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")})
	}
	return out
}

// memberInvitesPage is /members/invites: the organisation's open invites.
func (u *UI) memberInvitesPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.memberInvitesWith(w, r, q, http.StatusOK, nil)
}

func (u *UI) memberInvitesWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	vs, err := u.svc.Invites(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	render(w, r, code, pages.MemberInvites(pages.MemberInvitesProps{Layout: u.shell(r, q, "Open invites", "members"),
		CSRF: q.csrf(), Invites: openInviteRows(vs), Notice: n}))
}

// revokeMemberInvite revokes one open invite of the organisation.
func (u *UI) revokeMemberInvite(w http.ResponseWriter, r *http.Request, q *request) {
	if err := u.svc.RevokeInvite(r.Context(), q.actor, r.PathValue("id")); err != nil {
		u.refused(w, r, q, secMembers, err, func(code int, n *pages.Notice) { u.memberInvitesWith(w, r, q, code, n) })
		return
	}
	n := pages.Notice{Section: secMembers, Message: "The invite " + r.PathValue("id") + " is revoked: nobody can accept it."}
	u.memberInvitesWith(w, r, q, http.StatusOK, &n)
}

// platformRevokeInvite revokes one open operator invite.
func (u *UI) platformRevokeInvite(w http.ResponseWriter, r *http.Request, q *request) {
	if err := u.svc.RevokePlatformInvite(r.Context(), q.actor, r.PathValue("id")); err != nil {
		u.platformRefused(w, r, q, err)
		return
	}
	n := pages.Notice{Section: secPlatform, Message: "The operator invite " + r.PathValue("id") + " is revoked: nobody can accept it."}
	u.platformAccountsWith(w, r, q, http.StatusOK, &n, nil, nil, nil)
}
