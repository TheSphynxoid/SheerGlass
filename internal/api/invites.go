package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An invite gives what its maker could give, and no more, for as long as the
// maker can still give it. Accepting it checks the maker's access as it is
// then (inviteMakerHolds); removing a member, or changing their access, and
// taking the operator flag away delete the invites they could no longer make
// (voidInvites, voidPlatformInvites). A person who may invite lists the open
// invites and revokes them (Invites, RevokeInvite; PlatformInvites,
// RevokePlatformInvite for operators).

// InviteView is an open invite as a listing shows it: never its code or the
// code's hash.
type InviteView struct {
	ID        string    `json:"id"`
	Role      string    `json:"role,omitempty"`
	Apps      []string  `json:"apps,omitempty"`
	Operator  bool      `json:"operator,omitempty"`
	By        string    `json:"by"`
	ExpiresAt time.Time `json:"expires_at"`
}

// inviteMakerHolds refuses inv unless whoever made it may still make it, in
// tx: a member of its organisation who holds members.invite there and every
// permission of its role at each of its scopes, or for an operator invite an
// account that is still an operator. The box's own first invite has no
// maker to lose anything. A refusal is errBadInvite: a void invite reads as
// an unknown one.
func inviteMakerHolds(ctx context.Context, tx *store.Store, inv store.Invite) error {
	if inv.CreatedBy == systemActor || inv.CreatedBy == ActorOwner {
		// The box's first invite, and the legacy owner token's: they have
		// no account whose access could change.
		return nil
	}
	if inv.Operator {
		acc, err := tx.Account(ctx, inv.CreatedBy)
		if errors.Is(err, store.ErrNotFound) || err == nil && !acc.Operator {
			return errBadInvite
		}
		if err != nil || inv.OrgID == "" {
			return err
		}
	}
	if inv.OrgID == "" {
		return errBadInvite
	}
	p, err := loadAccessIn(ctx, tx, inv.OrgID, inv.CreatedBy)
	if errors.Is(err, errNotMember) {
		return errBadInvite
	}
	if err != nil {
		return err
	}
	if !mayMake(ctx, p, inv) {
		return errBadInvite
	}
	return nil
}

// mayMake reports whether p may make inv: members.invite at organisation
// scope, and every permission of its role at each of its scopes.
func mayMake(ctx context.Context, p authz.Principal, inv store.Invite) bool {
	if !allows(p, inv.OrgID, authz.MembersInvite) {
		return false
	}
	return grantable(ctx, p, inv.OrgID, Role(inv.Role), inv.Apps, inv.Apps, "invite as") == nil
}

// voidInvites deletes, in sc's organisation (sc on every app, in the
// transaction of the change), the open invites that account made and that
// p no longer allows it to make: every one when p is nil (it is no longer
// a member). It returns how many.
func voidInvites(ctx context.Context, sc *store.Scoped, account string, p *authz.Principal, now time.Time) (int, error) {
	invs, err := sc.Invites(ctx, now)
	if err != nil {
		return 0, err
	}
	var refs []string
	for _, inv := range invs {
		if inv.CreatedBy == account && (p == nil || !mayMake(ctx, *p, inv)) {
			refs = append(refs, inv.Ref)
		}
	}
	if len(refs) == 0 {
		return 0, nil
	}
	return sc.DeleteInvites(ctx, refs...)
}

// principalOf is account's access in org with the bindings bs.
func principalOf(org, account string, bs []store.RoleBinding) authz.Principal {
	p := authz.Principal{Org: org, Account: account}
	for _, b := range bs {
		p.Bindings = append(p.Bindings, authz.Binding{Role: authz.RoleID(b.RoleID),
			Scope: authz.BindingScope{Kind: authz.ScopeKind(b.ScopeKind), App: b.ScopeID}})
	}
	return p
}

// voidPlatformInvites deletes the open operator invites that account made,
// in tx: it is no longer an operator. It returns how many.
func voidPlatformInvites(ctx context.Context, tx *store.Store, account string, now time.Time) (int, error) {
	invs, err := tx.PlatformInvites(ctx, now)
	if err != nil {
		return 0, err
	}
	var refs []string
	for _, inv := range invs {
		if inv.CreatedBy == account {
			refs = append(refs, inv.Ref)
		}
	}
	if len(refs) == 0 {
		return 0, nil
	}
	return tx.DeletePlatformInvites(ctx, refs...)
}

// inviteViews are invs as a listing shows them, with the apps' names (names:
// id to name) and each maker's account name.
func inviteViews(ctx context.Context, tx *store.Store, invs []store.Invite, names map[string]string) ([]InviteView, error) {
	out := []InviteView{}
	for _, inv := range invs {
		v := InviteView{ID: inv.Ref, Role: inv.Role, Operator: inv.Operator, By: inv.CreatedBy, ExpiresAt: inv.ExpiresAt}
		if acc, err := tx.Account(ctx, inv.CreatedBy); err == nil {
			v.By = acc.Name
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		for _, id := range inv.Apps {
			if n, ok := names[id]; ok {
				v.Apps = append(v.Apps, n)
			}
		}
		if inv.Apps != nil && len(v.Apps) == 0 {
			continue // its apps are gone: it gives nothing
		}
		out = append(out, v)
	}
	return out, nil
}

// Invites lists the open invites of a's organisation that their makers
// may still make: their id, role, apps, maker and expiry, never a code. It needs members.invite at
// organisation scope, as making one does, and changes nothing.
func (s *Service) Invites(ctx context.Context, a Actor) ([]InviteView, error) {
	if err := refuseAgent(a, "Invites"); err != nil {
		return nil, err
	}
	ctx = a.with(ctx)
	if err := needPerm(a, authz.MembersInvite); err != nil {
		return nil, err
	}
	sc, err := s.scope(ctx, a, authz.MembersInvite)
	if err != nil {
		return nil, err
	}
	var out []InviteView
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		in := sc.In(tx)
		invs, err := in.Invites(ctx, s.now())
		if err != nil {
			return err
		}
		// One whose maker can no longer make it is void already.
		var live []store.Invite
		for _, inv := range invs {
			if err := inviteMakerHolds(ctx, tx, inv); err == nil {
				live = append(live, inv)
			} else if !errors.Is(err, errBadInvite) {
				return err
			}
		}
		names, err := appNames(ctx, in)
		if err != nil {
			return err
		}
		out, err = inviteViews(ctx, tx, live, names)
		return err
	})
	return out, memberErr("list invites", err)
}

// RevokeInvite deletes the open invite id of a's organisation, so that
// nobody can accept it. It needs members.invite at organisation scope. An
// unknown, used or expired one is KindNotFound. Audited as invite.revoke
// with its role, apps and maker.
func (s *Service) RevokeInvite(ctx context.Context, a Actor, id string) error {
	if err := refuseAgent(a, "RevokeInvite"); err != nil {
		return err
	}
	ctx = a.with(ctx)
	if err := needPerm(a, authz.MembersInvite); err != nil {
		return err
	}
	sc, err := s.scope(ctx, a, authz.MembersInvite)
	if err != nil {
		return err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		p, err := freshAccess(ctx, tx, a)
		if err != nil {
			return err
		}
		if !allows(p, a.Org, authz.MembersInvite) {
			return serviceErr(KindForbidden, "forbidden: this needs the %s permission", authz.MembersInvite)
		}
		in := sc.In(tx)
		invs, err := in.Invites(ctx, s.now())
		if err != nil {
			return err
		}
		names, err := appNames(ctx, in)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(invs, func(inv store.Invite) bool { return inv.Ref == id })
		if i < 0 {
			return serviceErr(KindNotFound, "no open invite %q", typedName(id))
		}
		vs, err := inviteViews(ctx, tx, invs[i:i+1], names)
		if err != nil {
			return err
		}
		if _, err := in.DeleteInvites(ctx, id); err != nil {
			return err
		}
		data := map[string]any{"role": invs[i].Role}
		if len(vs) == 1 {
			data["by"], data["apps"] = vs[0].By, vs[0].Apps
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "invite.revoke", Target: id, Data: data})
		return err
	})
	return memberErr("revoke invite", err)
}

// PlatformInvites lists the open operator invites: their id, maker and
// expiry, never a code. It needs PermOperator and changes nothing.
func (s *Service) PlatformInvites(ctx context.Context, a Actor) ([]InviteView, error) {
	if err := refuseAgent(a, "PlatformInvites"); err != nil {
		return nil, err
	}
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	invs, err := s.st.PlatformInvites(ctx, s.now())
	if err != nil {
		return nil, fmt.Errorf("api: list operator invites: %w", err)
	}
	// One whose maker is no longer an operator is void already.
	var live []store.Invite
	for _, inv := range invs {
		if err := inviteMakerHolds(ctx, s.st, inv); err == nil {
			live = append(live, inv)
		} else if !errors.Is(err, errBadInvite) {
			return nil, fmt.Errorf("api: list operator invites: %w", err)
		}
	}
	out, err := inviteViews(ctx, s.st, live, nil)
	if err != nil {
		return nil, fmt.Errorf("api: list operator invites: %w", err)
	}
	return out, nil
}

// RevokePlatformInvite deletes the open operator invite id. It needs
// PermOperator; an unknown, used or expired one is KindNotFound. Audited
// as invite.platform.revoke in the platform log.
func (s *Service) RevokePlatformInvite(ctx context.Context, a Actor, id string) error {
	if err := refuseAgent(a, "RevokePlatformInvite"); err != nil {
		return err
	}
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return err
	}
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		if err := freshOperator(ctx, tx, a); err != nil {
			return err
		}
		invs, err := tx.PlatformInvites(ctx, s.now())
		if err != nil {
			return err
		}
		i := slices.IndexFunc(invs, func(inv store.Invite) bool { return inv.Ref == id })
		if i < 0 {
			return serviceErr(KindNotFound, "no open operator invite %q", typedName(id))
		}
		vs, err := inviteViews(ctx, tx, invs[i:i+1], nil)
		if err != nil {
			return err
		}
		if _, err := tx.DeletePlatformInvites(ctx, id); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "invite.platform.revoke", Target: id,
			Data: map[string]any{"by": vs[0].By}})
		return err
	})
	return memberErr("revoke operator invite", err)
}

func (s *Server) handleInvites(w http.ResponseWriter, r *http.Request, p principal) {
	vs, err := s.Invites(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, vs)
}

func (s *Server) handleRevokeInvite(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.RevokeInvite(r.Context(), p.as(r.Context()), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePlatformInvites(w http.ResponseWriter, r *http.Request, p principal) {
	vs, err := s.PlatformInvites(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, vs)
}

func (s *Server) handleRevokePlatformInvite(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.RevokePlatformInvite(r.Context(), p.as(r.Context()), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
