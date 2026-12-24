package api

import (
	"context"
	"errors"
	"net/http"
)

// MintJoinToken issues a single-use join token for the actor's org: a plain
// one registers a new node name; with replace set (a registered node's name)
// it re-registers that node, whose old token stops working. A name no node
// has is KindNotFound. The audit entry names the actor; the token is
// returned only here and is never logged.
func (s *Service) MintJoinToken(ctx context.Context, a Actor, replace string) (string, error) {
	ctx = a.with(ctx)
	// A node the token registers receives the assignment, and so the
	// secrets, of the organisation's apps on it (needProof).
	if err := s.needProof(ctx, a); err != nil {
		return "", err
	}
	var tok string
	var err error
	var pin string
	if s.serverPin != nil {
		pin = s.serverPin()
	}
	if replace == "" {
		tok, err = CreateJoinToken(ctx, s.st, s.log, a.Org, a.Name, pin)
	} else {
		tok, err = CreateReplaceJoinToken(ctx, s.st, s.log, a.Org, replace, a.Name, pin)
	}
	if errors.Is(err, errNoSuchNode) {
		return "", serviceErr(KindNotFound, "no node named %q is registered", replace)
	}
	if he := (grantHeldError{}); errors.As(err, &he) {
		return "", serviceErr(KindConflict, "%s", he.Error())
	}
	return tok, err
}

// handleJoinToken answers POST /v1/join-tokens (Service.MintJoinToken). The
// answer carries the token, so it is never cached.
func (s *Server) handleJoinToken(w http.ResponseWriter, r *http.Request, p principal) {
	var req JoinTokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	tok, err := s.MintJoinToken(r.Context(), p.as(r.Context()), req.Replace)
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, JoinTokenResponse{Token: tok})
}
