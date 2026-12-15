package api

import (
	"context"
	"net/http"
)

// The box's channels: where the box's own events (a node down, a disk
// filling, a control plane backup failed, a release out) go to operators.
// Every box event goes to every enabled box channel; no rule applies to
// them. They are channels of the default organisation marked box, but
// apart from its own: its NotifyChannels never lists them, and its
// channel routes never find them by name. Each method needs the operator
// flag (boxChannels refuses anyone else), and each change, the vault's
// entries of its URL and secret included, is audited in the platform log
// (platform.notify_channel_*), never the default organisation's. A box
// channel's URL and webhook secret are kept and shown exactly as an
// organisation's (notifychannels.go).

// boxChannels is the box's channel set for a: the default organisation's
// box channels, through a handle on every app of it. It refuses an actor
// without the operator flag itself, so no caller hands the handle out
// unchecked.
func (s *Service) boxChannels(a Actor) (channelSet, error) {
	if err := needOperator(a); err != nil {
		return channelSet{}, err
	}
	def := s.settings.DefaultOrg()
	return channelSet{sc: s.systemScope(def), org: def, box: true}, nil
}

// BoxChannels lists the box's channels, by name: their service and
// redacted host, never a URL or secret.
func (s *Service) BoxChannels(ctx context.Context, a Actor) ([]ChannelView, error) {
	ctx = a.with(ctx)
	box, err := s.boxChannels(a)
	if err != nil {
		return nil, err
	}
	cs, err := box.sc.NotifyChannels(ctx, true)
	if err != nil {
		return nil, err
	}
	out := make([]ChannelView, 0, len(cs))
	for _, c := range cs {
		out = append(out, channelView(c))
	}
	return out, nil
}

// CreateBoxChannel adds a box channel, as CreateChannel adds an
// organisation's.
func (s *Service) CreateBoxChannel(ctx context.Context, a Actor, req ChannelRequest) (ChannelCreated, error) {
	ctx = a.with(ctx)
	box, err := s.boxChannels(a)
	if err != nil {
		return ChannelCreated{}, err
	}
	return s.createChannel(ctx, a, box, req)
}

// UpdateBoxChannel renames a box channel, replaces its URL, or turns it
// on or off, as UpdateChannel does an organisation's.
func (s *Service) UpdateBoxChannel(ctx context.Context, a Actor, name string, req ChannelUpdate) error {
	ctx = a.with(ctx)
	box, err := s.boxChannels(a)
	if err != nil {
		return err
	}
	return s.updateChannel(ctx, a, box, name, req)
}

// DeleteBoxChannel removes a box channel and its secrets.
func (s *Service) DeleteBoxChannel(ctx context.Context, a Actor, name string) error {
	ctx = a.with(ctx)
	box, err := s.boxChannels(a)
	if err != nil {
		return err
	}
	return s.deleteChannel(ctx, a, box, name)
}

// RotateBoxWebhookSecret replaces a box webhook's signing secret and
// returns the new one, once. Never an agent's: it mints a credential.
func (s *Service) RotateBoxWebhookSecret(ctx context.Context, a Actor, name string) (string, error) {
	if err := refuseAgent(a, "RotateBoxWebhookSecret"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	box, err := s.boxChannels(a)
	if err != nil {
		return "", err
	}
	return s.rotateWebhookSecret(ctx, a, box, name)
}

// TestBoxChannel sends a test message through a box channel, on or off,
// and answers the provider's answer, redacted of its URL and secret.
func (s *Service) TestBoxChannel(ctx context.Context, a Actor, name string) (ChannelTestResult, error) {
	ctx = a.with(ctx)
	box, err := s.boxChannels(a)
	if err != nil {
		return ChannelTestResult{}, err
	}
	return s.testChannel(ctx, a, box, name)
}

// The HTTP handlers of the box channel routes.

func (s *Server) handleBoxChannels(w http.ResponseWriter, r *http.Request, p principal) {
	cs, err := s.BoxChannels(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cs)
}

// handleCreateBoxChannel answers POST /v1/platform/notify/channels,
// uncached: a webhook's answer carries its secret.
func (s *Server) handleCreateBoxChannel(w http.ResponseWriter, r *http.Request, p principal) {
	var req ChannelRequest
	if !readJSON(w, r, &req) {
		return
	}
	out, err := s.CreateBoxChannel(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleUpdateBoxChannel(w http.ResponseWriter, r *http.Request, p principal) {
	var req ChannelUpdate
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.UpdateBoxChannel(r.Context(), p.as(r.Context()), r.PathValue("name"), req); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteBoxChannel(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeleteBoxChannel(r.Context(), p.as(r.Context()), r.PathValue("name")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestBoxChannel(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.TestBoxChannel(r.Context(), p.as(r.Context()), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleRotateBoxWebhookSecret answers
// POST /v1/platform/notify/channels/{name}/secret, uncached.
func (s *Server) handleRotateBoxWebhookSecret(w http.ResponseWriter, r *http.Request, p principal) {
	secret, err := s.RotateBoxWebhookSecret(r.Context(), p.as(r.Context()), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, WebhookSecretResponse{WebhookSecret: secret})
}
