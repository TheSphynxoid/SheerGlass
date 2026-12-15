package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// notifyDeps are what the notifications reach the network with. resolver
// looks up channel and mail hosts (nil: the system's); tests set a fake,
// so they never do real DNS.
type notifyDeps struct {
	resolver notify.Resolver
	// mail, when set (tests), sends the account email check in place of
	// the SMTP sender.
	mail func(ctx context.Context, cfg notify.SMTP, to string, m notify.Message) notify.Outcome
}

// notifyEgress is the way out of every notification connection, with the
// box's allowed private hosts (notify.allowed_private_hosts) as snap
// holds them.
func (s *Service) notifyEgress(snap *settings.Snapshot) notify.Egress {
	return notify.Egress{Allowed: slices.Clone(snap.NotifyAllowedPrivateHosts), Resolver: s.notify.resolver}
}

// notifySenders are the senders of a delivery or a test, through
// notifyEgress(snap).
func (s *Service) notifySenders(snap *settings.Snapshot) *notify.Senders {
	return &notify.Senders{Egress: s.notifyEgress(snap), Clock: s.clk}
}

// checkMailHost refuses a save that changes smtp.host to a host that is or
// resolves to a private address, unless it is an allowed private host
// (KindInvalid, with the egress's text, which names the host and the
// setting). In the default organisation the allowed hosts are the ones
// this save makes (proposed); elsewhere the box's, which cur carries. An
// unchanged or empty host is not looked up.
func (s *Service) checkMailHost(ctx context.Context, org string, values map[string]json.RawMessage, cur, proposed *settings.Snapshot) error {
	if _, ok := values["smtp.host"]; !ok {
		return nil
	}
	h := proposed.SMTP.Host
	if h == "" || h == cur.SMTP.Host {
		return nil
	}
	allowedFrom := cur
	if org == s.settings.DefaultOrg() {
		allowedFrom = proposed
	}
	err := s.notifyEgress(allowedFrom).CheckHost(ctx, h)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, notify.ErrBlocked):
		return serviceErr(KindInvalid, "smtp.host: %v", err)
	}
	return serviceErr(KindInvalid, "smtp.host: host %s could not be looked up", h)
}
