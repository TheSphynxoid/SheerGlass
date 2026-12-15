package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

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

// mailDestination are the settings that say where the mail server's
// password goes and how: the password was given for them.
var mailDestination = []string{"smtp.host", "smtp.port", "smtp.username", "smtp.tls"}

// checkMailPassword refuses a save that changes where a stored
// smtp.password would be sent (mailDestination) without giving the
// password again: whoever can change the settings but does not know the
// password could otherwise have it sent to a server of their own, or in a
// weaker way. cur is the snapshot the save replaces, proposed the one it
// makes. A save after which nobody signs in (no host, or no user) passes:
// setting either later is a change that needs the password.
func checkMailPassword(values map[string]json.RawMessage, cur, proposed *settings.Snapshot) error {
	if _, given := values["smtp.password"]; given || !cur.SMTP.PasswordSet {
		return nil
	}
	next := cur.SMTP
	var changed []string
	for _, k := range mailDestination {
		if _, ok := values[k]; !ok {
			continue
		}
		was := next
		switch k {
		case "smtp.host":
			next.Host = proposed.SMTP.Host
		case "smtp.port":
			next.Port = proposed.SMTP.Port
		case "smtp.username":
			next.Username = proposed.SMTP.Username
		case "smtp.tls":
			next.TLS = proposed.SMTP.TLS
		}
		if next != was {
			changed = append(changed, k)
		}
	}
	if len(changed) == 0 || next.Host == "" || next.Username == "" {
		return nil
	}
	return serviceErr(KindInvalid, "%s: changing where the mail password is sent needs the password again: give smtp.password in the same save",
		strings.Join(changed, ", "))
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
