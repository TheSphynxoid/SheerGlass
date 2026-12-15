package api

import (
	"context"
	"errors"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Error text from a node (its agent's, or its engine's) may quote an app's
// secret: a container's start error repeats its command or its
// configuration. Such text is redacted here, where it arrives, before it
// is stored, audited or put in a notification, so every reader gets it
// clean. It is redacted once and before any cut: a cut first could leave a
// secret's prefix that no longer matches.
//
// What is removed is the values the vault holds then, as they are: a value
// replaced or deleted since, and one in another form (base64, URL- or
// JSON-escaped), is not found.

// errTextWithheld is stored in place of an error text whose secrets could
// not be read: without them nobody can tell whether it quotes one.
const errTextWithheld = "the error text was left out: the secrets to remove from it could not be read"

// secretValues is every secret value of apps (pseudo-apps included), of
// sc's organisation. A secret pipe's copy and a resource's password are the
// app's own secrets, so they are among them.
func (s *Service) secretValues(ctx context.Context, sc *store.Scoped, apps ...string) ([]string, error) {
	if s.vault == nil {
		return nil, errors.New("api: no vault to read the secrets from")
	}
	var vals []string
	for _, app := range apps {
		list, err := s.vault.List(ctx, sc, app)
		if err != nil {
			return nil, err
		}
		for _, m := range list {
			v, err := s.vault.Resolve(ctx, sc, app, m.Name)
			if err != nil {
				return nil, err
			}
			vals = append(vals, v)
		}
	}
	return vals, nil
}

// redactWith is text without vals, or errTextWithheld when reading them
// failed with err. "" stays "".
func redactWith(text string, vals []string, err error) string {
	switch {
	case text == "":
		return ""
	case err != nil:
		return errTextWithheld
	}
	return redact.Values(text, vals...)
}

// redactError is text, a node's error about app, without the secret values
// of app and of its organisation's _platform (a backup target's password
// among them); app "" is the box itself, with _platform's alone. text must
// be uncut, and so is the result. sc is an all-apps handle of the
// organisation, bound to the caller's transaction when it has one.
func (s *Service) redactError(ctx context.Context, sc *store.Scoped, app, text string) string {
	if text == "" {
		return ""
	}
	apps := []string{backup.PlatformApp}
	if app != "" && app != backup.PlatformApp {
		apps = append(apps, app)
	}
	vals, err := s.secretValues(context.WithoutCancel(ctx), sc, apps...)
	return redactWith(text, vals, err)
}

// nodeSecretValues is every secret value of every organisation granted
// node nodeID, and of the default organisation, whose _platform holds the
// box's own (the tunnel and registry tokens).
func (s *Service) nodeSecretValues(ctx context.Context, tx *store.Store, nodeID string) ([]string, error) {
	if s.vault == nil {
		return nil, errors.New("api: no vault to read the secrets from")
	}
	orgs, err := tx.NodeGrants(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if def := s.settings.DefaultOrg(); def != "" && !slices.Contains(orgs, def) {
		orgs = append(orgs, def)
	}
	var vals []string
	for _, org := range orgs {
		sc := s.eventScope(org, tx)
		apps, err := s.vault.Apps(ctx, sc)
		if err != nil {
			return nil, err
		}
		v, err := s.secretValues(ctx, sc, apps...)
		if err != nil {
			return nil, err
		}
		vals = append(vals, v...)
	}
	return vals, nil
}

// redactNodeError is text, an error of node nodeID that is about no one
// app, without any secret value of the node (nodeSecretValues). Only an
// operator reads such a text, so it tells no organisation of another's.
func (s *Service) redactNodeError(ctx context.Context, tx *store.Store, nodeID, text string) string {
	if text == "" {
		return ""
	}
	vals, err := s.nodeSecretValues(context.WithoutCancel(ctx), tx, nodeID)
	return redactWith(text, vals, err)
}

// redactReport redacts, in place, the error texts of rep, node nc's
// report: each container's error of its own app's values (redactError), so
// an organisation learns nothing of another's on a shared node, and the
// message of each event, which may quote any app, of the whole node's. A
// container no app is recorded for (the ingress's, a deleted app's) is
// treated as an event is. The vault is read only for a report that carries
// such a text, inside the report's transaction tx.
func (s *Service) redactReport(ctx context.Context, tx *store.Store, nc *store.NodeScoped, rep *Report) {
	ctx = context.WithoutCancel(ctx)
	var failing []string
	for _, c := range rep.Containers {
		if c.Error != "" {
			failing = append(failing, c.Name)
		}
	}
	// An owner that cannot be read is an unknown one: the whole node's
	// values are removed.
	owners, _ := nc.In(tx).ObjectOwners(ctx, failing)
	var all []string
	var allErr error
	read := false
	ofNode := func(text string) string {
		if text == "" {
			return ""
		}
		if !read {
			all, allErr = s.nodeSecretValues(ctx, tx, nc.Node())
			read = true
		}
		return redactWith(text, all, allErr)
	}
	for i := range rep.Containers {
		c := &rep.Containers[i]
		// Names are one per kind: a volume or a network of the same name
		// may be another app's, so only a container's record tells.
		if o, ok := owners[c.Name]; ok && o.Kind == string(names.Container) {
			c.Error = s.redactError(ctx, s.eventScope(o.Org, tx), o.App, c.Error)
			continue
		}
		c.Error = ofNode(c.Error)
	}
	for i := range rep.Events {
		rep.Events[i].Message = ofNode(rep.Events[i].Message)
	}
}
