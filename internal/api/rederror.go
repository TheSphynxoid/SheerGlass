package api

import (
	"context"
	"errors"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The redaction of other tools' error text (restic, the Postgres tools,
// rsync) at its intake (nodetext.go), before it is stored, audited or put in
// a notification, and outside any transaction. It is redacted once and
// before the cut to maxRunError: a cut first could leave a secret's prefix
// that no longer matches. What is read of it is bounded (maxToolTextRead),
// and the start of a secret that that bound cuts is taken out too
// (redact.Set). Docker's messages are not redacted but replaced (classify).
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
			vals = append(vals, secretForms(v)...)
		}
	}
	return vals, nil
}

// minSecretLine is the length from which a line of a multi-line secret is
// removed on its own. A PEM key's lines are 64 bytes; a shorter line
// ("{", "}", "port: 8080") is too often ordinary text.
const minSecretLine = 16

// secretForms is what is removed for the secret value v: v itself, v
// without the space around it (a value is often stored with the newline that
// ends its file, which a tool drops) and, for one of several lines (a PEM key), each line of at least
// minSecretLine bytes without the space around it, since a tool may quote
// one line or join them another way.
func secretForms(v string) []string {
	out := []string{v, strings.TrimRight(v, "\r\n"), strings.TrimSpace(v)} // an empty one removes nothing
	if !strings.Contains(v, "\n") {
		return out
	}
	for line := range strings.Lines(v) {
		if line = strings.TrimSpace(line); len(line) >= minSecretLine {
			out = append(out, line)
		}
	}
	return out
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
	return redact.Secrets(text, vals...)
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
