package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Secret pipes. A secret can travel inside SheerGlass while the agent only
// names it: the body of a secret write is {"value":"…"} or
// {"from":"<app>/<NAME>"}, and the server reads the source when the write
// runs (after any approval), with the person's own rights. The value is
// never in a request, a hold, a response, a log or an audit entry.
//
// A pipe has no target outside SheerGlass: only SetSecret and
// SetBackupSecret resolve a reference (TestPipesOnlyInward), and both write
// a secret of this organisation's vault.
//
// A fill-in request is the other way round: the agent asks for a secret it
// does not have, the person types it into the web UI (FillSecret), and it
// goes straight to the vault. The value never passes through the agent.

// SecretValueRequest is the body of PUT secret endpoints: a value, or the
// name of another secret to copy ("<app>/<NAME>"), not both.
type SecretValueRequest struct {
	Value string `json:"value"`
	From  string `json:"from,omitempty"`
	// NewApp makes the app with this secret, its first, and is refused if
	// there is an app of that name (the apps route only).
	NewApp bool `json:"new_app,omitempty"`
}

type secretRefKey struct{}

// withSecretRef carries a reference from a handler to SetSecret or
// SetBackupSecret, which resolve it. The reference rides in the context so
// that the service methods keep their signatures; only this package can set
// it, and a value that merely looks like a reference is never one.
func withSecretRef(ctx context.Context, ref string) context.Context {
	return context.WithValue(ctx, secretRefKey{}, ref)
}

// withoutSecretRef is ctx once its reference has been resolved.
func withoutSecretRef(ctx context.Context) context.Context {
	return context.WithValue(ctx, secretRefKey{}, nil)
}

// secretRefOf is the reference ctx carries.
func secretRefOf(ctx context.Context) (string, bool) {
	ref, ok := ctx.Value(secretRefKey{}).(string)
	return ref, ok
}

// readSecretBody reads a secret write's body and puts a reference in ctx.
func readSecretBody(w http.ResponseWriter, r *http.Request) (ctx context.Context, value string, newApp, ok bool) {
	var req SecretValueRequest
	if !readJSON(w, r, &req) {
		return nil, "", false, false
	}
	ctx = r.Context()
	if req.From != "" {
		ctx = withSecretRef(ctx, req.From)
	}
	return ctx, req.Value, req.NewApp, true
}

// parseRef splits "<app>/<NAME>" (this organisation's secret; no
// organisation, no platform secret).
func parseRef(ref string) (app, name string, err error) {
	app, name, ok := strings.Cut(ref, "/")
	if !ok || strings.Contains(name, "/") {
		return "", "", serviceErr(KindInvalid, "from must be <app>/<NAME>")
	}
	if app == backup.PlatformApp {
		return "", "", serviceErr(KindForbidden, "forbidden: the platform's own secrets are never copied")
	}
	if err := checkApp(app); err != nil {
		return "", "", serviceErr(KindInvalid, "from must be <app>/<NAME>")
	}
	if err := checkSecretName(name); err != nil {
		return "", "", serviceErr(KindInvalid, "from must be <app>/<NAME>")
	}
	return app, name, nil
}

// resolveRef reads the secret ref names, for a copy into another secret of
// the same organisation. The person must hold the secrets right and be a
// member of the organisation (the secret is read with their own rights), and
// the value is returned to the caller alone: never echoed, never audited.
// The read is audited as secret.pipe with names only.
func (s *Service) resolveRef(ctx context.Context, a Actor, ref string) (string, error) {
	if err := s.canAny(ctx, a, authz.SecretsRead); err != nil {
		return "", err
	}
	if err := s.requireMember(ctx, a, "SetSecret"); err != nil {
		return "", err
	}
	app, name, err := parseRef(ref)
	if err != nil {
		return "", err
	}
	// The value is read from the source app: it needs secrets.read there,
	// checked before the vault is read. An app outside a's scope answers
	// as an unknown one does (404 `app "<name>" not found`); an app a sees
	// without secrets.read is 403 naming secrets.read. The target's
	// secrets.write is the caller's check (SetSecret, SetBackupSecret).
	//
	// A pipe is a copy made now, not a link: a deploy resolves only the
	// app's own secrets (resolve.Input.Vault is asked for App.Name alone),
	// so no later deploy reads the source on anyone's behalf, and this is
	// the only check a pipe needs.
	if err := s.can(ctx, a, authz.SecretsRead, app); err != nil {
		return "", s.orOldName(ctx, a, app, err)
	}
	if err := s.oldName(ctx, s.st, a, app); err != nil {
		return "", err
	}
	sc, err := s.scope(ctx, a, authz.SecretsRead)
	if err != nil {
		return "", err
	}
	if h := s.beforePipeRead.Load(); h != nil {
		(*h)(app)
	}
	v, err := s.vault.Resolve(ctx, sc, app, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", serviceErr(KindNotFound, "secret %s/%s not found", app, name)
	}
	if errors.Is(err, store.ErrOutOfScope) {
		return "", appNotFound(app)
	}
	if err != nil {
		return "", fmt.Errorf("api: read the secret to copy: %w", err)
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "secret.pipe", Target: app + "/" + name, App: app,
		Data: map[string]any{"app": app, "name": name}}); err != nil {
		return "", fmt.Errorf("api: audit the secret to copy: %w", err)
	}
	return v, nil
}

// secretWriteRule judges a secret write whose body is a SecretValueRequest:
// a reference is risky ("copy KEY from api to web"); a value is risky when
// riskyValue says so (summary then). The value is always a secret field.
func secretWriteRule(req HeldRequest, to string, riskyValue bool, valueSummary string) Risk {
	r := Risk{SecretFields: []string{"value"}}
	var body SecretValueRequest
	if decodeBody(req, &body) && body.From != "" {
		app, name, err := parseRef(body.From)
		if err != nil {
			return r // the call refuses it: it does nothing
		}
		r.Risky = true
		r.Summary = "copy " + code(name) + " from " + code(app) + " to " + to
		if target := req.Path["name"]; target != "" && target != name {
			r.Summary += " as " + code(target)
		}
		return r
	}
	if riskyValue {
		r.Risky, r.Summary = true, valueSummary
	}
	return r
}

// ---- fill-in requests ----

const fillMethod = "RequestSecretFill"

// fillRule holds every fill-in request of an agent: it is a request to the
// person. A request the call would refuse anyway is not held. The value of
// a gate token admits whoever holds it: the approval says which service and
// entry (gateTokenLines).
func fillRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	app, name := req.Path["app"], req.Path["name"]
	if app == backup.PlatformApp || checkApp(app) != nil || checkSecretName(name) != nil {
		return Risk{}, nil
	}
	if len(bytes.TrimSpace(req.Body)) > 0 {
		return Risk{}, nil // refused by the route: a fill-in request carries no value, so none is ever held
	}
	r := Risk{Risky: true, Summary: fmt.Sprintf("ask you to fill in the secret %s of %s", code(name), code(app))}
	sc, err := s.ruleScope(ctx, a, authz.SecretsWrite)
	if sc == nil || err != nil {
		return r, err
	}
	gates, err := s.gateTokenLines(ctx, sc, app, name)
	if err != nil || gates == nil {
		return r, err
	}
	return Risk{Risky: r.Risky, Summary: r.Summary, Lines: gates}, nil
}

// handleSecretFill answers POST /v1/apps/{app}/secrets/{name}/fill
// (Service.RequestSecretFill).
func (s *Server) handleSecretFill(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Body != nil {
		if b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10)); len(bytes.TrimSpace(b)) > 0 {
			writeError(w, http.StatusBadRequest, "a fill-in request has no body: the person types the value in the web UI")
			return
		}
	}
	if err := s.RequestSecretFill(r.Context(), p.as(r.Context()), r.PathValue("app"), r.PathValue("name")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RequestSecretFill is the fill-in route's call. An agent's request never
// gets here: it is held for the person (fillRule), who types the value
// (FillSecret). It carries no value. For anyone else the route has nothing
// to do: a person sets the value directly.
func (s *Service) RequestSecretFill(ctx context.Context, a Actor, app, name string) error {
	if err := s.can(ctx, a, authz.SecretsWrite, app); err != nil {
		return err
	}
	if app == backup.PlatformApp {
		return serviceErr(KindForbidden, "forbidden: the platform's own secrets are not filled in this way")
	}
	if err := checkApp(app); err != nil {
		return err
	}
	if err := checkSecretName(name); err != nil {
		return err
	}
	return serviceErr(KindInvalid, "only an agent asks for a fill-in: set the value yourself with `sheerglass secret set %s %s`", app, name)
}

// maxFillValue bounds a typed value (as the CLI bounds one from stdin).
const maxFillValue = 1 << 20

// fillTarget reads the app and name a fill-in hold asks for.
func fillTarget(h store.ApprovalHold) (app, name string, err error) {
	var doc struct {
		Path map[string]string `json:"path"`
	}
	if json.Unmarshal(h.MaskedRequest, &doc) != nil {
		return "", "", serviceErr(KindInvalid, "this request cannot be filled in")
	}
	app, name = doc.Path["app"], doc.Path["name"]
	if app == backup.PlatformApp || checkApp(app) != nil || checkSecretName(name) != nil {
		return "", "", serviceErr(KindInvalid, "this request cannot be filled in")
	}
	return app, name, nil
}

// FillSecret answers a fill-in request: the person, signed in to the web UI
// with a code from the last 5 minutes (as approving needs), types the value;
// it is stored in the vault and the request is marked used, so the agent
// sees it as set. The value goes nowhere else: not into the hold, the
// audit entry (approval.fill, names only) or any error. notice, when not
// "", says that the value stands and its ingress node is not told yet
// (gatePending).
func (s *Service) FillSecret(ctx context.Context, a Actor, sessionHash, id, value string) (notice string, err error) {
	if err := decider(a, "FillSecret", sessionHash); err != nil {
		return "", err
	}
	if value == "" {
		return "", serviceErr(KindInvalid, "secret value is empty")
	}
	if len(value) > maxFillValue {
		return "", serviceErr(KindInvalid, "secret value is over %d bytes", maxFillValue)
	}
	if err := checkSecretValue(value); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	sc, err := s.scope(ctx, a, authz.SecretsWrite)
	if err != nil {
		return "", err
	}
	now := s.now()
	// A gate token's hashes are made again from the value, in the fill's
	// transaction, and its ingress node recomposed after.
	var gate gateOutcome
	var filled [2]string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		h, err := s.ownHold(ctx, tx, a, id, now)
		if err != nil {
			return err
		}
		if h.Damaged {
			return errHoldUnreadable
		}
		if h.Method != fillMethod {
			return serviceErr(KindInvalid, "this request asks for approval, not for a value")
		}
		if err := s.reauthFresh(ctx, tx, sessionHash, now); err != nil {
			return err
		}
		app, name, err := fillTarget(h)
		if err != nil {
			return err
		}
		// secrets.write on the hold's app, which a's handle holds or not:
		// an app outside a's scope answers as an unknown one does.
		if err := canIn(ctx, tx, a, authz.SecretsWrite, app); err != nil {
			return err
		}
		// A secret filled before the app's first deploy makes its apps
		// row in the same transaction, as SetSecret does, so the app is in
		// every scoped list.
		in := sc.In(tx)
		if err := s.oldName(ctx, tx, a, app); err != nil {
			return err
		}
		if _, err := in.EnsureApp(ctx, app); err != nil {
			return outOfScope(err, app)
		}
		if err := s.vault.Set(ctx, in, app, name, value, a.Name); err != nil {
			return outOfScope(err, app)
		}
		filled = [2]string{app, name}
		if gate, err = s.regate(ctx, tx, in, app, name, &value); err != nil {
			return err
		}
		if err := gate.valueRefused(name, value); err != nil {
			return err
		}
		if err := in.FinishHold(ctx, id); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "approval.fill", Target: id, App: app,
			Data: map[string]any{"app": app, "name": name, "grant": h.GrantID}})
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return "", errHoldDecided
	}
	if err != nil {
		return "", memberErr("fill secret", err)
	}
	if msg := s.regated(ctx, filled[0], filled[1], gate); msg != "" {
		return fmt.Sprintf("the secret %s of %s is set, and %s", filled[1], filled[0], msg), nil
	}
	return "", nil
}
