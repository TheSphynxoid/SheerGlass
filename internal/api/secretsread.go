package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// SecretsProofFor is how long a web session's proof of its person (its
// sign-in, or an authenticator code entered since) lets it reach secrets'
// values: past it the web UI asks for a code again. An API token is a
// credential of its own and is not asked.
//
// The proof covers the ways a web session reaches a value or a credential
// that reaches values: showing one (RevealSecret), downloading them
// (ExportSecrets), querying a database (DBQuery), a run given secrets
// (StartRun) and reading the output of a run that needs secrets.read
// (RunOutput), copying out of a volume (CopyOut); making what could read them
// on its own: a token, an integration token or an agent's access with a scope
// that carries secrets.read (CreateToken, ConsentDevice, ConsentCode), an
// invite or a role that does (CreateInvite, SetMemberAccess); an operator's
// join token, operator invite, new operator, node grant and node key approval
// (MintJoinToken, CreatePlatformInvite, SetOperator, GrantNode,
// ApproveNodeKey); a webhook's signing secret (CreateChannel,
// RotateWebhookSecret and the box's); a new backup destination
// (SaveSettings); an operator's recovery of an account (UnlockAccount,
// ResetTOTP); and a move into another organisation (MoveApp). It leaves an
// app's logs, and what an app's own code does, to logs.read and deploy.
// docs/install.md lists both: TestProofDocMatchesCode keeps them to the code
// function by function, and internal/ui's TestProofDocMatchesRoutes route by
// route.
const SecretsProofFor = 15 * time.Minute

// ErrProofNeeded is the refusal of a web session that proved its person
// longer ago than SecretsProofFor: the web UI asks for an authenticator code.
var ErrProofNeeded = &ServiceError{Kind: KindForbidden,
	Message: "forbidden: enter a code from your authenticator first: reading a secret's value, or what leads to one, needs a sign-in or a code within the last 15 minutes"}

// readsSecrets reports whether perms reach a secret's value: a token, an
// agent's access, an invite or a role that holds them needs, from a web
// session, a recent proof (needProof).
func readsSecrets(perms authz.Set) bool { return perms.Has(authz.SecretsRead) }

// tokenNeedsProof reports whether a token with scopes would reach on its own
// what a web session reaches only with a recent proof: a secret's value, or
// a webhook's signing secret (notify.manage, which the write scope holds).
func tokenNeedsProof(scopes []Scope) bool {
	for _, sc := range scopes {
		if p := scopeNeeds(sc); readsSecrets(p) || p.Has(authz.NotifyManage) {
			return true
		}
	}
	return false
}

// scopesReadSecrets reports whether a token or a grant with scopes would
// reach a secret's value.
func scopesReadSecrets(scopes []Scope) bool {
	for _, sc := range scopes {
		if readsSecrets(scopeNeeds(sc)) {
			return true
		}
	}
	return false
}

// needProof refuses (ErrProofNeeded) a's web session unless it proved its
// person within SecretsProofFor. A caller that is no web session (a token)
// is not asked.
func (s *Service) needProof(ctx context.Context, a Actor) error {
	if a.SessionHash == "" {
		return nil
	}
	row, err := s.st.SessionByHash(ctx, a.SessionHash)
	if errors.Is(err, store.ErrNotFound) {
		return serviceErr(KindForbidden, "forbidden: this session has ended")
	}
	if err != nil {
		return err
	}
	now := s.now()
	if row.ProvedAt.IsZero() || now.Sub(row.ProvedAt) > SecretsProofFor || row.ProvedAt.After(now.Add(time.Minute)) {
		return ErrProofNeeded
	}
	return nil
}

// ExportSecrets returns every secret of app as a .env file (EnvFile), and
// its names; the vault audits secrets.export with the names, never a value.
// It needs secrets.read on the app, as RevealSecret does, and from a web
// session a recent proof (needProof).
func (s *Service) ExportSecrets(ctx context.Context, a Actor, app string) (ExportResponse, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "ExportSecrets"); err != nil {
		return ExportResponse{}, err
	}
	if err := s.can(ctx, a, authz.SecretsRead, app); err != nil {
		return ExportResponse{}, err
	}
	if app == backup.PlatformApp {
		return ExportResponse{}, serviceErr(KindForbidden, "platform secrets (%s) can be set but not revealed", backup.PlatformApp)
	}
	if err := checkApp(app); err != nil {
		return ExportResponse{}, err
	}
	sc, err := s.scope(ctx, a, authz.SecretsRead)
	if err != nil {
		return ExportResponse{}, err
	}
	if _, err := readAppID(ctx, sc, app); err != nil {
		return ExportResponse{}, err
	}
	if err := s.needProof(ctx, a); err != nil {
		return ExportResponse{}, err
	}
	vals, err := s.vault.Export(ctx, sc, app, a.Name)
	if err != nil {
		return ExportResponse{}, outOfScope(err, app)
	}
	names := slices.Sorted(func(yield func(string) bool) {
		for k := range vals {
			if !yield(k) {
				return
			}
		}
	})
	return ExportResponse{App: app, Names: nonNil(names), Env: EnvFile(vals)}, nil
}

// handleExportSecrets answers POST /v1/apps/{app}/secrets/export
// (Service.ExportSecrets). The answer is not kept by any cache.
func (s *Server) handleExportSecrets(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.ExportSecrets(r.Context(), p.as(r.Context()), r.PathValue("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// EnvFile is vals as a .env file, one NAME=value a line in name order. A
// value of only letters, digits and _ . / : @ % + = , - stands as it is;
// any other is in double quotes, with \ " $ and ` escaped by \, and a line
// break, a carriage return and a tab written \n, \r and \t (the form dotenv
// libraries and docker compose read).
func EnvFile(vals map[string]string) string {
	var b strings.Builder
	names := make([]string, 0, len(vals))
	for k := range vals {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		fmt.Fprintf(&b, "%s=%s\n", k, envValue(vals[k]))
	}
	return b.String()
}

func envValue(v string) string {
	plain := v != ""
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:@%+=,-", r)) {
			plain = false
			break
		}
	}
	if plain {
		return v
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch r {
		case '\\', '"', '$', '`':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
