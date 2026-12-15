package cli

import (
	"errors"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// errTokenRevoked is what a 401 outside the sign-in commands means: the
// saved token was refused (revoked when the authenticator was reset, or the
// token rotated). It names no token and carries no response body.
var errTokenRevoked = errors.New("your saved token no longer works (it may have been revoked); sign in again with `sheerglass login` " +
	"(after an authenticator reset, `sheerglass login --confirm`; if you belong to several organisations, `sheerglass org use <slug>` afterwards)")

// errUnknownRoute is what an unknown route means: the server is older than
// this CLI and lacks the command.
var errUnknownRoute = errors.New("the server does not support this command; it is likely older than this CLI " +
	"(upgrade sheerglassd, or use the CLI of the server's version)")

// explain rewrites a 401 from the server into errTokenRevoked, and an
// unknown route into errUnknownRoute. Every other error, and every other
// status, passes through unchanged. The sign-in commands map their own 401
// with signInErr before an error reaches here.
func explain(err error) error {
	var ce *ciErr
	if errors.As(err, &ce) {
		var ae *api.Error
		if errors.As(ce.err, &ae) && unknownRoute(ae) {
			return errCIOlder
		}
		if ce.tokenless {
			return ce.err // a 401 there is not about the saved token
		}
		return explain(ce.err)
	}
	var nt *tokenlessErr
	if errors.As(err, &nt) {
		return nt.err
	}
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return errTokenRevoked
	}
	if errors.As(err, &ae) && unknownRoute(ae) {
		return errUnknownRoute
	}
	return err
}

// unknownRoute reports whether ae is the server serving no such route: by
// its code, or, from a server older than error codes, by the catch-all's
// bare "not found" (every other 404 names what it did not find).
func unknownRoute(ae *api.Error) bool {
	if ae.Status != http.StatusNotFound {
		return false
	}
	if ae.Code != "" {
		return ae.Code == api.CodeUnknownRoute
	}
	return ae.Message == "not found"
}

// tokenlessErr marks an error from a request that sent no saved token (an
// invite acceptance): a 401 there is not about the saved token.
type tokenlessErr struct{ err error }

func (e *tokenlessErr) Error() string { return e.err.Error() }

// noSavedToken marks err so explain leaves it alone.
func noSavedToken(err error) error { return &tokenlessErr{err} }
