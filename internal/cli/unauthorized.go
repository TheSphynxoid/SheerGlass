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

// explain rewrites a 401 from the server into errTokenRevoked. Every other
// error, and every other status, passes through unchanged. The sign-in
// commands map their own 401 with signInErr before an error reaches here.
func explain(err error) error {
	var nt *tokenlessErr
	if errors.As(err, &nt) {
		return nt.err
	}
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return errTokenRevoked
	}
	return err
}

// tokenlessErr marks an error from a request that sent no saved token (an
// invite acceptance): a 401 there is not about the saved token.
type tokenlessErr struct{ err error }

func (e *tokenlessErr) Error() string { return e.err.Error() }

// noSavedToken marks err so explain leaves it alone.
func noSavedToken(err error) error { return &tokenlessErr{err} }
