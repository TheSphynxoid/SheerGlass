package cli

import (
	"errors"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// errTokenRevoked is what a 401 outside the sign-in commands means: the
// saved token was refused (revoked when the authenticator was reset, or the
// token rotated). It names no token and carries no response body.
var errTokenRevoked = errors.New("your saved token no longer works (it may have been revoked); sign in with `sheerglass login`")

// explain rewrites a 401 from the server into errTokenRevoked. Every other
// error, and every other status, passes through unchanged. The sign-in
// commands map their own 401 with signInErr before an error reaches here.
func explain(err error) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return errTokenRevoked
	}
	return err
}
