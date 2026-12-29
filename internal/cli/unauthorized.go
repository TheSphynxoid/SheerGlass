package cli

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// errTokenRevoked is what a 401 outside the sign-in commands means: the
// saved token was refused (revoked when the authenticator was reset, or the
// token rotated). It names no token and carries no response body.
var errTokenRevoked = errors.New("your saved token no longer works (it may have been revoked); sign in again with `sheerglass login` " +
	"(after an authenticator reset, `sheerglass login --confirm`; if you belong to several organisations, `sheerglass org use <slug>` afterwards)")

// errUnknownRoute is what an unknown route means: the server is older than
// this CLI, or serves the route on its private address only. sayWhoIsOlder
// adds what is known.
var errUnknownRoute = errors.New("the server does not know this command at this address")

// unknownCommand is the name of a command this program doesn't know.
type unknownCommand string

func (e unknownCommand) Error() string {
	return fmt.Sprintf("unknown command %q; run sheerglass help", string(e))
}

// flagFirst is a flag given before the command's name, where this program
// reads a command: flags go after it.
type flagFirst string

func (e flagFirst) Error() string {
	return fmt.Sprintf("%s comes before the command: put flags after the command, as in `sheerglass status %s ...`; run sheerglass help", string(e), string(e))
}

// unknownSubcommand marks what a group of commands answers to a subcommand it
// doesn't know. The text and the exit code stay those of err, which doesn't
// repeat the word: somebody may have typed a secret there.
type unknownSubcommand struct{ err error }

func (e unknownSubcommand) Error() string { return e.err.Error() }
func (e unknownSubcommand) Unwrap() error { return e.err }

// unknownSub is err for a group called with args, marked if they name a
// subcommand other than the group's known ones. A group alone, or with a flag
// first, is a wrong command line like any other.
func unknownSub(args []string, err error, known ...string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") || slices.Contains(known, args[0]) {
		return err
	}
	return unknownSubcommand{err}
}

// explain rewrites a 401 from the server into errTokenRevoked, and an
// unknown route into errUnknownRoute. Every other error, and every other
// status, passes through unchanged. The sign-in commands map their own 401
// with signInErr before an error reaches here.
func explain(err error) error {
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
