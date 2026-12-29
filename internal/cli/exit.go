package cli

import (
	"errors"
	"net/http"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The exit codes of a failed command, so a script can tell why it failed
// without reading the message. `run` exits with its command's own code
// instead (ExitError).
const (
	exitOther    = 1 // anything else
	exitUsage    = 2 // the command line is wrong
	exitNotFound = 3 // what it names does not exist, or is out of reach
	exitDenied   = 4 // no valid token, or the token may not do this
	exitConflict = 5 // the current state refuses it; often worth retrying
	exitHeld     = 6 // an agent's request waits for a person's approval
)

// usageErr is a command line the command cannot run.
type usageErr struct{ msg string }

func (e usageErr) Error() string { return e.msg }

// codedErr is a failure the CLI found itself that a script tells apart as
// it would the server's: exit is one of the codes above.
type codedErr struct {
	exit int
	msg  string
}

func (e codedErr) Error() string { return e.msg }

// exitFor is the exit code of err, a command's failure: from the API's
// error code, or its status from a server older than codes.
func exitFor(err error) int {
	var ue usageErr
	var ff flagFirst
	if errors.As(err, &ue) || errors.As(err, &ff) || isFlagError(err) {
		return exitUsage
	}
	var ce codedErr
	if errors.As(err, &ce) {
		return ce.exit
	}
	var ae *api.Error
	if !errors.As(err, &ae) {
		return exitOther
	}
	switch code := ae.Code; {
	case code == api.CodeApprovalRequired:
		return exitHeld
	case code == api.CodeNotFound, code == "" && ae.Status == http.StatusNotFound:
		return exitNotFound
	case slices.Contains([]string{api.CodeUnauthenticated, api.CodeForbidden, api.CodeApprovalRefused}, code),
		code == "" && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden):
		return exitDenied
	case slices.Contains([]string{api.CodeConflict, api.CodeRetry, api.CodePlanChanged, api.CodeAgentTooOld}, code),
		code == "" && ae.Status == http.StatusConflict:
		return exitConflict
	}
	return exitOther
}

// errFlag marks a flag the flag package refused.
type errFlag struct{ err error }

func (e errFlag) Error() string { return e.err.Error() }
func (e errFlag) Unwrap() error { return e.err }

func isFlagError(err error) bool {
	var fe errFlag
	return errors.As(err, &fe)
}

// errorJSON is how a failure prints with --json: on stderr, one object.
type errorJSON struct {
	Error   string `json:"error"`
	Code    string `json:"code,omitempty"`
	Status  int    `json:"status,omitempty"`
	ErrorID string `json:"error_id,omitempty"`
	// RenamedTo is the API's: there when the name given is an app's former
	// one.
	RenamedTo *string `json:"renamed_to,omitempty"`
	Exit      int     `json:"exit"`
}

// wantsJSON reports whether the command line asks for JSON: a --json flag
// before any "--" (after it, the arguments are a command's own).
func wantsJSON(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "--json", "-json", "--json=true", "-json=true":
			return true
		}
	}
	return false
}
