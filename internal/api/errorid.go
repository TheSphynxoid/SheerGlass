package api

import (
	"crypto/rand"
	"encoding/hex"
	"log"
)

// LogInternal logs err, an internal error of area ("api", "ui", "oauth"),
// under a new error id and returns the id. The id goes into the answer
// (ErrorBody.ErrorID), so a person who reports a 500 gives the one journal
// line it matches. err never carries a secret (the callers' rule); the id
// is random and says nothing of the request.
func LogInternal(area string, err error) string {
	id := newErrorID()
	log.Printf("sheerglassd: %s: error %s: %v", area, id, err)
	return id
}

// newErrorID is a new request id: 12 random hex digits, saying nothing of
// the request. A 500 carries one (LogInternal), and so does a refused CI
// deploy, to find its audit entry.
func newErrorID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
