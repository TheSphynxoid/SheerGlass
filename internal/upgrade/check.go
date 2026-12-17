package upgrade

import (
	"encoding/json"
	"fmt"
	"time"
)

// CheckRequest is sheerglassd's request for a release check, in
// /var/lib/sheerglassd/check-request.json. sheerglass-update-check.path
// starts the check when the file is written. Root never opens it: it holds
// only what sheerglassd itself wants to know later.
type CheckRequest struct {
	AskedAt time.Time `json:"asked_at"`
}

// CheckRun is the last release check, in /var/lib/sheerglass-update/check.json.
// Written by root when the check begins and again when it ends, read by
// sheerglassd. What went wrong is in security.json.
type CheckRun struct {
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"` // zero while it runs, or when it was killed
	Failed    bool      `json:"failed"`
}

// WriteCheckRequest writes r to path atomically, mode 0640.
func WriteCheckRequest(path string, r CheckRequest) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeAtomic(path, b, 0o640)
}

// ReadCheckRequest reads sheerglassd's own request file.
func ReadCheckRequest(path string) (*CheckRequest, error) {
	var r CheckRequest
	if err := readJSON(path, &r); err != nil {
		return nil, err
	}
	if r.AskedAt.IsZero() {
		return nil, fmt.Errorf("%s: no time", path)
	}
	return &r, nil
}

// WriteCheckRun writes r to path atomically, mode 0644.
func WriteCheckRun(path string, r CheckRun) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o644)
}

// ReadCheckRun reads check.json.
func ReadCheckRun(path string) (*CheckRun, error) {
	var r CheckRun
	if err := readJSON(path, &r); err != nil {
		return nil, err
	}
	if r.StartedAt.IsZero() {
		return nil, fmt.Errorf("%s: no time", path)
	}
	return &r, nil
}
