package ciauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// Claims are a verified GitHub Actions OIDC token's claims, as a CI deploy
// reads them. The sub claim is kept but never parsed: its form depends on
// the repository's age and customisation, so rules match claim by claim.
type Claims struct {
	Issuer, Subject, Audience, JTI string

	IssuedAt, NotBefore, Expiry time.Time

	Ref, RefType, SHA, Repository, RepositoryID, RepositoryOwner, RepositoryOwnerID string
	WorkflowRef, JobWorkflowRef, JobWorkflowSHA, Environment, EventName             string
	RunID, RunAttempt, RunnerEnvironment, Actor, ActorID                            string
}

// Provenance is what a deploy records of the token that made it: never the
// token itself, its jti or its audience.
type Provenance struct {
	Rule              string `json:"rule"`
	Issuer            string `json:"issuer"`
	Repository        string `json:"repository"`
	RepositoryID      string `json:"repository_id"`
	Ref               string `json:"ref"`
	SHA               string `json:"sha"`
	WorkflowRef       string `json:"workflow_ref"`
	JobWorkflowRef    string `json:"job_workflow_ref"`
	Environment       string `json:"environment"`
	EventName         string `json:"event_name"`
	RunID             string `json:"run_id"`
	RunAttempt        string `json:"run_attempt"`
	RunnerEnvironment string `json:"runner_environment"`
	Actor             string `json:"actor"`
	ActorID           string `json:"actor_id"`
}

// Provenance is what a deploy by rule (its name) records of c.
func (c Claims) Provenance(rule string) Provenance {
	return Provenance{
		Rule: rule, Issuer: c.Issuer, Repository: c.Repository, RepositoryID: c.RepositoryID,
		Ref: c.Ref, SHA: c.SHA, WorkflowRef: c.WorkflowRef, JobWorkflowRef: c.JobWorkflowRef,
		Environment: c.Environment, EventName: c.EventName, RunID: c.RunID, RunAttempt: c.RunAttempt,
		RunnerEnvironment: c.RunnerEnvironment, Actor: c.Actor, ActorID: c.ActorID,
	}
}

// RunURL is the GitHub page of the run attempt that deployed, or "" when
// the provenance lacks the repository, the run or its attempt.
func (p Provenance) RunURL() string {
	if p.Repository == "" || p.RunID == "" || p.RunAttempt == "" {
		return ""
	}
	return "https://github.com/" + p.Repository + "/actions/runs/" + p.RunID + "/attempts/" + p.RunAttempt
}

// flexString is a claim GitHub sends as a JSON string; a whole number is
// taken too, as its digits. Anything else (a fraction, a bool, an object)
// is refused.
type flexString string

func (s *flexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case bytes.Equal(b, []byte("null")):
		*s = ""
		return nil
	case len(b) > 0 && b[0] == '"':
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*s = flexString(v)
		return nil
	}
	if _, err := strconv.ParseUint(string(b), 10, 64); err != nil {
		return errors.New("ciauth: a claim is neither a string nor a whole number")
	}
	*s = flexString(b)
	return nil
}

// numericDate is a JWT NumericDate: seconds since the epoch, a JSON number.
type numericDate struct {
	t   time.Time
	set bool
}

func (d *numericDate) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*d = numericDate{}
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		return errors.New("ciauth: a time claim is not a number")
	}
	f, err := strconv.ParseFloat(string(b), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1e11 {
		return errors.New("ciauth: a time claim is not a time")
	}
	sec, frac := math.Modf(f)
	*d = numericDate{t: time.Unix(int64(sec), int64(frac*1e9)).UTC(), set: true}
	return nil
}

// rawClaims is the payload as signed. Aud stays raw: only a single string
// is an audience.
type rawClaims struct {
	Iss               flexString      `json:"iss"`
	Sub               flexString      `json:"sub"`
	Aud               json.RawMessage `json:"aud"`
	JTI               flexString      `json:"jti"`
	Iat               numericDate     `json:"iat"`
	Nbf               numericDate     `json:"nbf"`
	Exp               numericDate     `json:"exp"`
	Ref               flexString      `json:"ref"`
	RefType           flexString      `json:"ref_type"`
	SHA               flexString      `json:"sha"`
	Repository        flexString      `json:"repository"`
	RepositoryID      flexString      `json:"repository_id"`
	RepositoryOwner   flexString      `json:"repository_owner"`
	RepositoryOwnerID flexString      `json:"repository_owner_id"`
	WorkflowRef       flexString      `json:"workflow_ref"`
	JobWorkflowRef    flexString      `json:"job_workflow_ref"`
	JobWorkflowSHA    flexString      `json:"job_workflow_sha"`
	Environment       flexString      `json:"environment"`
	EventName         flexString      `json:"event_name"`
	RunID             flexString      `json:"run_id"`
	RunAttempt        flexString      `json:"run_attempt"`
	RunnerEnvironment flexString      `json:"runner_environment"`
	Actor             flexString      `json:"actor"`
	ActorID           flexString      `json:"actor_id"`
}

// audience is the payload's aud when it is a single JSON string; an array,
// even of one, is no audience.
func (r rawClaims) audience() (string, bool) {
	b := bytes.TrimSpace(r.Aud)
	if len(b) == 0 || b[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return "", false
	}
	return s, true
}

func (r rawClaims) claims(aud string) Claims {
	return Claims{
		Issuer: string(r.Iss), Subject: string(r.Sub), Audience: aud, JTI: string(r.JTI),
		IssuedAt: r.Iat.t, NotBefore: r.Nbf.t, Expiry: r.Exp.t,
		Ref: string(r.Ref), RefType: string(r.RefType), SHA: string(r.SHA),
		Repository: string(r.Repository), RepositoryID: string(r.RepositoryID),
		RepositoryOwner: string(r.RepositoryOwner), RepositoryOwnerID: string(r.RepositoryOwnerID),
		WorkflowRef: string(r.WorkflowRef), JobWorkflowRef: string(r.JobWorkflowRef),
		JobWorkflowSHA: string(r.JobWorkflowSHA), Environment: string(r.Environment),
		EventName: string(r.EventName), RunID: string(r.RunID), RunAttempt: string(r.RunAttempt),
		RunnerEnvironment: string(r.RunnerEnvironment), Actor: string(r.Actor), ActorID: string(r.ActorID),
	}
}

// issuerOf reads only iss from an unverified payload, to pick the issuer
// whose keys check it. Nothing else is read before the signature.
func issuerOf(payload []byte) (string, bool) {
	var p struct {
		Iss json.RawMessage `json:"iss"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return "", false
	}
	var iss string
	if err := json.Unmarshal(p.Iss, &iss); err != nil || strings.TrimSpace(iss) == "" {
		return "", false
	}
	return iss, true
}
