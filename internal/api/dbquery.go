package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// DBQueryRequest is the body of POST /v1/apps/{app}/db/query: SQL to run in
// the postgres resource Resource of the app ("" for its only one), read-only
// unless Write.
type DBQueryRequest struct {
	Resource string `json:"resource,omitempty"`
	SQL      string `json:"sql"`
	Write    bool   `json:"write,omitempty"`
	Timeout  string `json:"timeout,omitempty"`
}

// maxQuerySQL bounds a query's text.
const maxQuerySQL = 64 << 10

// readOnlyOptions is the PGOPTIONS of a query without Write: every
// transaction it begins is read-only. It keeps a mistake from writing; SQL
// that sets it back can still write, so an agent's query is held whatever it
// says (dbQueryRule).
const readOnlyOptions = "-c default_transaction_read_only=on"

// hashAuditSQL is what a db.query entry's sql_fp is of.
const hashAuditSQL = "audit-sql"

// querySQLEnv is the variable a query's run gets its SQL in.
const querySQLEnv = "SG_QUERY_SQL"

// refToResource finds a service's references to resources in its env.
var refToResource = regexp.MustCompile(`\$\{resources\.([^.}]+)`)

// queryResource is the postgres resource of sp that a query names (name ""
// for the only one) and a service that uses it: the run joins that service's
// networks, where the resource answers to its own name.
func queryResource(app string, sp *spec.App, name string) (rn, service string, r spec.Resource, err error) {
	var pg []string
	for _, k := range slices.Sorted(maps.Keys(sp.Resources)) {
		if sp.Resources[k].Postgres != "" {
			pg = append(pg, k)
		}
	}
	switch {
	case name != "":
		res, ok := sp.Resources[name]
		if !ok || res.Postgres == "" {
			return "", "", spec.Resource{}, serviceErr(KindNotFound, "app %q has no postgres resource %q", app, name)
		}
		rn = name
	case len(pg) == 1:
		rn = pg[0]
	case len(pg) == 0:
		return "", "", spec.Resource{}, serviceErr(KindNotFound, "app %q has no postgres resource", app)
	default:
		return "", "", spec.Resource{}, serviceErr(KindInvalid, "app %q has more than one postgres resource (%s): name one", app, strings.Join(pg, ", "))
	}
	services := slices.Sorted(maps.Keys(sp.Services))
	for _, sn := range services {
		s := sp.Services[sn]
		if slices.Contains(slices.Collect(maps.Values(s.Mounts)), rn) {
			return rn, sn, sp.Resources[rn], nil
		}
		for _, v := range s.Env {
			for _, m := range refToResource.FindAllStringSubmatch(v, -1) {
				if m[1] == rn {
					return rn, sn, sp.Resources[rn], nil
				}
			}
		}
	}
	if len(services) == 0 {
		return "", "", spec.Resource{}, serviceErr(KindConflict, "app %q has no service to run the query beside", app)
	}
	return rn, services[0], sp.Resources[rn], nil
}

// checkQuery refuses a query that can't run, and gives its run's timeout.
func checkQuery(req DBQueryRequest) error {
	switch {
	case strings.TrimSpace(req.SQL) == "":
		return serviceErr(KindInvalid, "the SQL is empty")
	case len(req.SQL) > maxQuerySQL:
		return serviceErr(KindInvalid, "the SQL is longer than %d bytes", maxQuerySQL)
	case strings.IndexByte(req.SQL, 0) >= 0:
		return serviceErr(KindInvalid, "the SQL holds a NUL byte")
	case metaCommand(req.SQL):
		return serviceErr(KindInvalid, "the SQL holds a psql command (a line that begins with a backslash): only SQL is run")
	}
	return nil
}

// metaCommand reports whether sql holds what could read as one of psql's
// backslash commands: a line whose first character, past spaces and
// comments, is a backslash. psql -c takes the whole text as one SQL
// statement for the server unless its very first character is a backslash,
// so no meta-command runs either way; this refuses one before anything is
// held or run, wherever it stands.
func metaCommand(sql string) bool {
	for _, line := range strings.Split(sql, "\n") {
		for {
			line = strings.TrimLeft(line, " \t\r\f\v")
			if rest, ok := strings.CutPrefix(line, "/*"); ok {
				_, after, closed := strings.Cut(rest, "*/")
				if !closed {
					break
				}
				line = after
				continue
			}
			break
		}
		if strings.HasPrefix(line, "\\") {
			return true
		}
	}
	return false
}

// sqlFingerprint is the keyed fingerprint of sql run in app (its id) of org:
// db.query's sql_fp, the run's query_fp, and what an agent's held query is
// audited by.
func (s *Service) sqlFingerprint(ctx context.Context, org, appID, sql string) (string, error) {
	k, err := s.st.HashKey(ctx)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal([]string{org, appID, sql})
	if err != nil {
		return "", err
	}
	return k.Hash(hashAuditSQL, string(b)), nil
}

// DBQuery runs SQL in one of the app's postgres resources: psql in a run
// (StartRun's machinery) of the resource's own postgres image, beside a
// service that uses it, with the resource's user and database and its
// password as a secret of the run, never in its command or recorded env
// names. Without Write every transaction is read-only by default
// (readOnlyOptions), which SQL run as the app's role can turn off. It needs
// secrets.read and deploy on the app, and from a web session a recent proof
// of its person (needProof). The SQL waits sealed in the run's pending env
// (querySQLEnv) until the node fetches it; the run (query_fp) and the audit
// entry db.query (sql_fp) keep its keyed fingerprint, never its text.
func (s *Service) DBQuery(ctx context.Context, a Actor, app string, req DBQueryRequest) (RunInfo, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "DBQuery"); err != nil {
		return RunInfo{}, err
	}
	if err := s.can(ctx, a, authz.SecretsRead, app); err != nil {
		return RunInfo{}, err
	}
	if err := s.canRun(ctx, a, app); err != nil {
		return RunInfo{}, err
	}
	if err := checkApp(app); err != nil {
		return RunInfo{}, err
	}
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return RunInfo{}, err
	}
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	if err := checkQuery(req); err != nil {
		return RunInfo{}, err
	}
	sp, err := storedApp(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	if sp == nil {
		return RunInfo{}, s.noSpec(ctx, sc, app)
	}
	rn, service, res, err := queryResource(app, sp, req.Resource)
	if err != nil {
		return RunInfo{}, err
	}
	id, err := sc.AppData(ctx, app)
	if err != nil {
		return RunInfo{}, err
	}
	if id.Name == "" {
		return RunInfo{}, serviceErr(KindConflict, "app %q has no database yet: deploy it first", app)
	}
	if err := s.needProof(ctx, a); err != nil {
		return RunInfo{}, err
	}
	pw := postgres.PasswordSecret(rn)
	// The SQL waits with the run's env, sealed, until the node fetches it,
	// and is then dropped (store.Run.PendingEnv): the record keeps its
	// fingerprint, never its text.
	env := map[string]string{"PGHOST": rn, "PGPORT": postgres.Port, "PGUSER": id.Name, "PGDATABASE": id.Name, "PGAPPNAME": "sheerglass db query",
		querySQLEnv: req.SQL}
	if !req.Write {
		env["PGOPTIONS"] = readOnlyOptions
	}
	run := RunRequest{Service: service, Image: postgres.Image(res.Postgres), Env: env, Secrets: []string{pw}, Timeout: req.Timeout,
		// The password comes as the secret's own variable; psql reads
		// PGPASSWORD. The SQL comes as a variable too, never part of the
		// script.
		Command: []string{"sh", "-c", `PGPASSWORD="$` + pw + `" exec psql -X -v ON_ERROR_STOP=1 -c "$` + querySQLEnv + `"`}}
	fp, err := s.sqlFingerprint(ctx, a.Org, appID, req.SQL)
	if err != nil {
		return RunInfo{}, err
	}
	return s.startRun(ctx, a, app, run, runOpts{trigger: store.TriggerManual, queryFP: fp, inTx: func(tx *store.Store) error {
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "db.query", Target: app + "/" + rn, App: app,
			Data: map[string]any{"app": app, "resource": rn, "write": req.Write, "sql_fp": fp}})
		return err
	}})
}

// handleDBQuery answers POST /v1/apps/{app}/db/query (Service.DBQuery) with
// the run it started.
func (s *Server) handleDBQuery(w http.ResponseWriter, r *http.Request, p principal) {
	var req DBQueryRequest
	if !readJSON(w, r, &req) {
		return
	}
	info, err := s.DBQuery(r.Context(), p.as(r.Context()), r.PathValue("app"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// dbQueryRule holds every query of an agent's, read-only or not: the
// summary shows the SQL as code (cut, as summaries are; the approval page
// shows the request whole) and whether it may write. The audit log gets
// the SQL's fingerprint in its place (auditedSummary).
func dbQueryRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	var body DBQueryRequest
	if !decodeBody(req, &body) {
		return Risk{}, nil
	}
	app := req.Path["app"]
	if err := checkApp(app); err != nil {
		return Risk{}, err
	}
	if err := checkQuery(body); err != nil {
		return Risk{}, err
	}
	return Risk{Risky: true, Summary: querySummary(app, body, codeUpTo(body.SQL, maxCodeImage))}, nil
}

// querySummary is what an agent's query does, with sql as it is shown.
func querySummary(app string, body DBQueryRequest, sql string) string {
	what := "read-only by default (SQL can lift this)"
	if body.Write {
		what = "that may write"
	}
	where := code(app)
	if body.Resource != "" {
		where = codeIn(app, body.Resource)
	}
	return fmt.Sprintf("run SQL %s in the database of %s: %s", what, where, sql)
}
