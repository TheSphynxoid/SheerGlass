package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// Run states.
const (
	RunQueued    = "queued"
	RunRunning   = "running"
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
	RunTimedOut  = "timed_out"
	RunSkipped   = "skipped"
	RunStopped   = "stopped"
)

// Run triggers.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule"
	TriggerJob      = "job"
)

// MaxRunOutput is how many trailing bytes of a run's output are kept.
const MaxRunOutput = 256 << 10

// runHistory is how many finished runs, skipped ones aside, are kept per
// job (or per service for one-off runs).
const runHistory = 50

// skipHistory is how many skipped runs are kept per job, apart from
// runHistory, so that skips do not push failed runs out of a job's history.
const skipHistory = 10

// ErrRunFinished is returned when a run is already finished (or not in a
// state that allows the change).
var ErrRunFinished = errors.New("store: run already finished")

// Run is one execution of a service's image: a one-off or a scheduled job.
// EnvNames and SecretNames are names only. PendingEnv holds `--env` values
// until the agent fetches the run.
type Run struct {
	// Damaged: the command or the env it waits with can't be opened, so it
	// can't be started.
	Damaged bool
	// Unopened: the same, but it may open later (IsDamaged).
	Unopened                                                  bool
	Org, ID, App, Service, Job, Trigger, Actor, NodeID, Image string
	Command, EnvNames, SecretNames                            []string
	PendingEnv                                                map[string]string
	Timeout                                                   time.Duration
	State                                                     string
	ExitCode                                                  *int
	Error                                                     string
	StopRequested                                             bool
	OutputLen                                                 int64
	CreatedAt, FetchedAt, StartedAt, FinishedAt               time.Time
	// QueryFP is a database query's keyed fingerprint of its SQL ("" for
	// any other run): its output is the database's content.
	QueryFP string
}

const runCols = `org_id,id,app,service,job,trigger,actor,node_id,image,command_enc,env_names,secret_names,
	pending_env_enc,timeout_ns,state,exit_code,error_enc,stop_requested,output_len,created_at,fetched_at,started_at,finished_at,query_fp`

func jsonText(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func jsonStrings(v []string) (string, error) {
	if v == nil {
		v = []string{}
	}
	return jsonText(v)
}

func (s *Store) scanRun(ctx context.Context, r rowScanner) (Run, error) {
	var x Run
	var envN, secN string
	var cmdEnc, pendEnc, errEnc atrest.Sealed
	var timeout int64
	var exit, fetched, started, finished sql.NullInt64
	var stop int
	var created int64
	err := r.Scan(&x.Org, &x.ID, &x.App, &x.Service, &x.Job, &x.Trigger, &x.Actor, &x.NodeID, &x.Image,
		&cmdEnc, &envN, &secN, &pendEnc, &timeout, &x.State, &exit, &errEnc, &stop, &x.OutputLen,
		&created, &fetched, &started, &finished, &x.QueryFP)
	if err != nil {
		return Run{}, err
	}
	var cmd, pend string
	for _, p := range []struct {
		col   string
		v     atrest.Sealed
		d     *string
		needs string // what stands in for one that the run can't do without
	}{{"command_enc", cmdEnc, &cmd, `["` + Unreadable + `"]`}, {"pending_env_enc", pendEnc, &pend, ""}, {"error_enc", errEnc, &x.Error, Unreadable}} {
		var why error
		if *p.d, why, err = s.openRecordWhy(ctx, "runs", p.col, x.Org, p.v, x.ID); err != nil {
			return Run{}, err
		}
		if why != nil {
			*p.d = p.needs
			if p.col != "error_enc" {
				x.Damaged, x.Unopened = x.Damaged || IsDamaged(why), x.Unopened || !IsDamaged(why)
			}
		}
	}
	for _, p := range []struct {
		s string
		d *[]string
	}{{cmd, &x.Command}, {envN, &x.EnvNames}, {secN, &x.SecretNames}} {
		if err := json.Unmarshal([]byte(p.s), p.d); err != nil {
			return Run{}, err
		}
	}
	if pend != "" {
		if err := json.Unmarshal([]byte(pend), &x.PendingEnv); err != nil {
			return Run{}, err
		}
	}
	x.Timeout = time.Duration(timeout)
	x.StopRequested = stop != 0
	x.CreatedAt = fromTS(created)
	x.FetchedAt = fromTS(fetched.Int64)
	x.StartedAt = fromTS(started.Int64)
	x.FinishedAt = fromTS(finished.Int64)
	if exit.Valid {
		c := int(exit.Int64)
		x.ExitCode = &c
	}
	return x, nil
}

func nullTS(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixNano()
}

// InsertRun stores a run and, in the same transaction, prunes finished runs
// beyond the newest 50 of its job (or, for a one-off, of its service), and
// skipped runs beyond the newest 10, counted apart.
// Queued and running runs are never pruned. r.Org, when set, must be the
// handle's.
func (sc *Scoped) InsertRun(ctx context.Context, r Run) error {
	if r.Org != "" && r.Org != sc.Org() {
		return fmt.Errorf("%w: a run of another organisation", ErrOutOfScope)
	}
	cmd, err := jsonStrings(r.Command)
	if err != nil {
		return err
	}
	envN, err := jsonStrings(r.EnvNames)
	if err != nil {
		return err
	}
	secN, err := jsonStrings(r.SecretNames)
	if err != nil {
		return err
	}
	var pend string
	if len(r.PendingEnv) > 0 {
		if pend, err = jsonText(r.PendingEnv); err != nil {
			return err
		}
	}
	var exit any
	if r.ExitCode != nil {
		exit = *r.ExitCode
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		cmdEnc, err := tx.st.sealText(ctx, "runs", "command_enc", tx.Org(), cmd, r.ID)
		if err != nil {
			return err
		}
		pendEnc, err := tx.st.sealText(ctx, "runs", "pending_env_enc", tx.Org(), pend, r.ID)
		if err != nil {
			return err
		}
		errEnc, err := tx.st.sealText(ctx, "runs", "error_enc", tx.Org(), r.Error, r.ID)
		if err != nil {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO runs(org_id,id,app,service,job,trigger,actor,node_id,image,command_enc,env_names,secret_names,
			pending_env_enc,timeout_ns,state,exit_code,error_enc,stop_requested,output_len,created_at,fetched_at,started_at,finished_at,query_fp)
			VALUES(@sg_org,@id,@app,@service,@job,@trigger,@actor,@node_id,@image,@command,@env_names,@secret_names,
			@pending_env,@timeout_ns,@state,@exit_code,@error,@stop_requested,@output_len,@created_at,@fetched_at,@started_at,@finished_at,@query_fp)`,
			sql.Named("id", r.ID), sql.Named("app", r.App), sql.Named("service", r.Service), sql.Named("job", r.Job),
			sql.Named("trigger", r.Trigger), sql.Named("actor", r.Actor), sql.Named("node_id", r.NodeID), sql.Named("image", r.Image),
			sql.Named("command", cmdEnc), sql.Named("env_names", envN), sql.Named("secret_names", secN),
			sql.Named("pending_env", pendEnc), sql.Named("timeout_ns", int64(r.Timeout)), sql.Named("state", r.State),
			sql.Named("exit_code", exit), sql.Named("error", errEnc), sql.Named("stop_requested", boolInt(r.StopRequested)),
			sql.Named("output_len", r.OutputLen), sql.Named("created_at", ts(r.CreatedAt)), sql.Named("fetched_at", nullTS(r.FetchedAt)),
			sql.Named("started_at", nullTS(r.StartedAt)), sql.Named("finished_at", nullTS(r.FinishedAt)), sql.Named("query_fp", r.QueryFP))
		if err != nil {
			return err
		}
		// Skipped runs are pruned apart from the others, so a run of skips
		// does not push a failed run out of the history. A job's runs are
		// its own; a one-off's are its service's (job '').
		for _, q := range []struct {
			sql  string
			keep int
		}{
			{`DELETE FROM runs WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
				AND app=@app AND job=@job AND (@job<>'' OR service=@service) AND state NOT IN ('queued','running','skipped')
				AND id NOT IN (SELECT id FROM runs WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
					AND app=@app AND job=@job AND (@job<>'' OR service=@service) AND state NOT IN ('queued','running','skipped')
					ORDER BY created_at DESC, id DESC LIMIT @keep)`, runHistory},
			{`DELETE FROM runs WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
				AND app=@app AND job=@job AND (@job<>'' OR service=@service) AND state='skipped'
				AND id NOT IN (SELECT id FROM runs WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
					AND app=@app AND job=@job AND (@job<>'' OR service=@service) AND state='skipped'
					ORDER BY created_at DESC, id DESC LIMIT @keep)`, skipHistory},
		} {
			if _, err := tx.Q().ExecContext(ctx, q.sql, sql.Named("app", r.App), sql.Named("job", r.Job),
				sql.Named("service", r.Service), sql.Named("keep", q.keep)); err != nil {
				return err
			}
		}
		return nil
	})
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Run returns one run; ErrNotFound if there is none.
func (sc *Scoped) Run(ctx context.Context, id string) (Run, error) {
	r, err := sc.st.scanRun(ctx, sc.Q().QueryRowContext(ctx, `SELECT `+runCols+` FROM runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id`, sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	return r, err
}

func (s *Store) scanRuns(ctx context.Context) func(*sql.Rows, error) ([]Run, error) {
	return func(rows *sql.Rows, err error) ([]Run, error) {
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []Run
		for rows.Next() {
			r, err := s.scanRun(ctx, rows)
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}
}

// Runs lists an app's runs, newest first. A non-empty job limits the list to
// that job; limit 0 lists them all.
func (sc *Scoped) Runs(ctx context.Context, app, job string, limit int) ([]Run, error) {
	if limit <= 0 {
		limit = -1
	}
	return sc.st.scanRuns(ctx)(sc.Q().QueryContext(ctx, `SELECT `+runCols+` FROM runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app
		AND (@job='' OR job=@job) ORDER BY created_at DESC, id DESC LIMIT @limit`,
		sql.Named("app", app), sql.Named("job", job), sql.Named("limit", limit)))
}

// Run returns one of the node's runs; ErrNotFound if there is none, or it
// is another node's.
func (nc *NodeScoped) Run(ctx context.Context, id string) (Run, error) {
	r, err := nc.st.scanRun(ctx, nc.Q().QueryRowContext(ctx, `SELECT `+runCols+` FROM runs
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id`, sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	return r, err
}

// PendingRuns lists the node's runs the agent must act on: queued ones,
// and running ones with a stop requested.
func (nc *NodeScoped) PendingRuns(ctx context.Context) ([]Run, error) {
	return nc.st.scanRuns(ctx)(nc.Q().QueryContext(ctx, `SELECT `+runCols+` FROM runs
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node
		AND (state='queued' OR (state='running' AND stop_requested=1)) ORDER BY created_at, id`))
}

// runChanged turns an UPDATE of a run that changed nothing into
// ErrNotFound (no such run through the handle: exists finds no row) or
// ErrRunFinished.
func runChanged(res sql.Result, err error, exists func() *sql.Row) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var one int
	err = exists().Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return ErrRunFinished
}

// runExists finds the node's run id, for runChanged.
func (nc *NodeScoped) runExists(ctx context.Context, id string) func() *sql.Row {
	return func() *sql.Row {
		return nc.Q().QueryRowContext(ctx, `SELECT 1 FROM runs WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id`,
			sql.Named("id", id))
	}
}

// runExists finds run id among the handle's apps', for runChanged.
func (sc *Scoped) runExists(ctx context.Context, id string) func() *sql.Row {
	return func() *sql.Row {
		return sc.Q().QueryRowContext(ctx, `SELECT 1 FROM runs
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id`,
			sql.Named("id", id))
	}
}

// ClaimRun records that the agent fetched one of the node's queued runs
// and clears its pending env. It is false when the run is not queued, was
// already fetched (another fetch claimed it first) or is not the node's,
// so a run is delivered once.
func (nc *NodeScoped) ClaimRun(ctx context.Context, id string, at time.Time) (bool, error) {
	res, err := nc.Q().ExecContext(ctx, `UPDATE runs SET pending_env_enc=NULL, fetched_at=@at
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id AND state='queued' AND fetched_at IS NULL`,
		sql.Named("at", ts(at)), sql.Named("id", id))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// AppendRunOutput appends b to the node's run id when offset equals the
// output length so far; otherwise it writes nothing. It keeps the last
// MaxRunOutput bytes and returns the total length accepted so far. Another
// node's run is ErrNotFound.
func (nc *NodeScoped) AppendRunOutput(ctx context.Context, id string, offset int64, b []byte) (int64, error) {
	var total int64
	err := nc.Tx(ctx, func(tx *NodeScoped) error {
		var org string
		var kept atrest.Sealed
		err := tx.Q().QueryRowContext(ctx, `SELECT org_id,output_enc,output_len FROM runs
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id`, sql.Named("id", id)).Scan(&org, &kept, &total)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if offset != total || len(b) == 0 {
			return nil
		}
		cur, err := tx.st.openText(ctx, "runs", "output_enc", org, kept, id)
		if err != nil {
			return err // never replaced by what comes after it
		}
		next := append([]byte(cur), b...)
		if len(next) > MaxRunOutput {
			next = next[len(next)-MaxRunOutput:]
		}
		sealed, err := tx.st.sealText(ctx, "runs", "output_enc", org, string(next), id)
		if err != nil {
			return err
		}
		total += int64(len(b))
		_, err = tx.Q().ExecContext(ctx, `UPDATE runs SET output_enc=@output, output_len=@len
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id`,
			sql.Named("output", sealed), sql.Named("len", total), sql.Named("id", id))
		return err
	})
	return total, err
}

// RunOutput returns run id's kept output from offset from (or from the
// first kept byte, if from is earlier). start is the offset of the first
// byte of data's window; total is every byte ever accepted. A run of an
// app outside the handle is ErrNotFound.
func (sc *Scoped) RunOutput(ctx context.Context, id string, from int64) (data []byte, start, total int64, err error) {
	var sealed atrest.Sealed
	err = sc.Q().QueryRowContext(ctx, `SELECT output_enc,output_len FROM runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id`,
		sql.Named("id", id)).Scan(&sealed, &total)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, 0, err
	}
	text, ok, err := sc.st.openRecord(ctx, "runs", "output_enc", sc.Org(), sealed, id)
	if err != nil {
		return nil, 0, 0, err
	}
	if !ok {
		text = ""
	}
	kept := []byte(text)
	first := total - int64(len(kept))
	if from < first {
		from = first
	}
	if from > total {
		from = total
	}
	return kept[from-first:], from, total, nil
}

// StartRun moves one of the node's queued runs that it has fetched to
// running; a run never fetched cannot be running (ErrRunFinished, like a
// run not queued). Another node's run is ErrNotFound.
func (nc *NodeScoped) StartRun(ctx context.Context, id string, at time.Time) error {
	res, err := nc.Q().ExecContext(ctx, `UPDATE runs SET state='running', started_at=@at
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id AND state='queued' AND fetched_at IS NOT NULL`,
		sql.Named("at", ts(at)), sql.Named("id", id))
	return runChanged(res, err, nc.runExists(ctx, id))
}

func exitArg(exitCode *int) any {
	if exitCode == nil {
		return nil
	}
	return *exitCode
}

// FinishRun records the outcome of one of the node's queued or running
// runs, once. Another node's run is ErrNotFound.
func (nc *NodeScoped) FinishRun(ctx context.Context, id, state string, exitCode *int, errMsg string, at time.Time) error {
	return nc.Tx(ctx, func(tx *NodeScoped) error {
		var org string
		err := tx.Q().QueryRowContext(ctx, `SELECT org_id FROM runs
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id`, sql.Named("id", id)).Scan(&org)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		errEnc, err := tx.st.sealText(ctx, "runs", "error_enc", org, errMsg, id)
		if err != nil {
			return err
		}
		res, err := tx.Q().ExecContext(ctx, `UPDATE runs SET state=@state, exit_code=@exit, error_enc=@error, finished_at=@at, pending_env_enc=NULL
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND org_id=@org AND node_id=@sg_node AND id=@id AND state IN ('queued','running')`,
			sql.Named("state", state), sql.Named("exit", exitArg(exitCode)), sql.Named("error", errEnc),
			sql.Named("at", ts(at)), sql.Named("org", org), sql.Named("id", id))
		return runChanged(res, err, tx.runExists(ctx, id))
	})
}

// FinishRun records the outcome of a queued or running run of the
// handle's apps, once: SheerGlass's own (a lost run swept, a run stopped
// before any node took it). A run of another app is ErrNotFound.
func (sc *Scoped) FinishRun(ctx context.Context, id, state string, exitCode *int, errMsg string, at time.Time) error {
	return sc.Tx(ctx, func(tx *Scoped) error {
		errEnc, err := tx.st.sealText(ctx, "runs", "error_enc", tx.Org(), errMsg, id)
		if err != nil {
			return err
		}
		res, err := tx.Q().ExecContext(ctx, `UPDATE runs SET state=@state, exit_code=@exit, error_enc=@error, finished_at=@at, pending_env_enc=NULL
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id AND state IN ('queued','running')`,
			sql.Named("state", state), sql.Named("exit", exitArg(exitCode)), sql.Named("error", errEnc),
			sql.Named("at", ts(at)), sql.Named("id", id))
		return runChanged(res, err, tx.runExists(ctx, id))
	})
}

// RequestStop asks the agent to stop a run.
func (sc *Scoped) RequestStop(ctx context.Context, id string) error {
	res, err := sc.Q().ExecContext(ctx, `UPDATE runs SET stop_requested=1
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id`, sql.Named("id", id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// JobState is what the scheduler keeps per job: when it last fired (or was
// first seen) and the schedule that was counted under.
type JobState struct {
	LastFire time.Time
	Schedule string
}

// JobState returns a job's state; ok is false if there is none.
func (sc *Scoped) JobState(ctx context.Context, app, job string) (JobState, bool, error) {
	var n int64
	var st JobState
	err := sc.Q().QueryRowContext(ctx, `SELECT last_fire, schedule FROM job_state
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND job=@job`,
		sql.Named("app", app), sql.Named("job", job)).Scan(&n, &st.Schedule)
	if errors.Is(err, sql.ErrNoRows) {
		return JobState{}, false, nil
	}
	if err != nil {
		return JobState{}, false, err
	}
	st.LastFire = fromTS(n)
	return st, true, nil
}

// SetJobState records a job's state.
func (sc *Scoped) SetJobState(ctx context.Context, app, job string, st JobState) error {
	args := []any{sql.Named("app", app), sql.Named("job", job), sql.Named("last_fire", st.LastFire.UnixNano()),
		sql.Named("schedule", st.Schedule)}
	return sc.Tx(ctx, func(tx *Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `UPDATE job_state SET last_fire=@last_fire, schedule=@schedule
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND job=@job`, args...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO job_state(org_id,app,job,last_fire,schedule) VALUES(@sg_org,@app,@job,@last_fire,@schedule)`, args...)
		return err
	})
}

// DeleteJobStates forgets the state of app's jobs other than keep, so a
// job removed and added again starts afresh.
func (sc *Scoped) DeleteJobStates(ctx context.Context, app string, keep []string) error {
	k, err := jsonStrings(keep)
	if err != nil {
		return err
	}
	_, err = sc.Q().ExecContext(ctx, `DELETE FROM job_state
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app
		AND job NOT IN (SELECT value FROM json_each(@keep))`, sql.Named("app", app), sql.Named("keep", k))
	return err
}
