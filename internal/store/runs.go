package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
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
}

const runCols = `org_id,id,app,service,job,trigger,actor,node_id,image,command,env_names,secret_names,
	pending_env,timeout_ns,state,exit_code,error,stop_requested,output_len,created_at,fetched_at,started_at,finished_at`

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

func scanRun(r rowScanner) (Run, error) {
	var x Run
	var cmd, envN, secN string
	var pend sql.NullString
	var timeout int64
	var exit, fetched, started, finished sql.NullInt64
	var stop int
	var created int64
	err := r.Scan(&x.Org, &x.ID, &x.App, &x.Service, &x.Job, &x.Trigger, &x.Actor, &x.NodeID, &x.Image,
		&cmd, &envN, &secN, &pend, &timeout, &x.State, &exit, &x.Error, &stop, &x.OutputLen,
		&created, &fetched, &started, &finished)
	if err != nil {
		return Run{}, err
	}
	for _, p := range []struct {
		s string
		d *[]string
	}{{cmd, &x.Command}, {envN, &x.EnvNames}, {secN, &x.SecretNames}} {
		if err := json.Unmarshal([]byte(p.s), p.d); err != nil {
			return Run{}, err
		}
	}
	if pend.Valid {
		if err := json.Unmarshal([]byte(pend.String), &x.PendingEnv); err != nil {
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
// Queued and running runs are never pruned.
func (s *Store) InsertRun(ctx context.Context, r Run) error {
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
	var pend any
	if len(r.PendingEnv) > 0 {
		p, err := jsonText(r.PendingEnv)
		if err != nil {
			return err
		}
		pend = p
	}
	var exit any
	if r.ExitCode != nil {
		exit = *r.ExitCode
	}
	return s.Tx(ctx, func(tx *Store) error {
		_, err := tx.q.ExecContext(ctx, `INSERT INTO runs(`+runCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.Org, r.ID, r.App, r.Service, r.Job, r.Trigger, r.Actor, r.NodeID, r.Image, cmd, envN, secN,
			pend, int64(r.Timeout), r.State, exit, r.Error, boolInt(r.StopRequested), r.OutputLen,
			ts(r.CreatedAt), nullTS(r.FetchedAt), nullTS(r.StartedAt), nullTS(r.FinishedAt))
		if err != nil {
			return err
		}
		// Skipped runs are pruned apart from the others, so a run of skips
		// does not push a failed run out of the history.
		const finished = `state NOT IN ('queued','running','skipped')`
		const skipped = `state='skipped'`
		scope, args := `org_id=? AND app=? AND job=?`, []any{r.Org, r.App, r.Job}
		if r.Job == "" {
			scope, args = `org_id=? AND app=? AND service=? AND job=''`, []any{r.Org, r.App, r.Service}
		}
		for _, k := range []struct {
			where string
			keep  int
		}{{finished, runHistory}, {skipped, skipHistory}} {
			q := `DELETE FROM runs WHERE ` + scope + ` AND ` + k.where + `
				AND id NOT IN (SELECT id FROM runs WHERE ` + scope + ` AND ` + k.where + `
					ORDER BY created_at DESC, id DESC LIMIT ?)`
			a := append(append(slices.Clone(args), args...), k.keep)
			if _, err = tx.q.ExecContext(ctx, q, a...); err != nil {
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
func (s *Store) Run(ctx context.Context, org, id string) (Run, error) {
	r, err := scanRun(s.q.QueryRowContext(ctx, `SELECT `+runCols+` FROM runs WHERE org_id=? AND id=?`, org, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	return r, err
}

func (s *Store) queryRuns(ctx context.Context, q string, args ...any) ([]Run, error) {
	rows, err := s.q.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Runs lists an app's runs, newest first. A non-empty job limits the list to
// that job.
func (s *Store) Runs(ctx context.Context, org, app, job string, limit int) ([]Run, error) {
	q := `SELECT ` + runCols + ` FROM runs WHERE org_id=? AND app=?`
	args := []any{org, app}
	if job != "" {
		q += ` AND job=?`
		args = append(args, job)
	}
	q += ` ORDER BY created_at DESC, id DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	return s.queryRuns(ctx, q, args...)
}

// PendingRuns lists a node's runs the agent must act on: queued ones, and
// running ones with a stop requested.
func (s *Store) PendingRuns(ctx context.Context, org, nodeID string) ([]Run, error) {
	return s.queryRuns(ctx, `SELECT `+runCols+` FROM runs WHERE org_id=? AND node_id=?
		AND (state='queued' OR (state='running' AND stop_requested=1)) ORDER BY created_at, id`, org, nodeID)
}

func (s *Store) runChanged(ctx context.Context, res sql.Result, err error, org, id string) error {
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
	if _, err := s.Run(ctx, org, id); err != nil {
		return err
	}
	return ErrRunFinished
}

// ClaimRun records that the agent fetched a queued run and clears its
// pending env. It is false when the run is not queued or was already
// fetched (another fetch claimed it first), so a run is delivered once.
func (s *Store) ClaimRun(ctx context.Context, org, id string, at time.Time) (bool, error) {
	res, err := s.q.ExecContext(ctx, `UPDATE runs SET pending_env=NULL, fetched_at=?
		WHERE org_id=? AND id=? AND state='queued' AND fetched_at IS NULL`, ts(at), org, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// AppendRunOutput appends b when offset equals the output length so far;
// otherwise it writes nothing. It keeps the last MaxRunOutput bytes and
// returns the total length accepted so far.
func (s *Store) AppendRunOutput(ctx context.Context, org, id string, offset int64, b []byte) (int64, error) {
	var total int64
	err := s.Tx(ctx, func(tx *Store) error {
		var cur []byte
		err := tx.q.QueryRowContext(ctx, `SELECT output,output_len FROM runs WHERE org_id=? AND id=?`, org, id).Scan(&cur, &total)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if offset != total || len(b) == 0 {
			return nil
		}
		next := append(append(make([]byte, 0, len(cur)+len(b)), cur...), b...)
		if len(next) > MaxRunOutput {
			next = next[len(next)-MaxRunOutput:]
		}
		total += int64(len(b))
		_, err = tx.q.ExecContext(ctx, `UPDATE runs SET output=?, output_len=? WHERE org_id=? AND id=?`, next, total, org, id)
		return err
	})
	return total, err
}

// RunOutput returns the kept output from offset from (or from the first kept
// byte, if from is earlier). start is the offset of the first byte of data's
// window; total is every byte ever accepted.
func (s *Store) RunOutput(ctx context.Context, org, id string, from int64) (data []byte, start, total int64, err error) {
	var kept []byte
	err = s.q.QueryRowContext(ctx, `SELECT output,output_len FROM runs WHERE org_id=? AND id=?`, org, id).Scan(&kept, &total)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, 0, err
	}
	first := total - int64(len(kept))
	if from < first {
		from = first
	}
	if from > total {
		from = total
	}
	return kept[from-first:], from, total, nil
}

// StartRun moves a queued run its node has fetched to running; a run never
// fetched cannot be running (ErrRunFinished, like a run not queued).
func (s *Store) StartRun(ctx context.Context, org, id string, at time.Time) error {
	res, err := s.q.ExecContext(ctx, `UPDATE runs SET state='running', started_at=?
		WHERE org_id=? AND id=? AND state='queued' AND fetched_at IS NOT NULL`, ts(at), org, id)
	return s.runChanged(ctx, res, err, org, id)
}

// FinishRun records the outcome of a queued or running run, once.
func (s *Store) FinishRun(ctx context.Context, org, id, state string, exitCode *int, errMsg string, at time.Time) error {
	var exit any
	if exitCode != nil {
		exit = *exitCode
	}
	res, err := s.q.ExecContext(ctx, `UPDATE runs SET state=?, exit_code=?, error=?, finished_at=?, pending_env=NULL
		WHERE org_id=? AND id=? AND state IN ('queued','running')`, state, exit, errMsg, ts(at), org, id)
	return s.runChanged(ctx, res, err, org, id)
}

// RequestStop asks the agent to stop a run.
func (s *Store) RequestStop(ctx context.Context, org, id string) error {
	res, err := s.q.ExecContext(ctx, `UPDATE runs SET stop_requested=1 WHERE org_id=? AND id=?`, org, id)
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
func (s *Store) JobState(ctx context.Context, org, app, job string) (JobState, bool, error) {
	var n int64
	var st JobState
	err := s.q.QueryRowContext(ctx, `SELECT last_fire, schedule FROM job_state WHERE org_id=? AND app=? AND job=?`,
		org, app, job).Scan(&n, &st.Schedule)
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
func (s *Store) SetJobState(ctx context.Context, org, app, job string, st JobState) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO job_state(org_id,app,job,last_fire,schedule) VALUES(?,?,?,?,?)
		ON CONFLICT(org_id,app,job) DO UPDATE SET last_fire=excluded.last_fire, schedule=excluded.schedule`,
		org, app, job, st.LastFire.UnixNano(), st.Schedule)
	return err
}

// DeleteJobStates forgets the state of app's jobs other than keep, so a
// job removed and added again starts afresh.
func (s *Store) DeleteJobStates(ctx context.Context, org, app string, keep []string) error {
	q := `DELETE FROM job_state WHERE org_id=? AND app=?`
	args := []any{org, app}
	if len(keep) > 0 {
		q += ` AND job NOT IN (?` + strings.Repeat(`,?`, len(keep)-1) + `)`
		for _, k := range keep {
			args = append(args, k)
		}
	}
	_, err := s.q.ExecContext(ctx, q, args...)
	return err
}
