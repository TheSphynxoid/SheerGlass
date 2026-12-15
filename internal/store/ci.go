package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CIRule is an organisation's trust rule: which GitHub Actions runs (by
// their OIDC token's claims) may deploy which of its apps. Lists are kept
// as JSON text.
type CIRule struct {
	ID, Name string
	// Version rises with every change to the rule (a put, a pin), so an
	// approval bound to "<id>:<version>" is void once the rule changes.
	Version int64
	// RepositoryID and OwnerID "" is an unpinned rule: it matches by
	// Repository's name, and the first matching token pins it. A pinned
	// rule matches by the IDs; Repository is then for display.
	Issuer, Repository, RepositoryID, OwnerID string
	Refs                                      []string
	Workflow, Environment                     string
	JobWorkflowRef, JobWorkflowSHA            string
	Events                                    []string
	SelfHosted, AllApps                       bool
	AppIDs                                    []string
	Mode                                      string // CIModeImages or CIModeSpec
	ImageSources                              []string
	MaxPerHour                                int
	ExpiresAt                                 time.Time // zero: never
	Enabled                                   bool
	DisabledReason, CreatedBy                 string
	CreatedAt, UpdatedAt, LastUsedAt          time.Time
}

// A rule's modes: a CI deploy sets images only, or may change the spec.
const (
	CIModeImages = "images"
	CIModeSpec   = "spec"
)

// A rule's defaults (Ruling 19), taken by PutCIRule where a field is zero.
const (
	CIDefaultIssuer     = "https://token.actions.githubusercontent.com"
	CIDefaultMaxPerHour = 30
)

// CIDefaultEvents returns the events a rule allows when it names none.
func CIDefaultEvents() []string { return []string{"push", "workflow_dispatch", "release"} }

// CIDeploy is one accepted (or held) CI deploy of an app: its place in the
// app's queue, and what its follow handle reads.
type CIDeploy struct {
	ID, OrgID, AppID, App, RuleID, RuleName, State, HoldID, DeploymentID string
	// Request and Provenance are JSON: the API's request and the token's
	// provenance (never the token itself).
	Request, Provenance []byte
	Error               string
	// FollowHash is the sha256 (hex) of the deploy's follow handle, valid
	// until FollowUntil. Never the handle.
	FollowHash                        string
	FollowUntil, CreatedAt, UpdatedAt time.Time
}

// A CI deploy's states.
const (
	CIHeld       = "held"
	CIQueued     = "queued"
	CIStarted    = "started"
	CIUnchanged  = "unchanged"
	CISuperseded = "superseded"
	CIExpired    = "expired"
	CIFailed     = "failed"
)

// jsonList is a list as stored: nil is "[]".
func jsonList(l []string) (string, error) {
	if l == nil {
		l = []string{}
	}
	b, err := json.Marshal(l)
	return string(b), err
}

// listOf reads a stored list: an empty one is nil.
func listOf(s string) ([]string, error) {
	var l []string
	if err := json.Unmarshal([]byte(s), &l); err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, nil
	}
	return l, nil
}

// ---- rules ----

const ciRuleCols = `id,name,version,issuer,repository,repository_id,owner_id,refs,workflow,environment,
	job_workflow_ref,job_workflow_sha,events,self_hosted,all_apps,app_ids,mode,image_sources,max_per_hour,expires_at,
	enabled,disabled_reason,created_by,created_at,updated_at,last_used_at`

func scanCIRule(r rowScanner) (CIRule, error) {
	var c CIRule
	var refs, events, apps, sources string
	var selfHosted, allApps, enabled int
	var expires, created, updated, used int64
	if err := r.Scan(&c.ID, &c.Name, &c.Version, &c.Issuer, &c.Repository, &c.RepositoryID, &c.OwnerID, &refs, &c.Workflow,
		&c.Environment, &c.JobWorkflowRef, &c.JobWorkflowSHA, &events, &selfHosted, &allApps, &apps, &c.Mode, &sources,
		&c.MaxPerHour, &expires, &enabled, &c.DisabledReason, &c.CreatedBy, &created, &updated, &used); err != nil {
		return CIRule{}, err
	}
	var err error
	if c.Refs, err = listOf(refs); err != nil {
		return CIRule{}, fmt.Errorf("store: CI rule %s: refs: %w", c.ID, err)
	}
	if c.Events, err = listOf(events); err != nil {
		return CIRule{}, fmt.Errorf("store: CI rule %s: events: %w", c.ID, err)
	}
	if c.AppIDs, err = listOf(apps); err != nil {
		return CIRule{}, fmt.Errorf("store: CI rule %s: apps: %w", c.ID, err)
	}
	if c.ImageSources, err = listOf(sources); err != nil {
		return CIRule{}, fmt.Errorf("store: CI rule %s: image sources: %w", c.ID, err)
	}
	c.SelfHosted, c.AllApps, c.Enabled = selfHosted != 0, allApps != 0, enabled != 0
	c.ExpiresAt, c.CreatedAt, c.UpdatedAt, c.LastUsedAt = fromTS(expires), fromTS(created), fromTS(updated), fromTS(used)
	return c, nil
}

// CIRules lists the handle's organisation's trust rules, in name order
// (the order they are tried in).
func (sc *Scoped) CIRules(ctx context.Context) ([]CIRule, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+ciRuleCols+` FROM ci_rules WHERE org_id=@sg_org ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CIRule
	for rows.Next() {
		c, err := scanCIRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CIRule returns one of the handle's organisation's trust rules;
// ErrNotFound if there is none.
func (sc *Scoped) CIRule(ctx context.Context, id string) (CIRule, error) {
	c, err := scanCIRule(sc.Q().QueryRowContext(ctx, `SELECT `+ciRuleCols+` FROM ci_rules WHERE org_id=@sg_org AND id=@id`,
		sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return CIRule{}, ErrNotFound
	}
	return c, err
}

// CIRuleWithDefaults is r with its zero Events, MaxPerHour, Mode and
// Issuer set to the defaults (CIDefaultEvents, CIDefaultMaxPerHour,
// CIModeImages, CIDefaultIssuer; Ruling 19): the form PutCIRule stores.
// It is the one source of those defaults.
func CIRuleWithDefaults(r CIRule) CIRule {
	if len(r.Events) == 0 {
		r.Events = CIDefaultEvents()
	}
	if r.MaxPerHour == 0 {
		r.MaxPerHour = CIDefaultMaxPerHour
	}
	if r.Mode == "" {
		r.Mode = CIModeImages
	}
	if r.Issuer == "" {
		r.Issuer = CIDefaultIssuer
	}
	return r
}

// PutCIRule stores r in the handle's organisation and returns it as
// stored. A new id is stored at version 1, with r's CreatedAt and
// CreatedBy; an existing one takes every field of r but those two and
// LastUsedAt (TouchCIRule's), and its version rises by one. r.Version is
// ignored. A name another rule of the organisation holds is ErrExists, and
// nothing changes.
//
// RepositoryID and OwnerID are given together or not at all (one alone is
// refused). An update that gives none keeps the stored pin; one that gives
// both replaces it. Zero Events, MaxPerHour, Mode and Issuer take the
// defaults (CIRuleWithDefaults); Enabled is stored as given.
func (sc *Scoped) PutCIRule(ctx context.Context, r CIRule) (CIRule, error) {
	if r.ID == "" || r.Name == "" {
		return CIRule{}, errors.New("store: a CI rule needs an id and a name")
	}
	if (r.RepositoryID == "") != (r.OwnerID == "") {
		return CIRule{}, errors.New("store: a CI rule's RepositoryID and OwnerID are set together or not at all")
	}
	r = CIRuleWithDefaults(r)
	refs, err := jsonList(r.Refs)
	if err != nil {
		return CIRule{}, err
	}
	events, err := jsonList(r.Events)
	if err != nil {
		return CIRule{}, err
	}
	apps, err := jsonList(r.AppIDs)
	if err != nil {
		return CIRule{}, err
	}
	sources, err := jsonList(r.ImageSources)
	if err != nil {
		return CIRule{}, err
	}
	args := []any{sql.Named("id", r.ID), sql.Named("name", r.Name), sql.Named("issuer", r.Issuer),
		sql.Named("repository", r.Repository), sql.Named("repository_id", r.RepositoryID), sql.Named("owner_id", r.OwnerID),
		sql.Named("refs", refs), sql.Named("workflow", r.Workflow), sql.Named("environment", r.Environment),
		sql.Named("job_workflow_ref", r.JobWorkflowRef), sql.Named("job_workflow_sha", r.JobWorkflowSHA),
		sql.Named("events", events), sql.Named("self_hosted", boolInt(r.SelfHosted)), sql.Named("all_apps", boolInt(r.AllApps)),
		sql.Named("app_ids", apps), sql.Named("mode", r.Mode), sql.Named("image_sources", sources),
		sql.Named("max_per_hour", r.MaxPerHour), sql.Named("expires_at", ts(r.ExpiresAt)), sql.Named("enabled", boolInt(r.Enabled)),
		sql.Named("disabled_reason", r.DisabledReason), sql.Named("created_by", r.CreatedBy),
		sql.Named("created_at", ts(r.CreatedAt)), sql.Named("updated_at", ts(r.UpdatedAt))}
	var out CIRule
	err = sc.Tx(ctx, func(tx *Scoped) error {
		var taken int
		if err := tx.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM ci_rules WHERE org_id=@sg_org AND name=@name AND id<>@id`,
			sql.Named("name", r.Name), sql.Named("id", r.ID)).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return fmt.Errorf("%w: CI rule name %q", ErrExists, r.Name)
		}
		res, err := tx.Q().ExecContext(ctx, `UPDATE ci_rules SET name=@name, version=version+1, issuer=@issuer,
			repository=@repository,
			repository_id=CASE WHEN @repository_id='' THEN repository_id ELSE @repository_id END,
			owner_id=CASE WHEN @owner_id='' THEN owner_id ELSE @owner_id END, refs=@refs, workflow=@workflow,
			environment=@environment, job_workflow_ref=@job_workflow_ref, job_workflow_sha=@job_workflow_sha, events=@events,
			self_hosted=@self_hosted, all_apps=@all_apps, app_ids=@app_ids, mode=@mode, image_sources=@image_sources,
			max_per_hour=@max_per_hour, expires_at=@expires_at, enabled=@enabled, disabled_reason=@disabled_reason,
			updated_at=@updated_at WHERE org_id=@sg_org AND id=@id `, args...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			if _, err := tx.Q().ExecContext(ctx, `INSERT INTO ci_rules(org_id,id,name,version,issuer,repository,repository_id,
				owner_id,refs,workflow,environment,job_workflow_ref,job_workflow_sha,events,self_hosted,all_apps,app_ids,mode,
				image_sources,max_per_hour,expires_at,enabled,disabled_reason,created_by,created_at,updated_at)
				VALUES(@sg_org,@id,@name,1,@issuer,@repository,@repository_id,@owner_id,@refs,@workflow,@environment,
				@job_workflow_ref,@job_workflow_sha,@events,@self_hosted,@all_apps,@app_ids,@mode,@image_sources,@max_per_hour,
				@expires_at,@enabled,@disabled_reason,@created_by,@created_at,@updated_at)`, args...); err != nil {
				return err
			}
		}
		out, err = tx.CIRule(ctx, r.ID)
		return err
	})
	if err != nil {
		return CIRule{}, err
	}
	return out, nil
}

// DeleteCIRule deletes one of the handle's organisation's trust rules;
// ErrNotFound if there is none. Its CI deploys are kept, as history.
func (sc *Scoped) DeleteCIRule(ctx context.Context, id string) error {
	res, err := sc.Q().ExecContext(ctx, `DELETE FROM ci_rules WHERE org_id=@sg_org AND id=@id`, sql.Named("id", id))
	if err != nil {
		return err
	}
	return oneRow(res)
}

// oneRow is ErrNotFound when a write changed no row.
func oneRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// PinCIRule pins an unpinned rule to a repository's IDs (and sets its
// shown name), raising its version. A rule already pinned is left as it
// is, whatever the IDs: nil, and nothing changes. An unknown rule is
// ErrNotFound. A pin sets the rule's updated_at to the store's clock.
func (sc *Scoped) PinCIRule(ctx context.Context, id, repository, repoID, ownerID string) error {
	if repoID == "" || ownerID == "" {
		return errors.New("store: a pin needs a repository id and an owner id")
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `UPDATE ci_rules SET repository=@repository, repository_id=@repository_id,
			owner_id=@owner_id, version=version+1, updated_at=@at WHERE org_id=@sg_org AND id=@id AND repository_id='' AND owner_id=''`,
			sql.Named("at", time.Now().UnixNano()), sql.Named("repository", repository), sql.Named("repository_id", repoID), sql.Named("owner_id", ownerID), sql.Named("id", id))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return err
		}
		_, err = tx.CIRule(ctx, id)
		return err
	})
}

// RenameCIRuleRepo sets a pinned rule's shown repository name and owner
// id (a rename or a transfer of its repository, which keeps the
// repository's id), and nothing else: a pinned rule matches by its
// repository id, so its version stays. An unpinned rule matches by that
// name, so it is left as it is: nil, and nothing changes. An empty owner
// id is refused (a pinned rule always has one). An unknown rule is
// ErrNotFound.
func (sc *Scoped) RenameCIRuleRepo(ctx context.Context, id, repository, ownerID string) error {
	if ownerID == "" {
		return errors.New("store: a pinned rule's rename needs an owner id")
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `UPDATE ci_rules SET repository=@repository, owner_id=@owner_id
			WHERE org_id=@sg_org AND id=@id AND repository_id<>'' AND owner_id<>''`,
			sql.Named("repository", repository), sql.Named("owner_id", ownerID), sql.Named("id", id))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return err
		}
		_, err = tx.CIRule(ctx, id)
		return err
	})
}

// TouchCIRule records that a rule matched at at. An unknown rule is
// ErrNotFound.
func (sc *Scoped) TouchCIRule(ctx context.Context, id string, at time.Time) error {
	res, err := sc.Q().ExecContext(ctx, `UPDATE ci_rules SET last_used_at=@at WHERE org_id=@sg_org AND id=@id`,
		sql.Named("at", ts(at)), sql.Named("id", id))
	if err != nil {
		return err
	}
	return oneRow(res)
}

// ---- deploys ----

const ciDeployCols = `id,org_id,app_id,app,rule_id,rule_name,state,hold_id,deployment_id,request,provenance,error,
	follow_hash,follow_until,created_at,updated_at`

func scanCIDeploy(r rowScanner) (CIDeploy, error) {
	var d CIDeploy
	var request, provenance string
	var until, created, updated int64
	if err := r.Scan(&d.ID, &d.OrgID, &d.AppID, &d.App, &d.RuleID, &d.RuleName, &d.State, &d.HoldID, &d.DeploymentID,
		&request, &provenance, &d.Error, &d.FollowHash, &until, &created, &updated); err != nil {
		return CIDeploy{}, err
	}
	d.Request, d.Provenance = []byte(request), []byte(provenance)
	d.FollowUntil, d.CreatedAt, d.UpdatedAt = fromTS(until), fromTS(created), fromTS(updated)
	return d, nil
}

func scanCIDeploys(rows *sql.Rows, err error) ([]CIDeploy, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CIDeploy
	for rows.Next() {
		d, err := scanCIDeploy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// jsonDoc is a JSON document as stored: empty is {}.
func jsonDoc(b []byte) string {
	if len(b) == 0 {
		return "{}"
	}
	return string(b)
}

// PutCIDeploy stores d by id in the handle's organisation: an existing row
// takes every field of d but its organisation, app and CreatedAt; a new
// one must name an app of the handle's (ErrOutOfScope otherwise). d.OrgID
// is the handle's, or "" for it. An existing deploy keeps its app: d
// written under another app, or over an id the handle does not reach, is
// ErrOutOfScope.
func (sc *Scoped) PutCIDeploy(ctx context.Context, d CIDeploy) error {
	if d.OrgID != "" && d.OrgID != sc.Org() {
		return fmt.Errorf("%w: a CI deploy of another organisation", ErrOutOfScope)
	}
	if d.ID == "" || d.AppID == "" || d.FollowHash == "" {
		return errors.New("store: a CI deploy needs an id, an app and a follow hash")
	}
	args := []any{sql.Named("id", d.ID), sql.Named("app_id", d.AppID), sql.Named("app", d.App), sql.Named("rule_id", d.RuleID),
		sql.Named("rule_name", d.RuleName), sql.Named("state", d.State), sql.Named("hold_id", d.HoldID),
		sql.Named("deployment_id", d.DeploymentID), sql.Named("request", jsonDoc(d.Request)),
		sql.Named("provenance", jsonDoc(d.Provenance)), sql.Named("error", d.Error), sql.Named("follow_hash", d.FollowHash),
		sql.Named("follow_until", ts(d.FollowUntil)), sql.Named("created_at", ts(d.CreatedAt)), sql.Named("updated_at", ts(d.UpdatedAt))}
	return sc.Tx(ctx, func(tx *Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `UPDATE ci_deploys SET app=@app, rule_id=@rule_id, rule_name=@rule_name, state=@state,
			hold_id=@hold_id, deployment_id=@deployment_id, request=@request, provenance=@provenance, error=@error,
			follow_hash=@follow_hash, follow_until=@follow_until, updated_at=@updated_at
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id AND app_id=@app_id`, args...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return err
		}
		var known int
		if err := tx.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM apps
			WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@app_id`,
			sql.Named("app_id", d.AppID)).Scan(&known); err != nil {
			return err
		}
		if known == 0 {
			return fmt.Errorf("%w: a CI deploy of an app outside the handle", ErrOutOfScope)
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO ci_deploys(org_id,id,app_id,app,rule_id,rule_name,state,hold_id,deployment_id,
			request,provenance,error,follow_hash,follow_until,created_at,updated_at)
			VALUES(@sg_org,@id,@app_id,@app,@rule_id,@rule_name,@state,@hold_id,@deployment_id,@request,@provenance,@error,
			@follow_hash,@follow_until,@created_at,@updated_at)`, args...)
		if isUnique(err) && strings.Contains(err.Error(), "ci_deploys.org_id, ci_deploys.id") {
			// The id is another app's deploy (one the UPDATE did not reach).
			return fmt.Errorf("%w: a CI deploy id another app holds", ErrOutOfScope)
		}
		return err
	})
}

// CIDeploy returns one of the handle's CI deploys; ErrNotFound if there is
// none.
func (sc *Scoped) CIDeploy(ctx context.Context, id string) (CIDeploy, error) {
	d, err := scanCIDeploy(sc.Q().QueryRowContext(ctx, `SELECT `+ciDeployCols+` FROM ci_deploys WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`,
		sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return CIDeploy{}, ErrNotFound
	}
	return d, err
}

// CIDeployByHold returns the handle's CI deploy held by the approval hold
// holdID; ErrNotFound if there is none.
func (sc *Scoped) CIDeployByHold(ctx context.Context, holdID string) (CIDeploy, error) {
	if holdID == "" {
		return CIDeploy{}, ErrNotFound
	}
	d, err := scanCIDeploy(sc.Q().QueryRowContext(ctx, `SELECT `+ciDeployCols+` FROM ci_deploys WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
		AND hold_id=@hold ORDER BY created_at, id LIMIT 1`, sql.Named("hold", holdID)))
	if errors.Is(err, sql.ErrNoRows) {
		return CIDeploy{}, ErrNotFound
	}
	return d, err
}

// QueuedCIDeploys lists the handle's queued CI deploys, oldest first.
func (sc *Scoped) QueuedCIDeploys(ctx context.Context) ([]CIDeploy, error) {
	return scanCIDeploys(sc.Q().QueryContext(ctx, `SELECT `+ciDeployCols+` FROM ci_deploys WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
		AND state='queued' ORDER BY created_at, id`))
}

// SupersedeQueuedCI marks the queued CI deploys of app appID superseded at
// at, all but byID (the deploy that supersedes them), and returns their
// ids. An app outside the handle has none.
func (sc *Scoped) SupersedeQueuedCI(ctx context.Context, appID, byID string, at time.Time) ([]string, error) {
	var ids []string
	err := sc.Tx(ctx, func(tx *Scoped) error {
		rows, err := tx.Q().QueryContext(ctx, `SELECT id FROM ci_deploys WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND app_id=@app_id AND state='queued' AND id<>@by ORDER BY created_at, id`,
			sql.Named("app_id", appID), sql.Named("by", byID))
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		_, err = tx.Q().ExecContext(ctx, `UPDATE ci_deploys SET state='superseded', updated_at=@at WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND app_id=@app_id AND state='queued' AND id<>@by`,
			sql.Named("at", ts(at)), sql.Named("app_id", appID), sql.Named("by", byID))
		return err
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// CountCIDeploys counts the handle's CI deploys under rule ruleID made at
// or after since, in every state but failed before it started (a failed
// row with no deployment): the rule's per-hour rate. oldest is the
// creation time of the oldest one counted (zero when none is), from which
// a refusal tells when the rule allows the next.
func (sc *Scoped) CountCIDeploys(ctx context.Context, ruleID string, since time.Time) (n int, oldest time.Time, err error) {
	var first int64
	err = sc.Q().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(created_at),0) FROM ci_deploys WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
		AND rule_id=@rule AND created_at>=@since AND NOT (state='failed' AND deployment_id='')`,
		sql.Named("rule", ruleID), sql.Named("since", ts(since))).Scan(&n, &first)
	return n, fromTS(first), err
}

// CIDeploysOf returns the handle's CI deploys that made the deployments
// deploymentIDs, by deployment id. A deployment no CI deploy made is not
// in the map.
func (sc *Scoped) CIDeploysOf(ctx context.Context, deploymentIDs []string) (map[string]CIDeploy, error) {
	out := map[string]CIDeploy{}
	if len(deploymentIDs) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(deploymentIDs)
	if err != nil {
		return nil, err
	}
	ds, err := scanCIDeploys(sc.Q().QueryContext(ctx, `SELECT `+ciDeployCols+` FROM ci_deploys WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
		AND deployment_id<>'' AND deployment_id IN (SELECT value FROM json_each(@ids))`, sql.Named("ids", string(ids))))
	if err != nil {
		return nil, err
	}
	for _, d := range ds {
		out[d.DeploymentID] = d
	}
	return out, nil
}

// ---- the box's ----

// SpendJTI records a CI token's id (its hash) as spent until expires: a
// second spend of the same hash is ErrExists.
func (s *Store) SpendJTI(ctx context.Context, hash string, expires time.Time) error {
	if hash == "" {
		return errors.New("store: a spent token id needs a hash")
	}
	n, err := s.execCount(ctx, `INSERT INTO ci_jti(hash,expires_at) VALUES(?,?) ON CONFLICT(hash) DO NOTHING`, hash, ts(expires))
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: the token id is spent", ErrExists)
	}
	return nil
}

// JTISpent reports whether the CI token id with hash is recorded as
// spent. It only reads: SpendJTI, in the acceptance's transaction, stays
// the authority; this lets a replay be answered before any other work.
func (s *Store) JTISpent(ctx context.Context, hash string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM ci_jti WHERE hash=?`, hash).Scan(&n)
	return n > 0, err
}

// SweepJTI forgets the spent token ids that expired before now (their
// tokens are refused by their expiry) and returns how many.
func (s *Store) SweepJTI(ctx context.Context, now time.Time) (int, error) {
	return s.execCount(ctx, `DELETE FROM ci_jti WHERE expires_at<?`, ts(now))
}

// CIDeployByFollow returns the CI deploy whose follow handle hashes to
// hash, while the handle is valid (now before its follow_until);
// ErrNotFound otherwise.
func (s *Store) CIDeployByFollow(ctx context.Context, hash string, now time.Time) (CIDeploy, error) {
	if hash == "" {
		return CIDeploy{}, ErrNotFound
	}
	d, err := scanCIDeploy(s.q.QueryRowContext(ctx, `SELECT `+ciDeployCols+` FROM ci_deploys WHERE follow_hash=? AND follow_until>?`,
		hash, ts(now)))
	if errors.Is(err, sql.ErrNoRows) {
		return CIDeploy{}, ErrNotFound
	}
	return d, err
}

// CIQueuedOrgs lists the organisations with a queued CI deploy, sorted:
// the queue worker's round. It reads organisation ids only.
func (s *Store) CIQueuedOrgs(ctx context.Context) ([]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT DISTINCT org_id FROM ci_deploys WHERE state='queued' ORDER BY org_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
