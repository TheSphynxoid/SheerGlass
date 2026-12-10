package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Reads for the Overview: backup nights, container counts from the nodes'
// reports, the data volume and the apps' domains. Each is scoped to org.

// BackupNight is one night of the Overview's backup strip: Date is the
// night's date (YYYY-MM-DD) in the box's local time, OK how many of the
// current backup jobs have a successful backup run that night, Total how
// many jobs there are.
type BackupNight struct {
	Date  string
	OK    int
	Total int
	// Attempted is how many jobs have a backup run that night of any
	// outcome, so a night with only failures differs from one still to come.
	Attempted int
}

// backupJobSet returns the "<app>/<resource>" of every backup job in the
// org's assignments that is not off.
func (s *Service) backupJobSet(ctx context.Context, org string) (map[string]bool, error) {
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, n := range nodes {
		a, err := s.assignment(ctx, org, n.ID)
		if err != nil {
			return nil, err
		}
		if a == nil {
			continue
		}
		for _, j := range a.Backups {
			if !j.Off {
				out[j.App+"/"+j.Resource] = true
			}
		}
	}
	return out, nil
}

// firstDeployments is when each of org's apps was first deployed, in Unix
// nanoseconds.
func (s *Service) firstDeployments(ctx context.Context, org string) (map[string]int64, error) {
	rows, err := s.st.Q().QueryContext(ctx, `SELECT app, MIN(started_at) FROM deployments WHERE org_id=? GROUP BY app`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var app string
		var at int64
		if err := rows.Scan(&app, &at); err != nil {
			return nil, err
		}
		out[app] = at
	}
	return out, rows.Err()
}

// MaxBackupNights is the most nights BackupNights returns.
const MaxBackupNights = 366

// BackupNights returns the last n nights up to and including the one now
// falls in, oldest first, each as BackupNight; nights are local calendar
// days of the box (time.Local, the zone "Next state backup" uses). A job
// counts for a night when it has a successful backup run (not a check, on
// any target) in that day, and toward the night's total from the night its
// app was first deployed.
func (s *Service) BackupNights(ctx context.Context, org string, n int, now time.Time) ([]BackupNight, error) {
	if n < 1 || n > MaxBackupNights {
		return nil, serviceErr(KindInvalid, "nights must be between 1 and %d", MaxBackupNights)
	}
	jobs, err := s.backupJobSet(ctx, org)
	if err != nil {
		return nil, err
	}
	local := now.In(time.Local)
	today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.Local)
	first := today.AddDate(0, 0, -(n - 1))
	out := make([]BackupNight, n)
	idx := map[string]int{}
	// A job counts toward a night's total only from the night its app was
	// first deployed: before that there was nothing to back up, not a
	// missed backup.
	since, err := s.firstDeployments(ctx, org)
	if err != nil {
		return nil, err
	}
	for i := range out {
		day := first.AddDate(0, 0, i)
		d := day.Format("2006-01-02")
		end := day.AddDate(0, 0, 1).UnixNano()
		total := 0
		for key := range jobs {
			app, _, _ := strings.Cut(key, "/")
			if at, ok := since[app]; !ok || at < end {
				total++
			}
		}
		out[i] = BackupNight{Date: d, Total: total}
		idx[d] = i
	}
	rows, err := s.st.Q().QueryContext(ctx, `SELECT app, resource, ok, at FROM backup_runs
		WHERE org_id=? AND kind=? AND at>=? ORDER BY at`, org, backup.KindBackup, first.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seenOK, seenTry := map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var app, res string
		var ok bool
		var at int64
		if err := rows.Scan(&app, &res, &ok, &at); err != nil {
			return nil, err
		}
		key := app + "/" + res
		if !jobs[key] {
			continue
		}
		d := time.Unix(0, at).In(time.Local).Format("2006-01-02")
		i, in := idx[d]
		if !in {
			continue
		}
		if !seenTry[d+" "+key] {
			seenTry[d+" "+key] = true
			out[i].Attempted++
		}
		if ok && !seenOK[d+" "+key] {
			seenOK[d+" "+key] = true
			out[i].OK++
		}
	}
	return out, rows.Err()
}

// NodeOnlineWithin is how recently a node must have been seen (it polls
// for work every half minute or so) to count as online. A node past it has
// stale reports: what it last said about its containers is not shown.
const NodeOnlineWithin = 2 * time.Minute

// NodeContainer is one managed container as a node last reported it. App
// is the app it belongs to ("" for containers of no app: the platform's
// own, or from a spec that is gone).
type NodeContainer struct {
	NodeID string
	App    string
	ContainerState
}

// appContainerNames maps each container name the org's apps' latest specs
// define (a service, or a postgres resource, named as ingress.ContainerName
// does) to its app.
func (s *Service) appContainerNames(ctx context.Context, org string) (map[string]string, error) {
	rows, err := s.st.Q().QueryContext(ctx, `SELECT DISTINCT app FROM specs WHERE org_id=?`, org)
	if err != nil {
		return nil, err
	}
	var apps []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return nil, err
		}
		apps = append(apps, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]string{}
	sc := s.systemScope(org)
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		a, err := spec.Parse(raw)
		if err != nil {
			continue
		}
		for sn := range a.Services {
			out[ingress.ContainerName(app, sn)] = app
		}
		for rn, r := range a.Resources {
			if r.Postgres != "" {
				out[ingress.ContainerName(app, rn)] = app
			}
		}
	}
	return out, nil
}

// onlineNodes returns the IDs of the org's nodes seen within
// NodeOnlineWithin of now.
func (s *Service) onlineNodes(ctx context.Context, org string, now time.Time) (map[string]bool, error) {
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, n := range nodes {
		if !n.LastSeen.IsZero() && now.Sub(n.LastSeen) < NodeOnlineWithin {
			out[n.ID] = true
		}
	}
	return out, nil
}

// ReportedContainers lists the containers in the latest reports of the
// org's online nodes, ordered by node then name, each with its app. A node
// that is offline or no longer listed, one whose report says its
// containers are unknown, and one that has not reported contribute none.
func (s *Service) ReportedContainers(ctx context.Context, org string) ([]NodeContainer, error) {
	online, err := s.onlineNodes(ctx, org, time.Now())
	if err != nil {
		return nil, err
	}
	cs, _, err := s.reportedContainers(ctx, org, online)
	return cs, err
}

// reportedContainers is ReportedContainers over the online nodes given. It
// also returns the online nodes whose report says their containers are
// unknown.
func (s *Service) reportedContainers(ctx context.Context, org string, online map[string]bool) ([]NodeContainer, map[string]bool, error) {
	unknown := map[string]bool{}
	names, err := s.appContainerNames(ctx, org)
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.st.Q().QueryContext(ctx, `SELECT node_id, body FROM node_reports WHERE org_id=? ORDER BY node_id`, org)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []NodeContainer
	for rows.Next() {
		var id, body string
		if err := rows.Scan(&id, &body); err != nil {
			return nil, nil, err
		}
		if !online[id] {
			continue
		}
		var rep Report
		if json.Unmarshal([]byte(body), &rep) != nil || rep.ContainersUnknown {
			unknown[id] = true
			continue
		}
		cs := slices.Clone(rep.Containers)
		slices.SortFunc(cs, func(a, b ContainerState) int { return strings.Compare(a.Name, b.Name) })
		for _, c := range cs {
			out = append(out, NodeContainer{NodeID: id, App: names[c.Name], ContainerState: c})
		}
	}
	return out, unknown, rows.Err()
}

// AppContainers is what the nodes report of one app's containers.
type AppContainers struct {
	ContainerCounts
	// Unknown is set when a node holding part of the app is offline (or
	// gone), or its report says it could not list its containers: their state
	// is not known.
	Unknown bool
}

// AppContainerStates returns, for each app that has a fragment on a node,
// its container counts from the online nodes' reports. Task 22's app
// detail reads the same.
func (s *Service) AppContainerStates(ctx context.Context, org string) (map[string]AppContainers, error) {
	online, err := s.onlineNodes(ctx, org, time.Now())
	if err != nil {
		return nil, err
	}
	cs, unknown, err := s.reportedContainers(ctx, org, online)
	if err != nil {
		return nil, err
	}
	out := map[string]AppContainers{}
	byApp := map[string][]NodeContainer{}
	for _, c := range cs {
		if c.App != "" {
			byApp[c.App] = append(byApp[c.App], c)
		}
	}
	rows, err := s.st.Q().QueryContext(ctx, `SELECT app, node_id FROM app_fragments WHERE org_id=?`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var app, node string
		if err := rows.Scan(&app, &node); err != nil {
			return nil, err
		}
		a := out[app]
		if !online[node] || unknown[node] {
			a.Unknown = true
		}
		out[app] = a
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for app, a := range out {
		a.ContainerCounts = CountContainers(byApp[app])
		out[app] = a
	}
	return out, nil
}

// ContainerCounts is how many containers are running, restarting or
// failed.
type ContainerCounts struct {
	Running, Restarting, Failed int
}

// CountContainers classifies cs: restarting is docker's "restarting";
// failed is one with an error, an unhealthy check or a state that is
// neither running nor restarting (exited, dead, created); the rest run.
func CountContainers(cs []NodeContainer) ContainerCounts {
	var n ContainerCounts
	for _, c := range cs {
		switch {
		case c.State == "restarting":
			n.Restarting++
		case c.Error != "" || c.Health == "unhealthy" || c.State != StateRunning:
			n.Failed++
		default:
			n.Running++
		}
	}
	return n
}

// DataVolume is a node's data volume: the use its volumes reported and the
// size of its data-root disk. Agents report disks only when they join, so
// the size is as of the join.
type DataVolume struct {
	UsedBytes int64
	SizeBytes int64
}

// DataVolumes returns each node's data volume by node ID: used is the sum
// of the node's reported volume use, size is its data-root disk (the last
// disk its facts list: the agent lists the state directory's, then the
// data root's, once per mount).
func (s *Service) DataVolumes(ctx context.Context, org string) (map[string]DataVolume, error) {
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	out := map[string]DataVolume{}
	for _, n := range nodes {
		v := DataVolume{}
		if len(n.Disks) > 0 {
			v.SizeBytes = n.Disks[len(n.Disks)-1].SizeBytes
		}
		out[n.ID] = v
	}
	rows, err := s.st.Q().QueryContext(ctx, `SELECT node_id, SUM(used_bytes) FROM volume_usage WHERE org_id=? GROUP BY node_id`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var used int64
		if err := rows.Scan(&id, &used); err != nil {
			return nil, err
		}
		if v, ok := out[id]; ok {
			v.UsedBytes = used
			out[id] = v
		}
	}
	return out, rows.Err()
}

// AppDomains returns each deployed app's exposed domains, from its latest
// spec; an app that exposes none is absent.
func (s *Service) AppDomains(ctx context.Context, org string) (map[string][]string, error) {
	rows, err := s.st.Q().QueryContext(ctx, `SELECT DISTINCT app FROM specs WHERE org_id=? ORDER BY app`, org)
	if err != nil {
		return nil, err
	}
	var apps []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return nil, err
		}
		apps = append(apps, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	sc := s.systemScope(org)
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		a, err := effectiveSpec(ctx, sc, app, raw)
		if err != nil {
			continue // a spec that no longer parses exposes nothing we can show
		}
		if ds := domains(a); len(ds) > 0 {
			out[app] = ds
		}
	}
	return out, nil
}

// TelemetryOn reports whether org's telemetry is on, so its metrics can be
// read.
func (s *Service) TelemetryOn(ctx context.Context, org string) (bool, error) {
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return false, err
	}
	return s.telemetryQuery(org, snap) != nil, nil
}
