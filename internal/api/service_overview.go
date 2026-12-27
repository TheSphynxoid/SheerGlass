package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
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

// backupJobSet returns the "<app>/<resource>" of every backup job of sc's
// apps in the organisation's assignments that is not off. A shared node
// also holds other organisations' jobs, of apps of the same names too:
// they are not counted.
func (s *Service) backupJobSet(ctx context.Context, sc *store.Scoped) (map[string]bool, error) {
	nodes, err := s.st.Nodes(ctx, sc.Org())
	if err != nil {
		return nil, err
	}
	byData, err := appsByData(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, n := range nodes {
		a, err := s.assignment(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		if a == nil {
			continue
		}
		for _, j := range a.Backups {
			// A job names its app by its data name.
			if app, ok := byData[j.App]; ok && j.Org == sc.Org() && !j.Off {
				out[app+"/"+j.Resource] = true
			}
		}
	}
	return out, nil
}

// firstDeployments is when each of sc's apps was first deployed, in Unix
// nanoseconds.
func firstDeployments(ctx context.Context, sc *store.Scoped) (map[string]int64, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT app, MIN(started_at) FROM deployments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) GROUP BY app`)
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
// app was first deployed. Only the jobs of the apps a may read (app.read)
// count.
func (s *Service) BackupNights(ctx context.Context, a Actor, n int, now time.Time) ([]BackupNight, error) {
	if n < 1 || n > MaxBackupNights {
		return nil, serviceErr(KindInvalid, "nights must be between 1 and %d", MaxBackupNights)
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	jobs, err := s.backupJobSet(ctx, sc)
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
	since, err := firstDeployments(ctx, sc)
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
	rows, err := sc.Q().QueryContext(ctx, `SELECT app, resource, ok, at FROM backup_runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND kind=@kind AND at>=@first ORDER BY at`, sql.Named("kind", backup.KindBackup), sql.Named("first", first.UnixNano()))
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

// nodeOnline reports whether n was seen within NodeOnlineWithin of now.
func nodeOnline(n store.Node, now time.Time) bool {
	return !n.LastSeen.IsZero() && now.Sub(n.LastSeen) < NodeOnlineWithin
}

// NodeContainer is one managed container as a node last reported it. App
// is the app it belongs to ("" for containers of no app: the platform's
// own, or from a spec that is gone).
type NodeContainer struct {
	NodeID string
	App    string
	ContainerState
	// Service is the service or resource the assignment labels the
	// container with ("" when it holds none); Platform says the container
	// is the box's own (labelled resolve.PlatformApp); ReportedAt is when
	// its node sent the report it is in.
	Service    string
	Platform   bool
	ReportedAt time.Time
	// deployment is the deployment the assignment labels it with ("" for
	// none): the one whose image it runs.
	deployment string
}

// appContainerNames maps each container name sc's apps' latest specs
// define (a service, or a postgres resource, by its recorded name) to its
// app. others are the rest of those apps' recorded container names (one
// of a service since removed from the spec, or of a spec that no longer
// parses): sc's organisation's too, but of no app now.
func appContainerNames(ctx context.Context, st *store.Store, sc *store.Scoped) (out map[string]string, others map[string]bool, err error) {
	apps, err := specApps(ctx, sc)
	if err != nil {
		return nil, nil, err
	}
	out, others = map[string]string{}, map[string]bool{}
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil && !unreadable(err) {
			return nil, nil, err
		}
		a, perr := &spec.App{}, err
		if perr == nil {
			a, perr = spec.Parse(raw)
		}
		rec, _, err := recordedNames(ctx, st, sc, app)
		if err != nil {
			return nil, nil, err
		}
		// A container is reported under its recorded name, or under a
		// pending rename's target once renamed.
		for _, r := range rec {
			if r.Kind != names.Container {
				continue
			}
			ofApp := false
			if perr == nil {
				_, svc := a.Services[r.Ref]
				ofApp = svc || a.Resources[r.Ref].Postgres != ""
			}
			for _, n := range []string{r.Name, r.NextName} {
				switch {
				case n == "":
				case ofApp:
					out[n] = app
				default:
					others[n] = true
				}
			}
		}
	}
	return out, others, nil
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
		if nodeOnline(n, now) {
			out[n.ID] = true
		}
	}
	return out, nil
}

// ReportedContainers lists the containers in the latest reports of the
// org's online nodes, ordered by node then name, each with its app. A node
// that is offline or no longer listed, one whose report says its
// containers are unknown, and one that has not reported contribute none.
// A principal that may read (app.read) only some apps sees only their
// containers.
func (s *Service) ReportedContainers(ctx context.Context, a Actor) ([]NodeContainer, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	return s.reportedContainersNow(ctx, sc)
}

// reportedContainersNow is ReportedContainers through sc.
func (s *Service) reportedContainersNow(ctx context.Context, sc *store.Scoped) ([]NodeContainer, error) {
	online, err := s.onlineNodes(ctx, sc.Org(), time.Now())
	if err != nil {
		return nil, err
	}
	cs, _, err := s.reportedContainers(ctx, sc, online)
	return cs, err
}

// reportedContainers is ReportedContainers over the online nodes given. It
// also returns the online nodes whose report says their containers are
// unknown. A node's report is the whole node's, and a node may be shared
// by several organisations: only sc's organisation's containers are kept.
// Those are the ones it records (by name, or a pending rename's target)
// for one of sc's apps, unless the node's stored assignment labels the
// name with another organisation or app. With a handle on every app it
// also keeps its recorded containers of no app now and, for the default
// organisation alone, the box's platform containers (labelled its own and
// of resolve.PlatformApp in the assignment). Another organisation's
// container, and one nobody records, is never kept.
func (s *Service) reportedContainers(ctx context.Context, sc *store.Scoped, online map[string]bool) ([]NodeContainer, map[string]bool, error) {
	unknown := map[string]bool{}
	byName, others, err := appContainerNames(ctx, s.st, sc)
	if err != nil {
		return nil, nil, err
	}
	org := sc.Org()
	reps, err := s.st.NodeReports(ctx, org)
	if err != nil {
		return nil, nil, err
	}
	own := containerReader{org: org, byName: byName, others: others, every: sc.AppSet().All}
	own.platform = own.every && org == s.settings.DefaultOrg()
	var out []NodeContainer
	for _, r := range reps {
		if !online[r.NodeID] {
			continue
		}
		var rep Report
		if json.Unmarshal([]byte(r.Body), &rep) != nil || rep.ContainersUnknown {
			unknown[r.NodeID] = true
			continue
		}
		labels, err := s.assignmentLabels(ctx, r.NodeID)
		if err != nil {
			return nil, nil, err
		}
		cs := slices.Clone(rep.Containers)
		slices.SortFunc(cs, func(a, b ContainerState) int { return strings.Compare(a.Name, b.Name) })
		for _, c := range cs {
			if app, ok := own.reads(c.Name, labels[c.Name]); ok {
				l := labels[c.Name]
				svc := l[resolve.LabelService]
				if svc == "" {
					svc = l[resolve.LabelResource]
				}
				out = append(out, NodeContainer{NodeID: r.NodeID, App: app, ContainerState: c,
					Service: svc, Platform: l[resolve.LabelApp] == resolve.PlatformApp, ReportedAt: r.At, deployment: l[resolve.LabelDeployment]})
			}
		}
	}
	return out, unknown, nil
}

// assignmentLabels maps each container name of node nodeID's stored
// assignment (and a pending rename's prior name) to its labels; empty for
// a node with none. Only names and labels are decoded: the assignment's
// sealed values and files are not.
func (s *Service) assignmentLabels(ctx context.Context, nodeID string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	body, _, err := s.st.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	var a struct {
		Containers []struct {
			Name      string            `json:"name"`
			PriorName string            `json:"prior_name"`
			Labels    map[string]string `json:"labels"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, err
	}
	for _, c := range a.Containers {
		out[c.Name] = c.Labels
		if c.PriorName != "" {
			out[c.PriorName] = c.Labels
		}
	}
	return out, nil
}

// containerReader is what one handle may read of a node's reported
// containers (see reportedContainers): byName and others are
// appContainerNames of the handle, every says it is on every app, platform
// that it is the default organisation's on every app.
type containerReader struct {
	org             string
	byName          map[string]string
	others          map[string]bool
	every, platform bool
}

// reads reports whether the container name, labelled l in its node's
// stored assignment (nil when the assignment does not hold it), is the
// reader's, and of which app ("" for none).
func (r containerReader) reads(name string, l map[string]string) (string, bool) {
	if l != nil && l[resolve.LabelApp] == resolve.PlatformApp {
		return "", r.platform && l[resolve.LabelOrg] == r.org
	}
	// Where the assignment holds the name, its labels must not gainsay the
	// record: a recorded name never shows a container labelled with
	// another organisation or another app. (A container composed before
	// labels named organisations has none, and the record decides.)
	agrees := func(app string) bool {
		o, a := l[resolve.LabelOrg], l[resolve.LabelApp]
		return (o == "" || o == r.org) && (app == "" || a == "" || a == app)
	}
	if app := r.byName[name]; app != "" && agrees(app) {
		return app, true
	}
	if r.every && r.others[name] {
		return "", agrees("")
	}
	return "", false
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
// detail reads the same. Only the apps a may read (app.read) are keys.
func (s *Service) AppContainerStates(ctx context.Context, a Actor) (map[string]AppContainers, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	return s.appContainerStates(ctx, sc)
}

// appContainerStates is AppContainerStates over sc's apps.
func (s *Service) appContainerStates(ctx context.Context, sc *store.Scoped) (map[string]AppContainers, error) {
	online, err := s.onlineNodes(ctx, sc.Org(), time.Now())
	if err != nil {
		return nil, err
	}
	cs, unknown, err := s.reportedContainers(ctx, sc, online)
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
	frags, err := fragmentRows(ctx, sc) // their places only
	if err != nil {
		return nil, err
	}
	for _, f := range frags {
		a := out[f.app]
		if !online[f.node] || unknown[f.node] {
			a.Unknown = true
		}
		out[f.app] = a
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
	Running    int `json:"running"`
	Restarting int `json:"restarting"`
	Failed     int `json:"failed"`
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
// data root's, once per mount). A principal that may read (app.read) only
// some apps sees only the nodes holding them, and only their volumes' use.
func (s *Service) DataVolumes(ctx context.Context, a Actor) (map[string]DataVolume, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	nodes, err := s.st.Nodes(ctx, sc.Org())
	if err != nil {
		return nil, err
	}
	every := sc.AppSet().All
	// held is, on each node holding one of sc's apps, their volumes' names
	// (unused when every app is in scope).
	held := map[string]map[string]bool{}
	if !every {
		frags, err := readableRows(fragmentRows(ctx, sc))
		if err != nil {
			return nil, err
		}
		for _, f := range frags {
			var asg model.Assignment
			if json.Unmarshal([]byte(f.fragment), &asg) != nil {
				continue
			}
			if held[f.node] == nil {
				held[f.node] = map[string]bool{}
			}
			for _, v := range asg.Volumes {
				held[f.node][v.Name] = true
			}
		}
	}
	out := map[string]DataVolume{}
	for _, n := range nodes {
		if !every && held[n.ID] == nil {
			continue
		}
		v := DataVolume{}
		if len(n.Disks) > 0 {
			v.SizeBytes = n.Disks[len(n.Disks)-1].SizeBytes
		}
		out[n.ID] = v
	}
	rows, err := sc.Q().QueryContext(ctx, `SELECT node_id, name, used_bytes FROM volume_usage WHERE org_id=@sg_org`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		var used int64
		if err := rows.Scan(&id, &name, &used); err != nil {
			return nil, err
		}
		if v, ok := out[id]; ok && (every || held[id][name]) {
			v.UsedBytes += used
			out[id] = v
		}
	}
	return out, rows.Err()
}

// AppDomains returns each deployed app's exposed domains, from its latest
// spec, of the apps a may read (app.read); an app that exposes none is
// absent.
func (s *Service) AppDomains(ctx context.Context, a Actor) (map[string][]string, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	return appDomains(ctx, sc)
}

// appDomains is AppDomains over sc's apps.
func appDomains(ctx context.Context, sc *store.Scoped) (map[string][]string, error) {
	apps, err := specApps(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if unreadable(err) {
			continue // it exposes nothing we can show either
		}
		if err != nil {
			return nil, err
		}
		a, err := listsAside(effectiveSpec(ctx, sc, app, raw))
		if err != nil {
			continue // a spec that no longer parses exposes nothing we can show
		}
		if ds := domains(a); len(ds) > 0 {
			out[app] = ds
		}
	}
	return out, nil
}

// TelemetryOn reports whether a's organisation's telemetry is on, so its
// apps' metrics can be read. It answers whoever reads an app there (app.read
// at any scope): it names no app.
func (s *Service) TelemetryOn(ctx context.Context, a Actor) (bool, error) {
	if err := s.canAny(ctx, a, authz.AppRead); err != nil {
		return false, err
	}
	org := a.Org
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return false, err
	}
	return s.telemetryQuery(org, snap) != nil, nil
}
