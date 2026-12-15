package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Diagnose: everything an agent (or a person) needs about one app, in one
// bounded read. Each section reads through the permission its own read
// needs; a section the caller may not read is left out and named in
// Omitted, with the permission it needs (the app is visible already, so
// this tells nothing new). Logs and probe output an agent reads have the
// app's vault values redacted (Call 12).

// Diagnose caps (Ruling 22).
const (
	// MaxDiagnosis is the most a diagnosis may be, as JSON; logs are cut
	// first, oldest lines first, evenly across services.
	MaxDiagnosis = 256 << 10
	// MaxDiagLogBytes and MaxDiagLogLines bound one service's logs.
	MaxDiagLogBytes = 32 << 10
	MaxDiagLogLines = 200
	// MaxDiagnoseSince is the furthest back since may reach.
	MaxDiagnoseSince = 24 * time.Hour

	diagDeployments = 10
	diagBackups     = 10
	diagAudit       = 20
	diagRunsWindow  = 24 * time.Hour
	diagMetricsSpan = time.Hour
)

// Diagnosis is one app's diagnosis.
type Diagnosis struct {
	App       string    `json:"app"`
	At        time.Time `json:"at"`
	Truncated bool      `json:"truncated,omitempty"`
	// Omitted names each section left out and why ("needs logs.read").
	Omitted     map[string]string `json:"omitted,omitempty"`
	AppInfo     DiagApp           `json:"app_info"`
	Deployments []DiagDeployment  `json:"deployments"`
	SpecDiffs   DiagSpecDiffs     `json:"spec_diffs"`
	Containers  []DiagContainer   `json:"containers"`
	Health      []DiagHealth      `json:"health,omitempty"`
	Metrics     DiagMetrics       `json:"metrics"`
	Logs        []DiagLogs        `json:"logs,omitempty"`
	Events      []DiagEvent       `json:"events,omitempty"`
	Runs        []DiagRun         `json:"runs"`
	Backups     []DiagBackup      `json:"backups"`
	Audit       []AuditEntry      `json:"audit,omitempty"`
	Nodes       []DiagNode        `json:"nodes"`
	Proposals   DiagProposals     `json:"proposals"`
}

// DiagApp is the app section: its name, nodes, current deployment, each
// service's update mode as its spec sets it, and what is being done to it.
type DiagApp struct {
	Name              string            `json:"name"`
	Status            string            `json:"status"`
	Nodes             []string          `json:"nodes"`
	CurrentDeployment *Deployment       `json:"current_deployment,omitempty"`
	UpdateModes       map[string]string `json:"update_modes,omitempty"`
	State             string            `json:"state,omitempty"`
	// Auto is the app's auto state (mode, budget left, breaker): set by
	// auto mode.
	Auto *DiagAuto `json:"auto,omitempty"`
}

// DiagAuto is an app's auto state (auto mode fills it).
type DiagAuto struct {
	Mode       string `json:"mode"`
	BudgetLeft int    `json:"budget_left"`
	Breaker    string `json:"breaker,omitempty"`
}

// DiagDeployment is one of the last deployments.
type DiagDeployment struct {
	Deployment
	Warnings []string `json:"warnings,omitempty"`
}

// DiagSpecDiffs are the structural diffs of the latest deployment's spec
// against the previous deployment's and the last succeeded one's (empty
// when there is none, or it is the latest). Secrets show by name; env
// values only to a reader with env.read.
type DiagSpecDiffs struct {
	Previous        string        `json:"previous,omitempty"`
	PreviousDiff    []spec.Change `json:"previous_diff,omitempty"`
	LastSucceeded   string        `json:"last_succeeded,omitempty"`
	LastSucceededTo []spec.Change `json:"last_succeeded_diff,omitempty"`
}

// DiagContainer is one container of the app on one node.
type DiagContainer struct {
	Service    string    `json:"service"`
	Node       string    `json:"node"`
	State      string    `json:"state"`
	Health     string    `json:"health,omitempty"`
	Restarts1h int       `json:"restarts_1h"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	Error      string    `json:"error,omitempty"`
}

// DiagHealth is a container's last health probes, newest last.
type DiagHealth struct {
	Service string        `json:"service"`
	Node    string        `json:"node"`
	Probes  []HealthProbe `json:"probes"`
}

// DiagMetrics is the app's use now and over the last hour at one-minute
// steps; Unavailable says why there is none (telemetry off).
type DiagMetrics struct {
	Now         []ServiceMetrics `json:"now,omitempty"`
	LastHour    *Series          `json:"last_hour,omitempty"`
	Unavailable string           `json:"unavailable,omitempty"`
}

// DiagLogs is one service's (or resource's) newest log lines, oldest
// first; Truncated says older lines were cut.
type DiagLogs struct {
	Service   string   `json:"service"`
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated,omitempty"`
}

// DiagEvent is an open alert or a recent notification event of the app
// (notifications fill it).
type DiagEvent struct {
	Kind     string    `json:"kind"`
	Severity string    `json:"severity,omitempty"`
	Summary  string    `json:"summary"`
	Open     bool      `json:"open,omitempty"`
	At       time.Time `json:"at"`
}

// DiagRun is a failed run or a job run of the last 24 hours (never its
// output).
type DiagRun struct {
	ID       string     `json:"id"`
	Job      string     `json:"job,omitempty"`
	Service  string     `json:"service"`
	State    string     `json:"state"`
	ExitCode *int       `json:"exit_code,omitempty"`
	Error    string     `json:"error,omitempty"`
	At       *time.Time `json:"at,omitempty"`
}

// DiagBackup is one backup run of a resource.
type DiagBackup struct {
	Resource  string    `json:"resource"`
	Target    string    `json:"target"`
	Kind      string    `json:"kind"`
	OK        bool      `json:"ok"`
	Error     string    `json:"error,omitempty"`
	SizeBytes int64     `json:"size_bytes"`
	At        time.Time `json:"at"`
}

// DiagNode is one of the app's nodes.
type DiagNode struct {
	ID        string    `json:"id"`
	Name      string    `json:"name,omitempty"`
	Reporting bool      `json:"reporting"`
	LastSeen  time.Time `json:"last_seen"`
	Disks     []Disk    `json:"disks,omitempty"`
}

// DiagProposals are the app's open proposals and recent auto actions
// (auto mode fills Auto).
type DiagProposals struct {
	Open []ProposalView   `json:"open"`
	Auto []DiagAutoAction `json:"auto,omitempty"`
}

// DiagAutoAction is one auto action (auto mode fills it).
type DiagAutoAction struct {
	Method string    `json:"method"`
	State  string    `json:"state"`
	At     time.Time `json:"at"`
}

// Omitted reasons.
const (
	needsLogsRead  = "needs logs.read"
	needsAuditRead = "needs audit.read"
)

// handleDiagnose answers GET /v1/apps/{app}/diagnose (Service.Diagnose).
func (s *Server) handleDiagnose(w http.ResponseWriter, r *http.Request, p principal) {
	since := DefaultLogsSince
	if v := r.URL.Query().Get("since"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("since %q must be a positive duration like 1h or 15m", v))
			return
		}
		since = d
	}
	d, err := s.Diagnose(r.Context(), p.as(r.Context()), r.PathValue("app"), since)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// Diagnose reads app's diagnosis: its logs and events since ago (a
// positive duration of at most MaxDiagnoseSince). It needs app.read on
// app (an app outside a's scope answers as an unknown one); each section
// needs what its own read needs, and one a may not read is named in
// Omitted. The answer is at most MaxDiagnosis bytes as JSON.
func (s *Service) Diagnose(ctx context.Context, a Actor, app string, since time.Duration) (Diagnosis, error) {
	if since <= 0 || since > MaxDiagnoseSince {
		return Diagnosis{}, serviceErr(KindInvalid, "since must be a positive duration of at most %s", MaxDiagnoseSince)
	}
	ctx = a.with(ctx)
	// App first: an app outside a's scope is unknown before anything else
	// is read.
	ad, err := s.App(ctx, a, app)
	if err != nil {
		return Diagnosis{}, err
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return Diagnosis{}, err
	}
	now := s.now()
	d := Diagnosis{App: app, At: now, Omitted: map[string]string{}, Deployments: []DiagDeployment{},
		Containers: []DiagContainer{}, Runs: []DiagRun{}, Backups: []DiagBackup{}, Nodes: []DiagNode{},
		Proposals: DiagProposals{Open: []ProposalView{}}}
	logsOK := needMember(a) == nil && s.can(ctx, a, authz.LogsRead, app) == nil
	auditOK := needMember(a) == nil && s.can(ctx, a, authz.AuditRead, app) == nil
	envOK := s.can(ctx, a, authz.EnvRead, app) == nil

	raw, _, err := sc.LatestSpec(ctx, app)
	if err != nil {
		return Diagnosis{}, err
	}
	cur, _ := effectiveSpec(ctx, sc, app, raw)

	// app
	d.AppInfo = DiagApp{Name: app, Status: ad.Status, Nodes: []string{}, CurrentDeployment: ad.LatestDeployment, State: ad.State}
	if ad.Node != "" {
		d.AppInfo.Nodes = strings.Split(ad.Node, ", ")
	}
	if cur != nil {
		for _, sn := range slices.Sorted(func(yield func(string) bool) {
			for n := range cur.Services {
				if !yield(n) {
					return
				}
			}
		}) {
			if u := cur.Services[sn].Update; u != "" {
				if d.AppInfo.UpdateModes == nil {
					d.AppInfo.UpdateModes = map[string]string{}
				}
				d.AppInfo.UpdateModes[sn] = u
			}
		}
	}

	// deployments and spec diffs
	deps, err := sc.DeploymentsLimit(ctx, app, diagDeployments)
	if err != nil {
		return Diagnosis{}, err
	}
	for _, dp := range deps {
		d.Deployments = append(d.Deployments, DiagDeployment{Deployment: deploymentOf(dp), Warnings: dp.Warnings})
	}
	if len(deps) > 0 {
		latest := s.specOf(ctx, sc, app, deps[0].SpecVersion)
		if len(deps) > 1 {
			d.SpecDiffs.Previous = deps[1].ID
			d.SpecDiffs.PreviousDiff = spec.Diff(s.specOf(ctx, sc, app, deps[1].SpecVersion), latest, envOK)
		}
		for _, dp := range deps[1:] {
			if dp.State == "done" {
				d.SpecDiffs.LastSucceeded = dp.ID
				d.SpecDiffs.LastSucceededTo = spec.Diff(s.specOf(ctx, sc, app, dp.SpecVersion), latest, envOK)
				break
			}
		}
	}

	// metrics (the restarts of containers come from them)
	restarts := map[string]int{}
	if sum, err := s.Metrics(ctx, a, app); err == nil {
		d.Metrics.Now = sum.Services
		for _, m := range sum.Services {
			restarts[m.Service+m.Resource] += m.Restarts1h
		}
		if ser, err := s.MetricsSeries(ctx, a, app, diagMetricsSpan); err == nil {
			d.Metrics.LastHour = &ser
		}
	} else {
		var se *ServiceError
		if !errors.As(err, &se) {
			return Diagnosis{}, err
		}
		d.Metrics.Unavailable = se.Message
	}

	// containers and health
	cs, err := s.reportedContainersNow(ctx, sc)
	if err != nil {
		return Diagnosis{}, err
	}
	nodeNames := map[string]string{}
	nodes, err := s.st.Nodes(ctx, a.Org)
	if err != nil {
		return Diagnosis{}, err
	}
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	var probeRedact func(string) string
	if logsOK {
		if probeRedact, _, err = s.agentRedactor(ctx, a, app, authz.LogsRead); err != nil {
			return Diagnosis{}, err
		}
	}
	for _, c := range cs {
		if c.App != app {
			continue
		}
		node := nodeNames[c.NodeID]
		if node == "" {
			node = c.NodeID
		}
		d.Containers = append(d.Containers, DiagContainer{Service: c.Service, Node: node, State: c.State,
			Health: c.Health, Restarts1h: restarts[c.Service], StartedAt: c.StartedAt, Error: c.Error})
		if logsOK && len(c.HealthLog) > 0 {
			probes := slices.Clone(c.HealthLog)
			if probeRedact != nil {
				for i := range probes {
					probes[i].Output = probeRedact(probes[i].Output)
				}
			}
			d.Health = append(d.Health, DiagHealth{Service: c.Service, Node: node, Probes: probes})
		}
	}

	// logs
	if logsOK {
		var note string
		if d.Logs, note, err = s.diagLogs(ctx, a, app, since); err != nil {
			return Diagnosis{}, err
		}
		if note != "" {
			d.Omitted["logs"] = note
		}
	} else {
		d.Omitted["logs"], d.Omitted["health"] = needsLogsRead, needsLogsRead
	}

	// runs: failed runs and job runs of the last 24 hours, newest first
	appRuns, err := s.Runs(ctx, a, app, "")
	if err != nil {
		return Diagnosis{}, err
	}
	for _, r := range appRuns {
		at := r.CreatedAt
		if r.StartedAt != nil {
			at = r.StartedAt
		}
		if at == nil || now.Sub(*at) > diagRunsWindow || (r.State != "failed" && r.Job == "") {
			continue
		}
		d.Runs = append(d.Runs, DiagRun{ID: r.ID, Job: r.Job, Service: r.Service, State: r.State,
			ExitCode: r.ExitCode, Error: r.Error, At: at})
	}

	// backups: the last runs of each resource, newest first
	if cur != nil {
		for _, rn := range slices.Sorted(func(yield func(string) bool) {
			for n := range cur.Resources {
				if !yield(n) {
					return
				}
			}
		}) {
			rs, err := runs(ctx, sc, app, rn)
			if err != nil {
				return Diagnosis{}, err
			}
			slices.Reverse(rs)
			for _, r := range rs[:min(len(rs), diagBackups)] {
				d.Backups = append(d.Backups, DiagBackup{Resource: rn, Target: r.Target, Kind: r.Kind, OK: r.OK,
					Error: r.Error, SizeBytes: r.SizeBytes, At: r.At})
			}
		}
	}

	// audit
	if auditOK {
		if d.Audit, err = s.Audit(ctx, a, AuditQuery{App: app, Limit: diagAudit, Newest: true}); err != nil {
			return Diagnosis{}, err
		}
	} else {
		d.Omitted["audit"] = needsAuditRead
	}

	// nodes
	if d.Nodes, err = s.diagNodes(ctx, sc, app, nodes, now); err != nil {
		return Diagnosis{}, err
	}

	// proposals
	if d.Proposals.Open, err = s.Proposals(ctx, a, ProposalQuery{App: app, Open: true}); err != nil {
		return Diagnosis{}, err
	}

	if len(d.Omitted) == 0 {
		d.Omitted = nil
	}
	if err := capDiagnosis(&d); err != nil {
		return Diagnosis{}, err
	}
	return d, nil
}

// deploymentOf is d as the API shows it.
func deploymentOf(d store.Deployment) Deployment {
	return Deployment{ID: d.ID, App: d.App, SpecVersion: d.SpecVersion, Images: d.Images, State: d.State,
		Error: d.Error, Actor: d.Actor, Commit: d.Commit, StartedAt: d.StartedAt, FinishedAt: d.FinishedAt}
}

// specOf is app's spec at version, nil when it is gone or does not parse.
func (s *Service) specOf(ctx context.Context, sc *store.Scoped, app string, version int) *spec.App {
	raw, err := sc.Spec(ctx, app, version)
	if err != nil {
		return nil
	}
	a, err := spec.Parse(raw)
	if err != nil {
		return nil
	}
	return a
}

// diagLogs reads app's logs since ago, as a reads them (redacted for an
// agent), and keeps each service's newest MaxDiagLogLines lines within
// MaxDiagLogBytes. A line is "<time> <service> <text>". When the logs
// cannot be read (a node not answering), note says why, and the rest of
// the diagnosis is still answered.
func (s *Service) diagLogs(ctx context.Context, a Actor, app string, since time.Duration) (_ []DiagLogs, note string, _ error) {
	rc, err := s.Logs(ctx, a, app, "", since, false)
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return nil, "could not be read: " + se.Message, nil
		}
		return nil, "", err
	}
	defer rc.Close()
	by := map[string]*DiagLogs{}
	var order []string
	sizes := map[string]int{}
	sc := bufio.NewScanner(io.LimitReader(rc, 64<<20))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		svc := ""
		if f := strings.SplitN(line, " ", 3); len(f) >= 2 {
			svc = f[1]
		}
		l, ok := by[svc]
		if !ok {
			l = &DiagLogs{Service: svc, Lines: []string{}}
			by[svc] = l
			order = append(order, svc)
		}
		l.Lines = append(l.Lines, line)
		sizes[svc] += len(line) + 1
		for len(l.Lines) > MaxDiagLogLines || sizes[svc] > MaxDiagLogBytes {
			sizes[svc] -= len(l.Lines[0]) + 1
			l.Lines = l.Lines[1:]
			l.Truncated = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, "", err
	}
	slices.Sort(order)
	out := make([]DiagLogs, 0, len(order))
	for _, svc := range order {
		out = append(out, *by[svc])
	}
	return out, "", nil
}

// diagNodes lists the nodes holding app: whether each reports, when it
// last did, and its disks.
func (s *Service) diagNodes(ctx context.Context, sc *store.Scoped, app string, nodes []store.Node, now time.Time) ([]DiagNode, error) {
	frags, err := fragments(ctx, sc)
	if err != nil {
		return nil, err
	}
	online, err := s.onlineNodes(ctx, sc.Org(), now)
	if err != nil {
		return nil, err
	}
	holds := map[string]bool{}
	for _, f := range frags {
		if f.app == app {
			holds[f.node] = true
		}
	}
	out := []DiagNode{}
	for _, n := range nodes {
		if !holds[n.ID] {
			continue
		}
		dn := DiagNode{ID: n.ID, Name: n.Name, Reporting: online[n.ID], LastSeen: n.LastSeen}
		for _, dk := range n.Disks {
			dn.Disks = append(dn.Disks, Disk{Mount: dk.Mount, SizeBytes: dk.SizeBytes, FreeBytes: dk.FreeBytes})
		}
		out = append(out, dn)
	}
	return out, nil
}

// capDiagnosis keeps d within MaxDiagnosis bytes of JSON. It cuts log
// lines first, oldest first, from the service with the most log bytes,
// down to one line a service. If that is not enough it then, in turn,
// leaves out the open proposals' request bodies and plans, keeps only
// each container's newest health probe, leaves out the proposals'
// diagnoses, cuts the oldest audit entries, and finally leaves out the
// logs, health, audit and open proposals whole (each named in Omitted).
// Truncated is set when it cut anything. A diagnosis still over the cap
// after all that is refused (KindUnavailable), never answered oversize.
func capDiagnosis(d *Diagnosis) error {
	size := func() (int, error) {
		b, err := json.Marshal(d)
		return len(b), err
	}
	n, err := size()
	if err != nil || n <= MaxDiagnosis {
		return err
	}
	d.Truncated = true
	// Log lines, oldest first, from the largest service, down to one line
	// a service.
	for over := n - MaxDiagnosis; over > 0; {
		big, bytes := -1, 0
		for i, l := range d.Logs {
			k := 0
			for _, line := range l.Lines {
				k += len(line)
			}
			if len(l.Lines) > 1 && k > bytes {
				big, bytes = i, k
			}
		}
		if big < 0 {
			break
		}
		l := &d.Logs[big]
		over -= len(l.Lines[0]) + 3
		l.Lines = l.Lines[1:]
		l.Truncated = true
		if over <= 0 {
			if n, err = size(); err != nil || n <= MaxDiagnosis {
				return err
			}
			over = n - MaxDiagnosis
		}
	}
	omit := func(section, why string) {
		if d.Omitted == nil {
			d.Omitted = map[string]string{}
		}
		if _, ok := d.Omitted[section]; !ok {
			d.Omitted[section] = why
		}
	}
	const cut = "cut to fit the diagnosis's size"
	steps := []func(){
		func() {
			for i := range d.Proposals.Open {
				for j := range d.Proposals.Open[i].Actions {
					a := &d.Proposals.Open[i].Actions[j]
					a.Request, a.Plan = nil, nil
				}
			}
		},
		func() {
			for i := range d.Health {
				if p := d.Health[i].Probes; len(p) > 1 {
					d.Health[i].Probes = p[len(p)-1:]
				}
			}
		},
		func() {
			for i := range d.Proposals.Open {
				if d.Proposals.Open[i].Diagnosis != "" {
					d.Proposals.Open[i].Diagnosis, d.Proposals.Open[i].DiagnosisOmitted = "", cut
				}
			}
		},
		func() {
			if len(d.Audit) > 1 {
				d.Audit = d.Audit[:len(d.Audit)/2]
			}
		},
		func() {
			if d.Logs != nil {
				d.Logs = nil
				omit("logs", cut)
			}
		},
		func() {
			if d.Health != nil {
				d.Health = nil
				omit("health", cut)
			}
		},
		func() {
			if d.Audit != nil {
				d.Audit = nil
				omit("audit", cut)
			}
		},
		func() {
			if len(d.Proposals.Open) > 0 {
				d.Proposals.Open = []ProposalView{}
				omit("proposals", cut+"; read them with GET /v1/proposals")
			}
		},
	}
	for _, step := range steps {
		for {
			before, err := size()
			if err != nil || before <= MaxDiagnosis {
				return err
			}
			step()
			after, err := size()
			if err != nil || after <= MaxDiagnosis {
				return err
			}
			if after >= before {
				break // this step has nothing more to cut
			}
		}
	}
	return serviceErr(KindUnavailable, "the diagnosis of %s is over %d bytes even cut to its smallest; read its parts (app, logs, audit) apart", d.App, MaxDiagnosis)
}
