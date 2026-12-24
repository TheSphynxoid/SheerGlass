package ui

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Overview: the landing page, and the event stream that keeps it live.

const (
	// overviewNights is how many nights the backup strip shows.
	overviewNights = 7
	// defaultOverviewEvery is how often a stream re-renders the Overview;
	// it sends an event only when the fragment changed.
	defaultOverviewEvery = 5 * time.Second
	// defaultHeartbeat is how often a stream sends a comment, so the Live
	// indicator and any proxy see the connection is alive.
	defaultHeartbeat = 15 * time.Second

	// sparkRange is the window of the CPU sparkline; sparkTTL how long a
	// series is reused, whatever the number of open tabs.
	sparkRange = time.Hour
	sparkTTL   = 30 * time.Second
	sparkWait  = 5 * time.Second
)

// overview serves the landing page.
func (u *UI) overview(w http.ResponseWriter, r *http.Request, q *request) {
	u.overviewPage(w, r, q, http.StatusOK, nil)
}

// overviewPage renders the whole Overview with status code, and notices
// (what an action answered) above its content.
func (u *UI) overviewPage(w http.ResponseWriter, r *http.Request, q *request, code int, notices []pages.WarnLine) {
	body, err := u.overviewBody(r.Context(), q.actor, q.csrf())
	if err != nil {
		internalError(w, err)
		return
	}
	render(w, r, code, pages.Overview(pages.OverviewProps{
		Layout: u.shell(r, q, "Overview", "overview"), Body: body, Notices: notices,
		EmailPrompt: u.emailPrompt(r, q), CSRF: q.csrf(),
	}))
}

// overviewEvents streams the Overview: an `overview` event with the
// re-rendered body at once and whenever it changes, and a comment as a
// heartbeat. It ends when the client goes, or when the session does.
func (u *UI) overviewEvents(w http.ResponseWriter, r *http.Request, q *request) {
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming is not supported", http.StatusInternalServerError)
		return
	}
	last, err := u.renderOverview(r.Context(), q.actor, q.csrf())
	if err != nil {
		internalError(w, err)
		return
	}
	s, ok := newSSE(w, r)
	if !ok {
		return
	}
	if s.event("overview", last) != nil {
		return
	}
	var lastErr string // the render error last logged: log on change only
	tick := time.NewTicker(u.every)
	defer tick.Stop()
	beat := time.NewTicker(u.heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-s.done():
			return
		case <-u.shutdown:
			return
		case <-beat.C:
			if s.comment("keep-alive") != nil {
				return
			}
		case <-tick.C:
			// A signed-out or expired session ends the stream.
			if !u.stillAllowed(r.Context(), q) {
				return
			}
			cur, err := u.renderOverview(r.Context(), q.actor, q.csrf())
			if err != nil {
				if msg := err.Error(); msg != lastErr {
					lastErr = msg
					log.Printf("sheerglassd: ui: overview event: %v", err)
				}
				continue
			}
			lastErr = ""
			if cur == last {
				continue
			}
			last = cur
			if s.event("overview", cur) != nil {
				return
			}
		}
	}
}

// renderOverview is the Overview's body as the fragment an event carries.
func (u *UI) renderOverview(ctx context.Context, a api.Actor, csrf string) (string, error) {
	body, err := u.overviewBody(ctx, a, csrf)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := pages.OverviewContent(body).Render(ctx, &buf); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// overviewBody gathers everything the Overview shows, from the service, as
// a may see it: only the apps it may read are listed, counted, or have
// their metrics read.
func (u *UI) overviewBody(ctx context.Context, a api.Actor, csrf string) (pages.OverviewBody, error) {
	var b pages.OverviewBody
	st, err := u.svc.Status(ctx, a)
	if err != nil {
		return b, err
	}
	now := time.Now()
	nights, err := u.svc.BackupNights(ctx, a, overviewNights, now)
	if err != nil {
		return b, err
	}
	reported, err := u.svc.ReportedContainers(ctx, a)
	if err != nil {
		return b, err
	}
	appStates, err := u.svc.AppContainerStates(ctx, a)
	if err != nil {
		return b, err
	}
	vols, err := u.svc.DataVolumes(ctx, a)
	if err != nil {
		return b, err
	}
	doms, err := u.svc.AppDomains(ctx, a)
	if err != nil {
		return b, err
	}
	telemetry, err := u.svc.TelemetryOn(ctx, a)
	if err != nil {
		return b, err
	}

	b.Telemetry = telemetry
	public := api.IsPublic(ctx)
	b.Public = public
	var open map[string]bool
	if !public {
		// The checklist is the box owner's (settings, recovery key, nodes), and
		// so are the nodes.
		if b.Checklist, open, err = u.overviewChecklist(ctx, a, csrf); err != nil {
			return b, err
		}
		for _, n := range st.Nodes {
			b.Nodes = append(b.Nodes, nodeCard(n, vols[n.ID], now))
		}
	}
	counts := api.CountContainers(reported)
	b.Containers = pages.Containers{Running: counts.Running, Restarting: counts.Restarting, Failed: counts.Failed}
	for i, n := range nights {
		b.Nights = append(b.Nights, nightCell(n, i == len(nights)-1))
	}
	for _, w := range st.Warnings {
		if public && !publicWarning(w) {
			continue
		}
		// The banner above the page says it.
		if w.Kind == api.WarnSecurityProblem {
			continue
		}
		// A warning the checklist already lists as to do is said once, there.
		if w.Kind == api.WarnRecoveryKey && open["recovery-key"] ||
			w.Kind == api.WarnSelfBackup && open["offbox-backup"] {
			continue
		}
		b.Warnings = append(b.Warnings, warnLine(w))
	}

	var names []string
	for _, a := range st.Apps {
		names = append(names, a.Name)
	}
	var series map[string]api.Series
	if telemetry {
		fetch := u.series
		if fetch == nil {
			fetch = u.gatedSeries
		}
		series = u.spark.get(fetch, a, names)
	}
	for _, a := range st.Apps {
		row := pages.AppRow{Name: a.Name, Href: "/apps/" + a.Name, Domain: strings.Join(doms[a.Name], ", "),
			LastBackup: lastBackup(st.Backups, a.Name)}
		if row.Domain == "" {
			row.Domain = "—"
		}
		row.StatusKind, row.Status = appStatus(a, appStates[a.Name])
		if s, ok := series[a.Name]; ok {
			row.CPU = cpuSpark(s)
			row.Memory = memoryNow(s)
		}
		if row.Memory == "" {
			row.Memory = "—"
		}
		b.Apps = append(b.Apps, row)
	}
	// An app never deployed is in the list, and in no figure above.
	// Its name is all there is to it: Apps would read every app's spec and
	// deployment again.
	never, err := u.svc.UndeployedApps(ctx, a)
	if err != nil {
		return b, err
	}
	for _, name := range never {
		if !slices.Contains(names, name) {
			row := pages.AppRow{Name: name, Href: "/apps/" + name, Domain: "—", Memory: "—", LastBackup: "—"}
			row.StatusKind, row.Status = components.StatusNotDeployed.Badge()
			b.Apps = append(b.Apps, row)
		}
	}
	slices.SortStableFunc(b.Apps, func(x, y pages.AppRow) int { return strings.Compare(x.Name, y.Name) })
	return b, nil
}

// nodeCard is node n with its data volume v: online when seen lately.
func nodeCard(n api.NodeStatus, v api.DataVolume, now time.Time) pages.NodeCard {
	c := pages.NodeCard{Name: n.Name, Arch: n.Arch, Location: n.Location,
		Online: !n.LastSeen.IsZero() && now.Sub(n.LastSeen) < api.NodeOnlineWithin,
		Used:   volume.Human(v.UsedBytes), HasSize: v.SizeBytes > 0}
	if !n.LastSeen.IsZero() {
		c.Seen = n.LastSeen.Local().Format("Mon 2 Jan 15:04")
	} else {
		c.Seen = "never"
	}
	if c.HasSize {
		c.Size = volume.Human(v.SizeBytes)
		c.Pct = math.Min(100, float64(v.UsedBytes)/float64(v.SizeBytes)*100)
	}
	return c
}

// nightCell is night n; today is the night still to come, so a night
// with no backup run yet is pending, not failed (but one whose runs all
// failed is failed).
func nightCell(n api.BackupNight, today bool) pages.NightCell {
	c := pages.NightCell{Date: n.Date, Text: fmt.Sprintf("%d/%d", n.OK, n.Total)}
	day, err := time.ParseInLocation("2006-01-02", n.Date, time.Local)
	if err == nil {
		c.Day = day.Format("Mon 2")
	} else {
		c.Day = n.Date
	}
	switch {
	case n.Total == 0:
		c.State, c.Text, c.Title = "none", "no jobs", n.Date+": no backup jobs"
	case n.OK == n.Total:
		c.State = "ok"
	case n.OK > 0:
		c.State = "partial"
	case today && n.Attempted == 0:
		c.State = "pending"
	default:
		c.State = "failed"
	}
	if n.Total > 0 {
		c.Title = fmt.Sprintf("%s: %d of %d backup jobs ran", n.Date, n.OK, n.Total)
	}
	return c
}

// warnLine is warning w: failures are error lines, the rest warnings.
func warnLine(w api.Warning) pages.WarnLine {
	switch w.Kind {
	case api.WarnBackupFailed:
		return pages.WarnLine{Error: true, Word: "Failed", Message: w.Message}
	case api.WarnJobFailed:
		return pages.WarnLine{Error: true, Word: "Job", Message: w.Message}
	case api.WarnSelfBackup, api.WarnBackupKeys:
		return pages.WarnLine{Word: "Backup", Message: w.Message}
	case api.WarnSettingApply:
		return pages.WarnLine{Word: "Settings", Message: w.Message}
	case api.WarnRecoveryKey:
		return pages.WarnLine{Word: "Recovery key", Message: w.Message}
	case api.WarnSecurityCheck, api.WarnSecurityAgent:
		return pages.WarnLine{Word: "Security", Message: noBackticks(w.Message)}
	case api.WarnAutoPatchPaused:
		return pages.WarnLine{Word: "Updates", Message: noBackticks(w.Message)}
	case api.WarnOldBackups:
		return pages.WarnLine{Word: "Backups", Message: noBackticks(w.Message)}
	case api.WarnScrubPending, api.WarnRotationUnfinished:
		return pages.WarnLine{Word: "Encryption", Message: noBackticks(w.Message)}
	case api.WarnMasterKeyChanged:
		return pages.WarnLine{Error: true, Word: "Recovery key", Message: noBackticks(w.Message)}
	case api.WarnNodeKeyHeld:
		return pages.WarnLine{Error: true, Word: "Node key", Message: noBackticks(w.Message)}
	case api.WarnNodePlainHTTP:
		return pages.WarnLine{Error: true, Word: "Plain HTTP", Message: noBackticks(w.Message)}
	case api.WarnOlderBuild:
		return pages.WarnLine{Word: "Build", Message: w.Key + ": " + w.Message}
	}
	return pages.WarnLine{Word: "Warning", Message: w.Message}
}

// lastBackup is when app's resources were last backed up, the latest
// success among them.
func lastBackup(bs []api.BackupStatus, app string) string {
	var last time.Time
	for _, b := range bs {
		if strings.HasPrefix(b.Resource, app+"/") && b.LastOK.After(last) {
			last = b.LastOK
		}
	}
	if last.IsZero() {
		return "never"
	}
	return last.Local().Format("Mon 2 Jan 15:04")
}

// appStatus is the badge of app a: the status api.DeriveAppStatus decides
// from its latest deployment and the containers the nodes report for it
// (st), worded for the badge. An app on an offline node is Unknown: what
// its node last said is stale; an app whose containers are not reported
// yet is Waiting.
func appStatus(a api.AppStatus, st api.AppContainers) (components.BadgeKind, string) {
	switch api.DeriveAppStatus(a.LatestDeployment, st) {
	case api.StatusNone:
		return components.StatusNotDeployed.Badge()
	case api.StatusDeploying:
		return components.StatusDeploying.Badge()
	case api.StatusFailed:
		return components.StatusFailed.Badge()
	case api.StatusUnknown:
		if st.Unknown {
			return components.StatusUnknown.Badge()
		}
		return components.StatusWaiting.Badge()
	case api.StatusDegraded:
		if st.Failed > 0 {
			return components.StatusUnhealthy.Badge()
		}
		return components.StatusRestarting.Badge()
	case api.StatusRunning:
		return components.StatusRunning.Badge()
	}
	return components.StatusUnknown.Badge()
}

// lastValue is the last real sample of v.
func lastValue(v []float64) (float64, bool) {
	for i := len(v) - 1; i >= 0; i-- {
		if !math.IsNaN(v[i]) {
			return v[i], true
		}
	}
	return 0, false
}

// cpuSpark is the app's CPU over the series as an SVG polyline, the sum
// of its services; nil without a sample.
func cpuSpark(s api.Series) *pages.Spark {
	n := len(s.Times)
	sum := make([]float64, n)
	have := make([]bool, n)
	for _, vals := range s.CPU {
		for i := 0; i < n && i < len(vals); i++ {
			if !math.IsNaN(vals[i]) {
				sum[i] += vals[i]
				have[i] = true
			}
		}
	}
	top := 5.0 // a floor, so noise on an idle app stays flat
	for i := range sum {
		if have[i] && sum[i] > top {
			top = sum[i]
		}
	}
	var pts []string
	for i := range sum {
		if !have[i] {
			continue
		}
		x := 100.0
		if n > 1 {
			x = float64(i) / float64(n-1) * 100
		}
		y := 22 - sum[i]/top*20 + 1 // 1..23 of 24, up is more
		pts = append(pts, strconv.FormatFloat(x, 'f', 1, 64)+","+strconv.FormatFloat(y, 'f', 1, 64))
	}
	if len(pts) == 0 {
		return nil
	}
	if len(pts) == 1 { // a polyline needs two points: draw it flat
		pts = append(pts, "100.0,"+pts[0][strings.Index(pts[0], ",")+1:])
	}
	now := "—"
	for i := n - 1; i >= 0; i-- {
		if have[i] {
			now = pctOf(sum[i])
			break
		}
	}
	return &pages.Spark{Points: strings.Join(pts, " "), Now: now,
		Label: "CPU over the last hour, now " + now}
}

func pctOf(v float64) string {
	if v < 10 {
		return strconv.FormatFloat(v, 'f', 1, 64) + "%"
	}
	return strconv.FormatFloat(v, 'f', 0, 64) + "%"
}

// memoryNow is the app's latest memory, the sum of its services; "" without
// a sample.
func memoryNow(s api.Series) string {
	var total float64
	var any bool
	for _, vals := range s.Memory {
		if v, ok := lastValue(vals); ok {
			total += v
			any = true
		}
	}
	if !any {
		return ""
	}
	return volume.Human(int64(total))
}

// sparkCache holds each app's recent series, shared by every client of the
// Overview: a stream's tick reads it, and only an entry older than sparkTTL
// asks the store again. So the load on the metrics store is one query pair
// per app per interval, however many tabs are open. The lock covers the
// map only, never a fetch: a slow store delays the caller that fetches
// (at most sparkWait, apps in parallel), not the other clients, which
// meanwhile get the last series they had (or none).
type sparkCache struct {
	mu sync.Mutex
	m  map[string]*sparkEntry // "org/app"
}

type sparkEntry struct {
	at       time.Time
	series   api.Series
	ok       bool // false: the last attempt failed; retried after sparkTTL too
	fetching bool // some caller is fetching it now
}

// seriesFunc fetches one app's series, as the actor a may read it.
type seriesFunc func(ctx context.Context, a api.Actor, app string, rng time.Duration) (api.Series, error)

// sparkParallel bounds the fetches one get runs at once.
const sparkParallel = 4

// get returns the series of apps in a's organisation that the store
// answered for. a asks only for apps it may read; an entry it fetches is
// read as a, and shared with the organisation's other readers of the app.
func (c *sparkCache) get(fetch seriesFunc, a api.Actor, apps []string) map[string]api.Series {
	org := a.Org
	now := time.Now()
	var due []string
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]*sparkEntry{}
	}
	keep := map[string]bool{}
	for _, app := range apps {
		key := org + "/" + app
		keep[key] = true
		e := c.m[key]
		if e == nil {
			e = &sparkEntry{}
			c.m[key] = e
		}
		if !e.fetching && (e.at.IsZero() || now.Sub(e.at) >= sparkTTL) {
			e.fetching = true
			due = append(due, app)
		}
	}
	// Forget the org's apps that are gone. A caller asks only for the apps
	// it may read, so another's apps are kept while their series is fresh.
	for key, e := range c.m {
		if strings.HasPrefix(key, org+"/") && !keep[key] && !e.fetching && now.Sub(e.at) >= sparkTTL {
			delete(c.m, key)
		}
	}
	c.mu.Unlock()

	var wg sync.WaitGroup
	sem := make(chan struct{}, sparkParallel)
	for _, app := range due {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			// Not the request's context: one tab leaving must not spoil
			// the entry every other tab reads.
			ctx, cancel := context.WithTimeout(context.Background(), sparkWait)
			s, err := fetch(ctx, a, app, sparkRange)
			cancel()
			c.mu.Lock()
			if e := c.m[org+"/"+app]; e != nil {
				e.at, e.series, e.ok, e.fetching = time.Now(), s, err == nil, false
			}
			c.mu.Unlock()
		}()
	}
	wg.Wait()

	out := map[string]api.Series{}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, app := range apps {
		if e := c.m[org+"/"+app]; e != nil && e.ok {
			out[app] = e.series
		}
	}
	return out
}

// publicWarning reports whether warning w may show on the public listener:
// only what is about an organisation's own backups and jobs. The box's
// self-backup, the settings that failed to apply, the recovery key and the
// update notice are the owner's, and a kind added later stays off until it
// is listed here.
func publicWarning(w api.Warning) bool {
	return w.Kind == api.WarnBackupFailed || w.Kind == api.WarnJobFailed || w.Kind == api.WarnBackupKeys
}
