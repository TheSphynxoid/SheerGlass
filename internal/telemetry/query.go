package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// Query reads the telemetry stores over their HTTP APIs. sheerglassd runs
// on the telemetry node and reaches them on 127.0.0.1 (NewQuery).
type Query struct {
	MetricsURL string // VictoriaMetrics
	LogsURL    string // VictoriaLogs
	// HTTP must not time out a long log read; cancel through the context
	// instead.
	HTTP *http.Client
}

// NewQuery queries the stores at their loopback ports from cfg.
func NewQuery(cfg config.TelemetryConf) *Query {
	return &Query{
		MetricsURL: "http://127.0.0.1:" + strconv.Itoa(cfg.VMPort),
		LogsURL:    "http://127.0.0.1:" + strconv.Itoa(cfg.VLPort),
		HTTP:       &http.Client{},
	}
}

// Summary is an app's recent resource use, one entry per container.
type Summary struct {
	App      string           `json:"app"`
	Services []ServiceMetrics `json:"services"`
}

// ServiceMetrics is one container's use: Service is set for a service,
// Resource for a managed resource (such as PostgreSQL). CPUPercent is the
// average over the last 2 minutes, 100 being one CPU; it is left out when
// it is not known (the container just started, or restarted in that time).
// MemoryBytes is the latest sample; Restarts1h counts restarts over the last
// hour.
type ServiceMetrics struct {
	Service     string   `json:"service,omitempty"`
	Resource    string   `json:"resource,omitempty"`
	CPUPercent  *float64 `json:"cpu_percent,omitempty"`
	MemoryBytes int64    `json:"memory_bytes"`
	Restarts1h  int      `json:"restarts_1h"`
}

// Prometheus label names of the resource attributes (remote write turns
// "sheerglass.app" into "sheerglass_app").
func promLabel(attr string) string { return strings.ReplaceAll(attr, ".", "_") }

// AppRef is what selects an app's telemetry: what belongs to its id, never
// its name. Containers are its recorded container names (each recorded
// for one app on the box, and kept when the app is renamed or moved), Runs
// the ids of its runs in the window read. Running containers keep the sheerglass.org and
// sheerglass.app labels they were created with, so after a rename or a
// move those labels name the app's old organisation and name, which a new
// app may hold: they select nothing.
type AppRef struct {
	Containers []string
	Runs       []string
}

// empty reports whether ref selects nothing.
func (ref AppRef) empty() bool { return len(ref.Containers) == 0 && len(ref.Runs) == 0 }

// containerNameAttr is the container name a log line and a docker_stats
// metric carry (container_name in both stores).
const containerNameAttr = "container_name"

// LogsSelector is the LogsQL filter of ref's lines that lf keeps: lines of
// ref's containers (named with or without Docker's leading "/") or of its
// runs, and of lf's service or containers when set. Every value is a
// quoted LogsQL string. An empty ref selects nothing (Query.Logs then
// asks nothing).
func LogsSelector(ref AppRef, lf LogsFilter) string {
	q := strconv.Quote
	names := func(cs []string) string {
		var out []string
		for _, c := range cs {
			out = append(out, q("/"+c), q(c))
		}
		return q(containerNameAttr) + ":in(" + strings.Join(out, ",") + ")"
	}
	var alts []string
	if len(ref.Containers) > 0 || len(ref.Runs) == 0 {
		alts = append(alts, names(ref.Containers))
	}
	if len(ref.Runs) > 0 {
		var runs []string
		for _, r := range ref.Runs {
			runs = append(runs, q(r))
		}
		alts = append(alts, q(resolve.LabelRun)+":in("+strings.Join(runs, ",")+")")
	}
	parts := []string{"(" + strings.Join(alts, " or ") + ")"}
	if lf.Service != "" {
		parts = append(parts, q(resolve.LabelService)+":="+q(lf.Service))
	}
	if len(lf.Containers) > 0 {
		parts = append(parts, names(lf.Containers))
	}
	return strings.Join(parts, " ")
}

// MetricsSelector is the PromQL selector of ref's containers' series:
// container_name (docker_stats' container.name) matching one of their
// names, each escaped as a regular expression inside a quoted PromQL
// string, with an optional leading "/". Runs have no series of their own
// in the summary. An empty ref selects nothing (Query.Metrics and
// Query.Series then ask nothing).
func MetricsSelector(ref AppRef) string {
	alts := make([]string, len(ref.Containers))
	for i, c := range ref.Containers {
		alts[i] = regexp.QuoteMeta(c)
	}
	return "{" + containerNameAttr + "=~" + strconv.Quote("^/?(?:"+strings.Join(alts, "|")+")$") + "}"
}

// cpuWindow is what a CPU figure, the summary's and each of a graph's, is
// the average of: four of the collector's samples, so one that is late or
// missing leaves a figure.
const cpuWindow = 4 * collectEvery

// cpuExpr is the CPU use of sel's containers in percent of one CPU, summed
// by the labels by, from the counter of nanoseconds used: 1e9 a second is
// 100. It is not container_cpu_utilization, which is an average since the
// container started from v0.150.0 of the collector on.
//
// No figure is told where it would be wrong: of a container seen once in
// the window (VictoriaMetrics then says 0 in a graph), and of one that
// restarted in it (what it used between its last sample and the restart is
// lost). A container made again under its name is another series until the
// old one leaves the window: the higher of the two counts, not their sum.
func cpuExpr(by, sel string) string {
	c := fmt.Sprintf("container_cpu_usage_total%s[%ds]", sel, int(cpuWindow.Seconds()))
	return fmt.Sprintf("sum by (%s) (max by (%s, %s) (rate(%s) and (count_over_time(%s) > 1) and (resets(%s) == 0))) / 1e7",
		by, by, containerNameAttr, c, c, c)
}

// Metrics returns app's summary (the containers of ref) from
// VictoriaMetrics' query API.
func (q *Query) Metrics(ctx context.Context, app string, ref AppRef) (Summary, error) {
	if len(ref.Containers) == 0 {
		return Summary{App: app, Services: []ServiceMetrics{}}, nil
	}
	sel := MetricsSelector(ref)
	by := promLabel(resolve.LabelService) + ", " + promLabel(resolve.LabelResource)
	sum := "sum by (" + by + ") "
	byKey := map[[2]string]*ServiceMetrics{}
	for i, expr := range []string{
		cpuExpr(by, sel),
		// One figure per container: while sg-otel's series and the agent's
		// both lie in the lookback (the switch to the agent's), a container
		// is not counted twice.
		sum + "(max by (" + by + ", " + containerNameAttr + ") (container_memory_usage_total" + sel + "))",
		// Restarts within the hour, from the highest and the lowest value a
		// series had in it: a series that begins in the window (a new
		// container, or the agent's series at the switch from sg-otel's)
		// starts from its own first value, never from 0, so what the
		// container counted before is not taken for restarts.
		sum + "(max by (" + by + ", " + containerNameAttr + ") (max_over_time(container_restarts" + sel + "[1h]) - min_over_time(container_restarts" + sel + "[1h])))",
	} {
		samples, err := q.instant(ctx, expr)
		if err != nil {
			return Summary{}, err
		}
		for _, s := range samples {
			key := [2]string{s.Metric[promLabel(resolve.LabelService)], s.Metric[promLabel(resolve.LabelResource)]}
			m := byKey[key]
			if m == nil {
				m = &ServiceMetrics{Service: key[0], Resource: key[1]}
				byKey[key] = m
			}
			switch i {
			case 0:
				m.CPUPercent = &s.Value
			case 1:
				m.MemoryBytes = int64(s.Value)
			case 2:
				m.Restarts1h = int(math.Round(s.Value))
			}
		}
	}
	out := Summary{App: app, Services: []ServiceMetrics{}}
	for _, m := range byKey {
		out.Services = append(out.Services, *m)
	}
	slices.SortFunc(out.Services, func(a, b ServiceMetrics) int {
		return strings.Compare(a.Service+"\x00"+a.Resource, b.Service+"\x00"+b.Resource)
	})
	return out, nil
}

// Values is one series' points. A gap (no sample at that time) is NaN in
// memory and null in JSON, which encoding/json cannot write for NaN itself.
type Values []float64

// MarshalJSON writes NaN and infinities as null.
func (v Values) MarshalJSON() ([]byte, error) {
	b := make([]byte, 0, 8*len(v)+2)
	b = append(b, '[')
	for i, f := range v {
		if i > 0 {
			b = append(b, ',')
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			b = append(b, "null"...)
		} else {
			b = strconv.AppendFloat(b, f, 'g', -1, 64)
		}
	}
	return append(b, ']'), nil
}

// UnmarshalJSON reads null as a gap (NaN).
func (v *Values) UnmarshalJSON(data []byte) error {
	var raw []*float64
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	out := make(Values, len(raw))
	for i, p := range raw {
		if p == nil {
			out[i] = math.NaN()
		} else {
			out[i] = *p
		}
	}
	*v = out
	return nil
}

// Series is an app's CPU and memory over time for charts: one shared time
// axis (Unix seconds, Step apart) and one value per time per service (or
// managed resource), gaps null.
type Series struct {
	App    string            `json:"app"`
	Step   int64             `json:"step_seconds"`
	Times  []int64           `json:"times"`
	CPU    map[string]Values `json:"cpu_percent"`
	Memory map[string]Values `json:"memory_bytes"`
}

// Series returns app's CPU and memory over the last rng, step apart, from
// VictoriaMetrics' query_range, with the selectors of Metrics.
func (q *Query) Series(ctx context.Context, app string, ref AppRef, rng, step time.Duration) (Series, error) {
	if rng <= 0 || step < time.Second {
		return Series{}, errors.New("telemetry: series: range and step must be positive")
	}
	stepS := int64(step / time.Second)
	end := time.Now().Unix() / stepS * stepS
	start := end - int64(rng/time.Second)
	out := Series{App: app, Step: stepS, Times: []int64{}, CPU: map[string]Values{}, Memory: map[string]Values{}}
	for t := start; t <= end; t += stepS {
		out.Times = append(out.Times, t)
	}
	if len(ref.Containers) == 0 {
		return out, nil
	}
	sel := MetricsSelector(ref)
	by := promLabel(resolve.LabelService) + ", " + promLabel(resolve.LabelResource)
	sum := "sum by (" + by + ") "
	for i, expr := range []string{cpuExpr(by, sel), sum + "(max by (" + by + ", " + containerNameAttr + ") (container_memory_usage_total" + sel + "))"} {
		res, err := q.rangeQuery(ctx, expr, start, end, stepS)
		if err != nil {
			return Series{}, err
		}
		dst := out.CPU
		if i == 1 {
			dst = out.Memory
		}
		for _, r := range res {
			name := r.Metric[promLabel(resolve.LabelService)]
			if name == "" {
				name = r.Metric[promLabel(resolve.LabelResource)]
			}
			vals := make(Values, len(out.Times))
			for j := range vals {
				vals[j] = math.NaN()
			}
			for _, p := range r.Values {
				if p.T < start || p.T > end || (p.T-start)%stepS != 0 {
					continue
				}
				vals[(p.T-start)/stepS] = p.V
			}
			dst[name] = vals
		}
	}
	return out, nil
}

type point struct {
	T int64
	V float64
}

type rangeSeries struct {
	Metric map[string]string
	Values []point
}

// rangeQuery runs a PromQL range query; unparsable points are dropped.
func (q *Query) rangeQuery(ctx context.Context, expr string, start, end, step int64) ([]rangeSeries, error) {
	u := strings.TrimRight(q.MetricsURL, "/") + "/api/v1/query_range?" + url.Values{
		"query": {expr},
		"start": {strconv.FormatInt(start, 10)},
		"end":   {strconv.FormatInt(end, 10)},
		"step":  {strconv.FormatInt(step, 10)},
	}.Encode()
	resp, err := q.get(ctx, u, "metrics")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Values [][]any           `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("telemetry: metrics: decode: %w", err)
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("telemetry: metrics: query status %q", body.Status)
	}
	var out []rangeSeries
	for _, r := range body.Data.Result {
		rs := rangeSeries{Metric: r.Metric}
		for _, p := range r.Values {
			if len(p) != 2 {
				continue
			}
			ts, ok := p[0].(float64)
			str, _ := p[1].(string)
			v, err := strconv.ParseFloat(str, 64)
			if !ok || err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				continue
			}
			rs.Values = append(rs.Values, point{T: int64(math.Round(ts)), V: v})
		}
		out = append(out, rs)
	}
	return out, nil
}

type sample struct {
	Metric map[string]string
	Value  float64
}

// instant runs a PromQL instant query.
func (q *Query) instant(ctx context.Context, expr string) ([]sample, error) {
	u := strings.TrimRight(q.MetricsURL, "/") + "/api/v1/query?" + url.Values{"query": {expr}}.Encode()
	resp, err := q.get(ctx, u, "metrics")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  []any             `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("telemetry: metrics: decode: %w", err)
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("telemetry: metrics: query status %q", body.Status)
	}
	var out []sample
	for _, r := range body.Data.Result {
		if len(r.Value) != 2 {
			continue
		}
		s, _ := r.Value[1].(string)
		v, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		out = append(out, sample{Metric: r.Metric, Value: v})
	}
	return out, nil
}

// get sends a GET and returns a 200 response. Store error bodies are not
// passed on: only the status is.
func (q *Query) get(ctx context.Context, u, store string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("telemetry: %s: %w", store, err)
	}
	hc := q.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("telemetry: %s store unreachable: %w", store, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("telemetry: %s store answered %d", store, resp.StatusCode)
	}
	return resp, nil
}

// LogsFilter narrows a logs read of an app: Service keeps one service's
// lines, Containers the lines of those containers (a resource's, which
// carry no service label). The zero filter keeps all of them.
type LogsFilter struct {
	Service    string
	Containers []string
}

// Logs streams the logs of the app ref selects (those f keeps) from
// VictoriaLogs as text lines "<time> <service> <message>", oldest first,
// from since before until (a zero until is now); the read stops at until,
// which is excluded. (A follow's live lines come from the nodes, not the
// store.)
func (q *Query) Logs(ctx context.Context, ref AppRef, f LogsFilter, since time.Duration, until time.Time) (io.ReadCloser, error) {
	if since <= 0 {
		return nil, errors.New("telemetry: logs: since must be positive")
	}
	if ref.empty() {
		return io.NopCloser(strings.NewReader("")), nil
	}
	if until.IsZero() {
		until = time.Now()
	}
	until = until.UTC()
	window := "_time:[" + until.Add(-since).Format(time.RFC3339Nano) + ", " + until.Format(time.RFC3339Nano) + ")"
	u := strings.TrimRight(q.LogsURL, "/") + "/select/logsql/query?" + url.Values{
		"query": {LogsSelector(ref, f) + " " + window + " | sort by (_time)"},
	}.Encode()
	resp, err := q.get(ctx, u, "logs")
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		defer resp.Body.Close()
		pw.CloseWithError(formatLogs(resp.Body, pw))
	}()
	return pr, nil
}

// formatLogs turns VictoriaLogs' JSON lines into text lines. Lines that
// are not JSON objects are skipped.
func formatLogs(r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		str := func(k string) string { s, _ := e[k].(string); return s }
		who := str(resolve.LabelService)
		if who == "" {
			who = strings.TrimPrefix(str("container_name"), "/")
		}
		if who == "" {
			who = "-"
		}
		if _, err := fmt.Fprintf(w, "%s %s %s\n", str("_time"), who, strings.TrimRight(str("_msg"), "\n")); err != nil {
			return err
		}
	}
	return sc.Err()
}
