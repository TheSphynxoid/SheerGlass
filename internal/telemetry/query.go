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
	// HTTP must not time out a followed log stream; cancel through the
	// context instead.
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
// Resource for a managed resource (such as PostgreSQL). CPUPercent and
// MemoryBytes are the latest samples; Restarts1h counts restarts over the
// last hour.
type ServiceMetrics struct {
	Service     string  `json:"service,omitempty"`
	Resource    string  `json:"resource,omitempty"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryBytes int64   `json:"memory_bytes"`
	Restarts1h  int     `json:"restarts_1h"`
}

// Prometheus label names of the resource attributes (remote write turns
// "sheerglass.app" into "sheerglass_app").
func promLabel(attr string) string { return strings.ReplaceAll(attr, ".", "_") }

// Metrics returns app's summary from VictoriaMetrics' query API.
func (q *Query) Metrics(ctx context.Context, org, app string) (Summary, error) {
	sel := fmt.Sprintf(`{%s=%s,%s=%s}`, promLabel(resolve.LabelOrg), strconv.Quote(org), promLabel(resolve.LabelApp), strconv.Quote(app))
	by := fmt.Sprintf("sum by (%s, %s) ", promLabel(resolve.LabelService), promLabel(resolve.LabelResource))
	byKey := map[[2]string]*ServiceMetrics{}
	for i, expr := range []string{
		by + "(container_cpu_utilization" + sel + ")",
		by + "(container_memory_usage_total" + sel + ")",
		by + "(increase(container_restarts" + sel + "[1h]))",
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
				m.CPUPercent = s.Value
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
func (q *Query) Series(ctx context.Context, org, app string, rng, step time.Duration) (Series, error) {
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
	sel := fmt.Sprintf(`{%s=%s,%s=%s}`, promLabel(resolve.LabelOrg), strconv.Quote(org), promLabel(resolve.LabelApp), strconv.Quote(app))
	by := fmt.Sprintf("sum by (%s, %s) ", promLabel(resolve.LabelService), promLabel(resolve.LabelResource))
	for i, expr := range []string{by + "(container_cpu_utilization" + sel + ")", by + "(container_memory_usage_total" + sel + ")"} {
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

// logsQuery is the LogsQL filter for an app (and one service, if set).
func logsQuery(org, app string, lf LogsFilter) string {
	f := func(attr, v string) string { return strconv.Quote(attr) + ":=" + strconv.Quote(v) }
	parts := []string{f(resolve.LabelOrg, org), f(resolve.LabelApp, app)}
	if lf.Service != "" {
		parts = append(parts, f(resolve.LabelService, lf.Service))
	}
	if len(lf.Containers) > 0 {
		var names []string
		for _, c := range lf.Containers {
			names = append(names, strconv.Quote("/"+c), strconv.Quote(c))
		}
		parts = append(parts, strconv.Quote("container_name")+":in("+strings.Join(names, ",")+")")
	}
	return strings.Join(parts, " ")
}

// LogsFilter narrows a logs read of an app: Service keeps one service's
// lines, Containers the lines of those containers (a resource's, which
// carry no service label). The zero filter keeps all of them.
type LogsFilter struct {
	Service    string
	Containers []string
}

// seconds formats d for LogsQL (whole seconds, at least 1).
func seconds(d time.Duration) string {
	return strconv.FormatInt(max(int64(d/time.Second), 1), 10) + "s"
}

// Logs streams app's logs (those f keeps) from
// VictoriaLogs as text lines "<time> <service> <message>", oldest first,
// from since before until (a zero until is now); the read stops at until,
// which is excluded. With follow it keeps streaming new lines
// (VictoriaLogs' tail, which ignores until) until the reader is closed or
// ctx ends.
func (q *Query) Logs(ctx context.Context, org, app string, f LogsFilter, since time.Duration, until time.Time, follow bool) (io.ReadCloser, error) {
	if since <= 0 {
		return nil, errors.New("telemetry: logs: since must be positive")
	}
	base := strings.TrimRight(q.LogsURL, "/")
	var u string
	if follow {
		u = base + "/select/logsql/tail?" + url.Values{
			"query": {logsQuery(org, app, f)}, "start_offset": {seconds(since)},
		}.Encode()
	} else {
		if until.IsZero() {
			until = time.Now()
		}
		until = until.UTC()
		window := "_time:[" + until.Add(-since).Format(time.RFC3339Nano) + ", " + until.Format(time.RFC3339Nano) + ")"
		u = base + "/select/logsql/query?" + url.Values{
			"query": {logsQuery(org, app, f) + " " + window + " | sort by (_time)"},
		}.Encode()
	}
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
