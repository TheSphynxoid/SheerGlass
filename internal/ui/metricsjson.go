package ui

import (
	"math"
	"sort"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// UPlotData is what a metrics.json route answers: the chart's columns in
// the shape uPlot takes, [times, series...], and a label and a kind for
// each series (not for the times). Kinds are "cpu" (percent) and "memory"
// (bytes); app.js puts each kind on its own axis. Gaps are JSON null.
// Every metrics.json route of the UI answers this, built by uplotData.
type UPlotData struct {
	Data   []any    `json:"data"`
	Labels []string `json:"labels"`
	Kinds  []string `json:"kinds"`
}

// uplotData is series s as chart data: the shared time axis, then each
// service's CPU, then each one's memory, sorted by name. A column shorter
// than the time axis is padded with gaps and a longer one cut, so every
// column has one point per time.
func uplotData(s api.Series) UPlotData {
	times := s.Times
	if times == nil {
		times = []int64{}
	}
	d := UPlotData{Data: []any{times}, Labels: []string{}, Kinds: []string{}}
	add := func(m map[string]telemetry.Values, kind, label string) {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			col := make(telemetry.Values, len(times))
			for i := range col {
				col[i] = math.NaN()
				if i < len(m[n]) {
					col[i] = m[n][i]
				}
			}
			d.Data = append(d.Data, col)
			d.Labels = append(d.Labels, n+" "+label)
			d.Kinds = append(d.Kinds, kind)
		}
	}
	add(s.CPU, "cpu", "CPU %")
	add(s.Memory, "memory", "memory")
	return d
}
