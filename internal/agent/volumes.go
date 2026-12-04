package agent

import (
	"context"
	"errors"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
)

// volumeUsage returns the use of the current assignment's volumes. It
// measures them again when the assignment changed or VolumeInterval has
// passed since the last measurement; otherwise it returns the last values.
// One measurement takes at most VolumeTimeout. A volume outside
// <DataRoot>/volumes is never measured or reported; one that cannot be
// measured (or is not reached in time) keeps its last value, if any.
func (a *Agent) volumeUsage(ctx context.Context) []api.VolumeUsage {
	if a.current == nil {
		return nil
	}
	if a.measuredGen == a.current.Generation && !a.measuredAt.IsZero() && time.Since(a.measuredAt) < a.VolumeInterval {
		return a.volumes
	}
	if a.VolumeTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.VolumeTimeout)
		defer cancel()
	}
	last := map[string]api.VolumeUsage{}
	for _, v := range a.volumes {
		last[v.Name] = v
	}
	out := []api.VolumeUsage{}
	timedOut := false
	for _, v := range a.current.Volumes {
		dir, err := volume.Dir(a.DataRoot, v)
		if err != nil {
			a.logf("sheerglass-agent: not measuring %v", err)
			continue
		}
		used, err := volume.Usage(ctx, dir)
		if err != nil {
			switch {
			case !errors.Is(err, context.DeadlineExceeded):
				a.logf("sheerglass-agent: %v", err)
			case !timedOut:
				timedOut = true
				a.logf("sheerglass-agent: measuring volumes took over %s; keeping the last values", a.VolumeTimeout)
			}
			if prev, ok := last[v.Name]; ok {
				out = append(out, api.VolumeUsage{Name: v.Name, UsedBytes: prev.UsedBytes, CapBytes: v.CapBytes})
			}
			continue
		}
		out = append(out, api.VolumeUsage{Name: v.Name, UsedBytes: used, CapBytes: v.CapBytes})
	}
	a.volumes, a.measuredAt, a.measuredGen = out, time.Now(), a.current.Generation
	return out
}
