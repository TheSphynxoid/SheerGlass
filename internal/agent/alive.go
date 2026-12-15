package agent

import (
	"context"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

const (
	// aliveEvery is the wait before each sign of life during an apply, the
	// first included: with the poll it makes (30 s on the server) well
	// under the 3 minutes after which a silent node is down.
	aliveEvery = time.Minute
	// aliveCall bounds one such poll: the server notes the node as it
	// arrives, so a longer wait for its answer gains nothing.
	aliveCall = 45 * time.Second
	// aliveFor is how long an apply may show the node alive. A longer one
	// is taken for a wedged engine: the node falls silent, and the server
	// says so.
	aliveFor = 2 * time.Hour
)

// showAlive shows the server that the node is alive while Run's loop does
// not poll (an apply: pulling a large image takes minutes), until the
// returned stop is called; stop returns once nothing of it runs.
//
// It long-polls for an assignment newer than any there can be, so none is
// ever answered, which every server takes and notes as a poll of the node;
// the poll says that the node is applying, so it is asked for no upgrade.
// It reads nothing from the answer: what else the server asks for, the
// loop's next poll is told again, and a report follows every apply. It
// touches no state of the agent and does not take a.mu.
func (a *Agent) showAlive(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); a.keepAlive(ctx) }()
	return func() { cancel(); <-done }
}

// keepAlive is showAlive's loop: it returns once ctx ends, or after
// aliveFor.
func (a *Agent) keepAlive(ctx context.Context) {
	clk := a.aliveClock
	if clk == nil {
		clk = clock.Real
	}
	end := clk.Now().Add(aliveFor)
	for clk.Sleep(ctx, aliveEvery) == nil && clk.Now().Before(end) {
		pctx, cancel := context.WithTimeout(ctx, aliveCall)
		_ = a.Client.PollApplying(pctx, a.NodeID, a.Version)
		cancel()
	}
}
