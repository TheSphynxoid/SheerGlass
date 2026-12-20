package api

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// The authenticator codes of an account that come from new places (not a
// place it signed in from before) are checked one at a time, in the order
// they came, for each account and listener (strangerQueues.turn), each after
// the account's short wait. They are bounded and shared fairly between
// where they come from, a source network (slowAddr: an IPv6 /48):
//   - a source has at most one code waiting; another from it meanwhile is
//     refused at once, unevaluated (errCodesBusy);
//   - at most strangerSourcesMax sources have one waiting; a code from
//     another is refused the same way;
//   - once codeSlowAfter wrong codes came from new places within
//     codeSlowWindow, a source's next code waits strangerDelayMax from its
//     last one before it queues, and each code, from whichever source,
//     is checked strangerSpacing after the account's last one.
//
// So strangers who hold the password get, together, at most
// strangerSourcesMax codes a minute once they are slowed, however many
// networks they rotate through, while a code from a new network waits at
// most for the few queued ahead of it, strangerSpacing each: the owner,
// from a new place, gets an answer well before a tunnel's timeout, unless
// strangers keep every place in the queue taken, when it is refused. From
// a known place the owner does not queue.

// strangerSourcesMax is the most source networks with a code waiting, for
// one account on one listener.
const strangerSourcesMax = 4

// strangerSpacing is how long apart an account's codes from new places on
// one listener are checked once it is slowed: strangerSourcesMax a minute.
const strangerSpacing = strangerDelayMax / strangerSourcesMax

// errCodesBusy refuses a code from a new place, unevaluated: its source
// has one waiting already, or strangerSourcesMax sources have.
var errCodesBusy = errors.New("codes busy")

// strangerQueues are the queues of codes from new places, by account and
// listener.
type strangerQueues struct {
	mu sync.Mutex
	m  map[string]*strangerQueue
}

type strangerQueue struct {
	waiting map[string]bool      // sources with a code waiting or being checked
	last    map[string]time.Time // when each source's last code was checked
	checked time.Time            // when the account's last code was checked
	turns   []chan struct{}      // codes waiting for the turn, in order; the first has it
}

// queue is key's queue, made when needed; the caller holds q.mu.
func (q *strangerQueues) queue(key string) *strangerQueue {
	if q.m == nil {
		q.m = map[string]*strangerQueue{}
	}
	sq := q.m[key]
	if sq == nil {
		sq = &strangerQueue{waiting: map[string]bool{}, last: map[string]time.Time{}}
		q.m[key] = sq
	}
	return sq
}

// tidy forgets key's queue once nothing waits and no source's last code
// counts any more; the caller holds q.mu.
func (q *strangerQueues) tidy(key string, now time.Time) {
	sq := q.m[key]
	if sq == nil {
		return
	}
	for src, at := range sq.last {
		if now.Sub(at) >= strangerDelayMax {
			delete(sq.last, src)
		}
	}
	if len(sq.waiting) == 0 && len(sq.turns) == 0 && len(sq.last) == 0 && now.Sub(sq.checked) >= strangerSpacing {
		delete(q.m, key)
	}
}

// admit lets a code from source into key's queue at now, or refuses it
// (errCodesBusy). It returns when source's last code was checked (zero:
// none lately) and leave, which takes the code out again, recording that
// it was checked at checked (zero: it was not).
func (q *strangerQueues) admit(key, source string, now time.Time) (last time.Time, leave func(checked time.Time), err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.tidy(key, now)
	sq := q.queue(key)
	if sq.waiting[source] || len(sq.waiting) >= strangerSourcesMax {
		q.tidy(key, now)
		return time.Time{}, nil, errCodesBusy
	}
	sq.waiting[source] = true
	return sq.last[source], func(checked time.Time) {
		q.mu.Lock()
		defer q.mu.Unlock()
		delete(sq.waiting, source)
		if !checked.IsZero() {
			sq.last[source] = checked
			sq.checked = checked
		}
		q.tidy(key, checked)
	}, nil
}

// lastChecked is when key's last code was checked (zero: none lately).
func (q *strangerQueues) lastChecked(key string) time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	if sq := q.m[key]; sq != nil {
		return sq.checked
	}
	return time.Time{}
}

// turn waits for key's turn, in the order the codes asked for it, or until
// ctx ends; release passes it on.
func (q *strangerQueues) turn(ctx context.Context, key string) (release func(), err error) {
	q.mu.Lock()
	sq := q.queue(key)
	ch := make(chan struct{})
	sq.turns = append(sq.turns, ch)
	if len(sq.turns) == 1 {
		close(ch)
	}
	q.mu.Unlock()
	out := func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		i := slices.Index(sq.turns, ch)
		if i < 0 {
			return
		}
		sq.turns = slices.Delete(sq.turns, i, i+1)
		if i == 0 && len(sq.turns) > 0 {
			close(sq.turns[0])
		}
	}
	select {
	case <-ch:
		return out, nil
	case <-ctx.Done():
		out()
		return nil, ctx.Err()
	}
}

// listenerOf is the listener ctx's request came in on: "public" or
// "private".
func listenerOf(ctx context.Context) string {
	if IsPublic(ctx) {
		return "public"
	}
	return "private"
}

// placeOf is the place from (an address as limitAddr gives it) as an
// account's places are kept: with its listener, so that a place on one is
// never known on the other.
func placeOf(ctx context.Context, from string) string {
	return listenerOf(ctx) + ":" + from
}
