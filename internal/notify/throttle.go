package notify

import "time"

// State is the throttle's memory of one dedup key: whether its incident is
// open, at which severity, and when a message of it was last sent.
type State struct {
	Open       bool
	Severity   Severity
	LastSentAt time.Time
}

// Decide says whether event e is sent, given the state st of its key (found
// is false when the key has none), and returns the key's next state. It is
// pure: now is the caller's clock.
//
// Raisers raise a condition on every check while it stays open, and its
// recovery when it closes; Decide alone decides what is sent:
//
//   - An incident (service, backup, node, disk, certificate, token and
//     upgrade kinds) is sent the first time its key opens, unless the key
//     closed (recovered) less than 15 minutes after its last message: that
//     flap is held, the key stays closed, and a later raise sends it once
//     the 15 minutes have passed.
//   - An open key that was sent sends nothing more, except the daily repeat
//     of backup.failed, backup.missed, disk.low and cert.expiring, and the
//     weekly one of security.affected (Window).
//   - A happening (deploy, job, cleanup and channel kinds) is not an
//     incident: it is sent unless its key was sent within its window (15
//     minutes; a day for cleanup.failed), and never opens the key.
//   - A recovery is sent only if the key is open (its alert was sent), and
//     closes it: one recovery per sent incident. The router calls Decide
//     once per key of e.ClearsKeys() (st being that key's state), sends the
//     recovery once if any key was open, closes them all, and sets e.Clears
//     to the highest severity among the open ones.
func Decide(st State, found bool, e Event, now time.Time) (send bool, next State) {
	k := e.Kind
	sent := st.LastSentAt
	if sent.After(now) {
		// Sent "later than now": by a clock that was ahead and was put
		// right. Long ago, as far as now can tell: no window holds it.
		sent = time.Time{}
	}
	switch {
	case k.IsRecovery():
		if !found || !st.Open {
			return false, st
		}
		st.Open = false
		return true, st
	case !k.Incident():
		if found && !sent.IsZero() && now.Sub(sent) < k.Window() {
			return false, st
		}
		return true, State{Severity: e.severity(), LastSentAt: now}
	case found && st.Open:
		// Sent already: only the daily kinds repeat while they hold.
		if w := k.Window(); w > 0 && (sent.IsZero() || now.Sub(sent) >= w) {
			return true, State{Open: true, Severity: e.severity(), LastSentAt: now}
		}
		return false, st
	case found && !sent.IsZero() && now.Sub(sent) < window15:
		// A flap: re-opened within 15 minutes of the last message. Held,
		// and closed, so a later raise sends it once the window has passed.
		return false, st
	default:
		return true, State{Open: true, Severity: e.severity(), LastSentAt: now}
	}
}
