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
//   - An incident (service, backup, node, disk, certificate, token, channel
//     and upgrade kinds) is sent unless its key is open and was sent less
//     than its kind's Window ago. A send opens the key. A closed key (its
//     incident recovered) whose last message is under 15 minutes old is
//     held too, so a flapping condition does not storm: the raiser's next
//     recheck sends it once the 15 minutes have passed.
//   - A deploy or job kind is not an incident: it is sent unless its key
//     was sent less than 15 minutes ago, open or not, and never opens it.
//   - A recovery is sent only if the key is open, and closes it. The router
//     calls Decide once per key of e.ClearsKeys() (st being that key's
//     state), sends the recovery once if any key was open, closes them all,
//     and sets e.Clears to the highest severity among the open ones.
//
// Decide only throttles. Raising on a transition (a watcher raises a
// problem when it opens and a recovery when it closes, re-raising only the
// daily kinds while they hold) is the raiser's part: Decide never sends
// what nobody raised.
func Decide(st State, found bool, e Event, now time.Time) (send bool, next State) {
	k := e.Kind
	switch {
	case k.IsRecovery():
		if !found || !st.Open {
			return false, st
		}
		st.Open = false
		return true, st
	case !k.Incident():
		if found && !st.LastSentAt.IsZero() && now.Sub(st.LastSentAt) < k.windowOr15() {
			return false, st
		}
		return true, State{Severity: e.severity(), LastSentAt: now}
	default:
		if found && st.Open && now.Sub(st.LastSentAt) < k.windowOr15() {
			return false, st
		}
		// Flapping: a key that re-opens after a recovery within 15 minutes
		// of its last message is held, and stays closed. The raiser's next
		// recheck sends it if the condition still holds once the window
		// ends.
		if found && !st.Open && !st.LastSentAt.IsZero() && now.Sub(st.LastSentAt) < window15 {
			return false, st
		}
		return true, State{Open: true, Severity: e.severity(), LastSentAt: now}
	}
}

// windowOr15 is the kind's window, 15 minutes for an unknown kind.
func (k Kind) windowOr15() time.Duration {
	if w := k.Window(); w > 0 {
		return w
	}
	return window15
}
