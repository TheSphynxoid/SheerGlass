package api

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// checkTailnetKey refuses a save that changes the control server a stored
// tailnet.auth_key would be sent to (tailnet.control_url, compared as
// settings.TailnetControlServer does) without giving a new key: whoever
// can change the settings but does not hold the key could otherwise have
// the box's tailnet node send it to a server of their own. cur is the
// snapshot the save replaces, proposed the one it makes. The refusal names
// the server the key was made for (a host and a port, which a URL of the
// setting may hold alone: no user, query or fragment).
//
// Once the box's device has joined a server, a change of server resets the
// pair (a new state, a new device): it is refused unless a key is given
// with it, or one was saved since the device last joined (tailnetJoin), so
// that the new device has a key it was not yet sent.
func (s *Service) checkTailnetKey(ctx context.Context, values map[string]json.RawMessage, cur, proposed *settings.Snapshot) error {
	old := checkTailnetKey(values, cur, proposed)
	if _, given := values["tailnet.auth_key"]; given {
		return old
	}
	if _, ok := values["tailnet.control_url"]; !ok || ingress.TailnetServer(cur.Tailnet.ControlURL) == ingress.TailnetServer(proposed.Tailnet.ControlURL) {
		return old
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return err
	}
	j, err := s.tailnetJoinOf(ctx, ingID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if j.Server == "" && j.JoinedAt == 0 || j.keyAt > j.JoinedAt && j.JoinedAt > 0 {
		return old // nothing joined yet, or a key saved since the join
	}
	return serviceErr(KindInvalid, "tailnet.control_url: a new control server starts the box's tailnet device anew, which needs a key it was not sent yet: "+
		"give a new tailnet.auth_key with it (or save one first: a key saved since the device last joined is used)")
}

func checkTailnetKey(values map[string]json.RawMessage, cur, proposed *settings.Snapshot) error {
	if _, given := values["tailnet.auth_key"]; given || !cur.Tailnet.AuthKeySet {
		return nil
	}
	if _, ok := values["tailnet.control_url"]; !ok {
		return nil
	}
	if settings.TailnetControlServer(cur.Tailnet.ControlURL) == settings.TailnetControlServer(proposed.Tailnet.ControlURL) {
		return nil
	}
	return serviceErr(KindInvalid, "tailnet.control_url: the stored key was made for %s; give a new tailnet.auth_key with it",
		settings.TailnetControlHost(cur.Tailnet.ControlURL))
}

// tailnetKeyHost is where a save of values would send the tailnet's key, as
// a hold shows it (the control server's host and port), "" when the save
// names neither the key nor the server. cur is the box's snapshot now.
func tailnetKeyHost(values map[string]json.RawMessage, cur *settings.Snapshot) string {
	_, key := values["tailnet.auth_key"]
	raw, url := values["tailnet.control_url"]
	if !key && !url {
		return ""
	}
	to := ""
	if cur != nil {
		to = cur.Tailnet.ControlURL
	}
	if url {
		to = ""
		if string(raw) != "null" && json.Unmarshal(raw, &to) != nil {
			return ""
		}
	}
	return settings.TailnetControlHost(to)
}
