package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// UpgradeRecord is the body of POST /v1/upgrades: one step of a
// `sheerglass upgrade` on a box, recorded in the audit log as
// upgrade.<event>. Server and Agent say what happened to each part.
type UpgradeRecord struct {
	Event  string `json:"event"` // started, completed, failed, rolled_back
	Node   string `json:"node,omitempty"`
	From   string `json:"from,omitempty"` // versions
	To     string `json:"to,omitempty"`
	Server string `json:"server,omitempty"` // upgrading, upgraded, unchanged, rolled_back, rollback_failed, not_attempted
	Agent  string `json:"agent,omitempty"`
	Backup string `json:"backup,omitempty"` // the backup directory on the box
	Error  string `json:"error,omitempty"`
	// RecordedLate: no server took the record when it happened (a full
	// disk, say), and a later upgrade or rollback sends it; HappenedAt is
	// when it happened. A server before v0.20.0 refuses both, and is sent
	// the note in Error instead.
	RecordedLate bool      `json:"recorded_late,omitempty"`
	HappenedAt   time.Time `json:"happened_at,omitzero"`
}

var (
	upgradeEvents = []string{"started", "completed", "failed", "rolled_back"}
	upgradeParts  = []string{"", "upgrading", "upgraded", "unchanged", "rolled_back", "rollback_failed", "not_attempted"}
)

// maxUpgradeError caps a recorded upgrade error; longer ones are cut.
const maxUpgradeError = 4000

// RecordUpgrade writes rec to the audit log as upgrade.<event>, with the
// node as its target. A completed upgrade recorded in the default
// organisation wakes the prefix rename (rename.go).
func (s *Service) RecordUpgrade(ctx context.Context, a Actor, rec UpgradeRecord) error {
	data, err := upgradeData(&rec)
	if err != nil {
		return err
	}
	target := rec.Node
	if target == "" {
		target = "sheerglass"
	}
	_, err = s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "upgrade." + rec.Event, Target: target, Data: data})
	if err == nil && rec.Event == "completed" && a.Org == s.settings.DefaultOrg() {
		// The prefix rename waits for this record (renameGate).
		s.wakeRenames()
	}
	return err
}

// upgradeData checks rec and returns its audit data; the error is cleaned
// of control characters and cut at maxUpgradeError.
func upgradeData(rec *UpgradeRecord) (map[string]any, error) {
	if !slices.Contains(upgradeEvents, rec.Event) {
		return nil, serviceErr(KindInvalid, "event must be one of %s", strings.Join(upgradeEvents, ", "))
	}
	if !slices.Contains(upgradeParts, rec.Server) || !slices.Contains(upgradeParts, rec.Agent) {
		return nil, serviceErr(KindInvalid, "server and agent must be one of %s", strings.Join(upgradeParts[1:], ", "))
	}
	for name, v := range map[string]string{"node": rec.Node, "from": rec.From, "to": rec.To, "backup": rec.Backup} {
		if len(v) > 256 || strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
			return nil, serviceErr(KindInvalid, "%s must be at most 256 printable characters", name)
		}
	}
	rec.Error = strings.Map(func(r rune) rune {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(rec.Error, "�"))
	if r := []rune(rec.Error); len(r) > maxUpgradeError {
		rec.Error = string(r[:maxUpgradeError]) + "…"
	}
	data := map[string]any{}
	for k, v := range map[string]string{"node": rec.Node, "from": rec.From, "to": rec.To, "server": rec.Server,
		"agent": rec.Agent, "backup": rec.Backup, "error": rec.Error} {
		if v != "" {
			data[k] = v
		}
	}
	if rec.RecordedLate {
		data["recorded_late"] = true
	}
	if !rec.HappenedAt.IsZero() {
		data["happened_at"] = rec.HappenedAt.UTC().Format(time.RFC3339)
	}
	return data, nil
}

func (s *Server) handleRecordUpgrade(w http.ResponseWriter, r *http.Request, p principal) {
	var rec UpgradeRecord
	if !readJSON(w, r, &rec) {
		return
	}
	if err := s.RecordUpgrade(r.Context(), p.as(r.Context()), rec); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// RecordUpgrade records one step of an upgrade in the audit log.
func (c *Client) RecordUpgrade(ctx context.Context, rec UpgradeRecord) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/upgrades", c.Token, rec, nil)
	return err
}
