package ui

import (
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Backups page: the control plane's own state backup, then every
// backup job. Run and check are the app page's actions (backupRequest), with
// the app in the form instead of the path.
//
// The control plane's own backup is not a job a node holds, so RunBackup
// and CheckBackup cannot target it (they answer 404): its row shows its
// state and schedule and has no buttons. Status carries no per-job target
// list, so the page shows no targets column; the estimated monthly cost is
// BackupStatus.EstMonthlyCost, shown when a target is priced.

// backupsRows is the self row and the job rows of st. The self backup is
// on-box only while the status warns that the state is not backed up
// off-box, and protected off-box when it does not; its status line is the
// detail either way.
func backupsRows(st api.Status, schedule string) (pages.SelfBackupRow, []pages.BackupRow) {
	self := pages.SelfBackupRow{Line: st.SelfBackup, Schedule: schedule, Target: st.SelfBackupTarget}
	self.Kind, self.Word = selfBadge(st.SelfBackupState)
	rows := make([]pages.BackupRow, 0, len(st.Backups))
	for _, b := range st.Backups {
		rows = append(rows, backupRow(b))
	}
	return self, rows
}

// selfBadge is the badge of selfStatus.
func selfBadge(state string) (components.BadgeKind, string) { return selfStatus(state).Badge() }

// selfStatus is the control plane's own backup state in words: failure,
// staleness and a run that never happened are each named, never folded into
// "on-box only" (which is only the state with no off-box target).
func selfStatus(state string) components.Status {
	switch state {
	case backup.SelfProtected:
		return components.StatusProtected
	case backup.SelfFailed:
		return components.StatusFailed
	case backup.SelfStale:
		return components.StatusStale
	case backup.SelfNever:
		return components.StatusNeverRun
	case backup.SelfNone:
		return components.StatusOnBoxOnly
	}
	return components.StatusUnknown
}

// backupSchedule is the backup.schedule setting's value, "" when it cannot
// be read (the row then says the setting, not the value).
func (o orgReader) backupSchedule(r *http.Request) string {
	v, err := o.setting(r.Context(), "backup.schedule")
	if err != nil {
		return ""
	}
	var s string
	raw := v.Value
	if len(raw) == 0 || string(raw) == "null" {
		raw = v.Default
	}
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// backupsProps reads the page.
func (u *UI) backupsProps(r *http.Request, q *request) (pages.BackupsProps, error) {
	st, err := u.svc.Status(r.Context(), q.actor)
	if err != nil {
		return pages.BackupsProps{}, err
	}
	p := pages.BackupsProps{Layout: u.shell(r, q, "Backups", "backups"), CSRF: q.csrf()}
	schedule := ""
	o, ok := u.orgReads(q.actor)
	if ok {
		schedule = o.backupSchedule(r)
	}
	p.Self, p.Rows = backupsRows(st, schedule)
	p.HideSelf = !ok
	// A target's password is the organisation's secret: offered to whoever
	// holds secrets.write on the organisation, with the targets' password
	// names to pick from.
	if q.actor.HoldsAll(authz.SetOf(authz.SecretsWrite)) {
		p.CanSetSecret = true
		if ok {
			p.SecretNames = o.backupPasswordNames(r)
		}
	}
	return p, nil
}

// backupPasswordNames are the password secret names the backup targets
// name, sorted, none repeated; none when the setting cannot be read.
func (o orgReader) backupPasswordNames(r *http.Request) []string {
	v, err := o.setting(r.Context(), "backup.targets")
	if err != nil {
		return nil
	}
	raw := v.Value
	if len(raw) == 0 || string(raw) == "null" {
		raw = v.Default
	}
	var ts []struct {
		PasswordSecret string `json:"password_secret"`
	}
	if json.Unmarshal(raw, &ts) != nil {
		return nil
	}
	var out []string
	for _, t := range ts {
		if t.PasswordSecret != "" && !slices.Contains(out, t.PasswordSecret) {
			out = append(out, t.PasswordSecret)
		}
	}
	slices.Sort(out)
	return out
}

// selfTargetPassword is the password secret of the backup target
// backup.self_target names, as backup.SelfTargetConf reads it (an off-box
// target); "" when none does or the settings cannot be read.
func (o orgReader) selfTargetPassword(r *http.Request) string {
	var conf config.BackupConf
	for key, into := range map[string]any{"backup.self_target": &conf.SelfTarget, "backup.targets": &conf.Targets} {
		v, err := o.setting(r.Context(), key)
		if err != nil {
			return ""
		}
		raw := v.Value
		if len(raw) == 0 || string(raw) == "null" {
			raw = v.Default
		}
		if len(raw) > 0 && string(raw) != "null" && json.Unmarshal(raw, into) != nil {
			return ""
		}
	}
	t, ok := backup.SelfTargetConf(conf)
	if !ok {
		return ""
	}
	return t.PasswordSecret
}

// backupsSetSecret stores or rotates one of the organisation's own backup
// passwords (form: name, value). The value is write-only: no answer, log or
// audit entry carries it, and the form is never filled back in. The answer
// is the page with its note or refusal.
func (u *UI) backupsSetSecret(w http.ResponseWriter, r *http.Request, q *request) {
	name := formValue(r, "name")
	notice, err := u.svc.SetBackupSecret(r.Context(), u.actor(q), name, r.PostFormValue("value"))
	n := pages.Notice{Section: secBackups, Message: "Set the backup password " + name + "." + after(notice)}
	code := http.StatusOK
	if err != nil {
		n = appNotice(secBackups, err)
		if code, _ = api.ErrorStatus(err); code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
	}
	p, perr := u.backupsProps(r, q)
	if perr != nil {
		internalError(w, perr)
		return
	}
	p.Notice = &n
	render(w, r, code, pages.Backups(p))
}

// after is notice as what follows an answer's own sentence.
func after(notice string) string {
	if notice == "" {
		return ""
	}
	return " " + notice
}

// backupsPage lists the self backup and every job.
func (u *UI) backupsPage(w http.ResponseWriter, r *http.Request, q *request) {
	p, err := u.backupsProps(r, q)
	if err != nil {
		internalError(w, err)
		return
	}
	render(w, r, http.StatusOK, pages.Backups(p))
}

// backupsRun queues a backup of the job the form names.
func (u *UI) backupsRun(w http.ResponseWriter, r *http.Request, q *request) {
	req := backupRequest(r, formValue(r, "app"), false)
	out, err := u.svc.RunBackup(r.Context(), u.actor(q), req)
	u.backupsAnswer(w, r, q, backupNote("Backup", req, out), err)
}

// backupsCheck queues a check (a full one with the full box) of the job.
func (u *UI) backupsCheck(w http.ResponseWriter, r *http.Request, q *request) {
	req := backupRequest(r, formValue(r, "app"), true)
	out, err := u.svc.CheckBackup(r.Context(), u.actor(q), req)
	u.backupsAnswer(w, r, q, backupNote("Check", req, out), err)
}

// backupsAnswer ends an action of the Backups page as the app page's
// actions end: htmx gets the section back (a refusal goes to its notice), a
// plain post is redirected (a refusal is the page with its banner).
func (u *UI) backupsAnswer(w http.ResponseWriter, r *http.Request, q *request, note string, err error) {
	if err == nil && !isHTMX(r) {
		http.Redirect(w, r, "/backups", http.StatusSeeOther)
		return
	}
	n := pages.Notice{Section: secBackups, Message: note}
	code := http.StatusOK
	if err != nil {
		n = appNotice(secBackups, err)
		if code, _ = api.ErrorStatus(err); code == http.StatusInternalServerError {
			log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
		}
	}
	p, perr := u.backupsProps(r, q)
	switch {
	case perr != nil && !isHTMX(r):
		internalError(w, perr)
	case !isHTMX(r):
		p.Notice = &n
		render(w, r, code, pages.Backups(p))
	case err != nil:
		w.Header().Set("HX-Retarget", "#backups-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
	case perr != nil:
		log.Printf("sheerglassd: ui: %s %s: reading the page after the action: %v", r.Method, routeOf(r), perr)
		w.Header().Set("HX-Retarget", "#backups-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, http.StatusOK, pages.NoticeLine(pages.Notice{Section: secBackups, Message: note + " Reload the page to see it."}))
	default:
		p.Notice = &n
		render(w, r, http.StatusOK, pages.BackupsTable(p))
	}
}
