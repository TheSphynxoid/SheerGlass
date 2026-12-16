package api

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An organisation's notification rules. A rule stores app ids and channel
// ids, never names, so a rename keeps it; its view maps them to names.
//
// A rule limited to apps may be changed by whoever holds notify.manage on
// every one of them (an app-scoped admin); a rule on every app needs
// notify.manage on the organisation. A reader sees a rule on every app,
// and a rule limited to apps they all reach; a rule naming an app outside
// their reach is left out, as if it did not exist.

// ruleRoles are the roles a rule may send to: the built-in ones.
var ruleRoles = []string{string(RoleOwner), string(RoleAdmin), string(RoleDeployer), string(RoleViewer)}

// errRuleOnEveryApp refuses a rule on every app to a principal without
// notify.manage on the organisation.
var errRuleOnEveryApp = serviceErr(KindForbidden, "forbidden: a rule on every app needs notify.manage on the organisation")

// ruleNames maps the ids sc reaches to names: its apps, and the
// organisation's channels.
type ruleNames struct {
	all      bool              // sc reaches every app
	apps     map[string]string // app id -> name
	appIDs   map[string]string // app name -> id
	channels map[string]string // channel id -> name
	chanIDs  map[string]string // channel name -> id
}

func loadRuleNames(ctx context.Context, sc *store.Scoped) (ruleNames, error) {
	n := ruleNames{all: sc.AppSet().All, apps: map[string]string{}, appIDs: map[string]string{},
		channels: map[string]string{}, chanIDs: map[string]string{}}
	apps, err := sc.Apps(ctx)
	if err != nil {
		return n, err
	}
	for _, a := range apps {
		n.apps[a.ID], n.appIDs[a.Name] = a.Name, a.ID
	}
	cs, err := sc.NotifyChannels(ctx, false)
	if err != nil {
		return n, err
	}
	for _, c := range cs {
		n.channels[c.ID], n.chanIDs[c.Name] = c.Name, c.ID
	}
	return n, nil
}

// visible reports whether a principal of these names sees r: a rule on
// every app, or one whose apps it all reaches (every one, for an
// all-apps handle).
func (n ruleNames) visible(r store.NotifyRule) bool {
	if n.all {
		return true
	}
	for _, id := range r.Apps {
		if _, ok := n.apps[id]; !ok {
			return false
		}
	}
	return true
}

// changeable reports whether a principal of these names may change r
// (seeing it): limited to apps, or any rule with the organisation.
func (n ruleNames) changeable(r store.NotifyRule) bool {
	return n.all || len(r.Apps) > 0 && n.visible(r)
}

// auditRule writes the audit entries of a change to the rule called name,
// of apps (names); left are the apps a narrowed rule no longer names.
// Through an all-apps handle it is one entry, the organisation's, with
// data as given. Through an app-scoped handle it is one entry per app,
// under that app, whose data names that app alone: a reader of one app
// never learns the rule's other apps from its log. An app the rule left
// gets a notify.rule_remove entry saying so, not the change's action.
func (s *Service) auditRule(ctx context.Context, tx *store.Scoped, a Actor, n ruleNames, action, name string, apps, left []string, data map[string]any) error {
	if n.all || len(apps) == 0 && len(left) == 0 {
		if data["apps"] == nil && len(apps) > 0 {
			data["apps"] = apps
		}
		return s.auditNotify(ctx, tx, a, "", action, name, data)
	}
	for _, app := range apps {
		d := maps.Clone(data)
		d["apps"] = []string{app}
		if err := s.auditNotify(ctx, tx, a, app, action, name, d); err != nil {
			return err
		}
	}
	for _, app := range left {
		d := map[string]any{"name": name, "apps": []string{app}, "app_removed": true}
		if err := s.auditNotify(ctx, tx, a, app, "notify.rule_remove", name, d); err != nil {
			return err
		}
	}
	return nil
}

func (n ruleNames) view(r store.NotifyRule) RuleView {
	v := RuleView{Name: r.Name, Kinds: nonNil(r.Kinds), Severities: nonNil(r.Severities), Apps: []string{}, Roles: nonNil(r.Roles),
		Channels: []string{}, Email: r.Email, Enabled: r.Enabled, UpdatedAt: r.UpdatedAt}
	for _, id := range r.Apps {
		name, ok := n.apps[id]
		if !ok {
			name = id // an app since deleted: its id
		}
		v.Apps = append(v.Apps, name)
	}
	for _, id := range r.Channels {
		if name, ok := n.channels[id]; ok {
			v.Channels = append(v.Channels, name)
		}
	}
	return v
}

// ruleByName is the rule called name among rules.
func ruleByName(rules []store.NotifyRule, name string) (store.NotifyRule, bool) {
	i := slices.IndexFunc(rules, func(r store.NotifyRule) bool { return r.Name == name })
	if i < 0 {
		return store.NotifyRule{}, false
	}
	return rules[i], true
}

// NotifyRules lists the organisation's rules the principal sees, by name.
func (s *Service) NotifyRules(ctx context.Context, a Actor) ([]RuleView, error) {
	sc, err := s.scope(ctx, a, authz.NotifyRead)
	if err != nil {
		return nil, err
	}
	names, err := loadRuleNames(ctx, sc)
	if err != nil {
		return nil, err
	}
	rules, err := sc.NotifyRules(ctx)
	if err != nil {
		return nil, err
	}
	out := []RuleView{}
	for _, r := range rules {
		if names.visible(r) {
			out = append(out, names.view(r))
		}
	}
	return out, nil
}

// cleanList checks every value of vs with ok, and returns them with
// duplicates dropped, in order.
func cleanList(what string, vs []string, ok func(string) bool, choices []string) ([]string, error) {
	out := []string{}
	for _, v := range vs {
		if !ok(v) {
			return nil, serviceErr(KindInvalid, "unknown %s %q; the %ss are %s", what, v, what, strings.Join(choices, ", "))
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

// SaveRule sets the rule called name, made or replaced whole. Its apps
// must all be in the principal's notify.manage reach (one outside answers
// as an unknown app); a rule on every app needs notify.manage on the
// organisation. Its channels must exist, and it must send to roles or
// channels.
func (s *Service) SaveRule(ctx context.Context, a Actor, name string, req RuleRequest) (RuleView, error) {
	ctx = a.with(ctx)
	sc, err := s.scope(ctx, a, authz.NotifyManage)
	if err != nil {
		return RuleView{}, err
	}
	if err := checkNotifyName("rule", name); err != nil {
		return RuleView{}, err
	}
	var kinds []string
	for _, k := range notify.Kinds() {
		kinds = append(kinds, string(k))
	}
	r := store.NotifyRule{Name: name, Email: req.Email, CreatedBy: a.Name, UpdatedAt: s.now()}
	if r.Kinds, err = cleanList("kind", req.Kinds, func(k string) bool { return notify.Kind(k).Valid() }, kinds); err != nil {
		return RuleView{}, err
	}
	sevs := []string{string(notify.Critical), string(notify.Warning), string(notify.Info)}
	if r.Severities, err = cleanList("severity", req.Severities, func(v string) bool { return notify.Severity(v).Valid() }, sevs); err != nil {
		return RuleView{}, err
	}
	if r.Roles, err = cleanList("role", req.Roles, func(v string) bool { return slices.Contains(ruleRoles, v) }, ruleRoles); err != nil {
		return RuleView{}, err
	}
	var out RuleView
	err = sc.Tx(ctx, func(tx *store.Scoped) error {
		names, err := loadRuleNames(ctx, tx)
		if err != nil {
			return err
		}
		if len(req.Apps) == 0 && !names.all {
			return errRuleOnEveryApp
		}
		r.Apps = []string{}
		for _, app := range req.Apps {
			id, ok := names.appIDs[app]
			if !ok {
				return appNotFound(app)
			}
			if !slices.Contains(r.Apps, id) {
				r.Apps = append(r.Apps, id)
			}
		}
		r.Channels = []string{}
		for _, ch := range req.Channels {
			id, ok := names.chanIDs[ch]
			if !ok {
				return serviceErr(KindInvalid, "no channel named %q", ch)
			}
			if !slices.Contains(r.Channels, id) {
				r.Channels = append(r.Channels, id)
			}
		}
		if len(r.Roles) == 0 && len(r.Channels) == 0 {
			return serviceErr(KindInvalid, "a rule sends to roles, channels or both: give at least one")
		}
		if r.Email && len(r.Roles) == 0 {
			return serviceErr(KindInvalid, "email goes to the people of the rule's roles: give a role")
		}
		rules, err := tx.NotifyRules(ctx)
		if err != nil {
			return err
		}
		r.Enabled = true
		cur, exists := ruleByName(rules, name)
		if exists {
			switch {
			case !names.visible(cur):
				return serviceErr(KindConflict, "a rule named %q exists that you cannot change; choose another name", name)
			case !names.changeable(cur):
				return errRuleOnEveryApp
			}
			// A replace keeps who made the rule.
			r.ID, r.Enabled, r.CreatedBy = cur.ID, cur.Enabled, cur.CreatedBy
		} else if r.ID, err = newNotifyID(); err != nil {
			return err
		}
		if req.Enabled != nil {
			r.Enabled = *req.Enabled
		}
		if err := tx.PutNotifyRule(ctx, r); err != nil {
			return err
		}
		out = names.view(r)
		// For an app-scoped writer, each app of the rule gets its entry,
		// and each app a narrowed rule left gets one saying so.
		var left []string
		if exists {
			for _, app := range names.view(cur).Apps {
				if !slices.Contains(out.Apps, app) {
					left = append(left, app)
				}
			}
		}
		return s.auditRule(ctx, tx, a, names, "notify.rule_set", name, out.Apps, left, map[string]any{"name": name, "kinds": out.Kinds,
			"severities": out.Severities, "apps": out.Apps, "roles": out.Roles, "channels": out.Channels,
			"email": out.Email, "enabled": out.Enabled})
	})
	if errors.Is(err, store.ErrExists) {
		return RuleView{}, serviceErr(KindConflict, "a rule named %q exists", name)
	}
	if err != nil {
		return RuleView{}, s.orOldNames(ctx, a, req.Apps, err)
	}
	return out, nil
}

// DeleteRule removes the rule called name. A rule the principal does not
// see answers as one that does not exist; a rule on every app needs
// notify.manage on the organisation.
func (s *Service) DeleteRule(ctx context.Context, a Actor, name string) error {
	ctx = a.with(ctx)
	sc, err := s.scope(ctx, a, authz.NotifyManage)
	if err != nil {
		return err
	}
	return sc.Tx(ctx, func(tx *store.Scoped) error {
		names, err := loadRuleNames(ctx, tx)
		if err != nil {
			return err
		}
		rules, err := tx.NotifyRules(ctx)
		if err != nil {
			return err
		}
		r, ok := ruleByName(rules, name)
		switch {
		case !ok || !names.visible(r):
			return serviceErr(KindNotFound, "no rule named %q", name)
		case !names.changeable(r):
			return errRuleOnEveryApp
		}
		if err := tx.DeleteNotifyRule(ctx, r.ID); err != nil {
			return err
		}
		return s.auditRule(ctx, tx, a, names, "notify.rule_remove", name, names.view(r).Apps, nil, map[string]any{"name": name})
	})
}

// The HTTP handlers of the rule routes.

func (s *Server) handleNotifyRules(w http.ResponseWriter, r *http.Request, p principal) {
	rs, err := s.NotifyRules(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rs)
}

func (s *Server) handleSaveRule(w http.ResponseWriter, r *http.Request, p principal) {
	var req RuleRequest
	if !readJSON(w, r, &req) {
		return
	}
	v, err := s.SaveRule(r.Context(), p.as(r.Context()), r.PathValue("name"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeleteRule(r.Context(), p.as(r.Context()), r.PathValue("name")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
