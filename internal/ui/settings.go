package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Settings page: one group of settings at a time, each with its
// explanation, default, source and apply kind, and a form that previews
// what saving does before it saves.

const (
	// fieldPrefix names a setting's form field: "v." and the key.
	fieldPrefix = "v."
	// maxShown bounds a value shown in a line of text.
	maxShown = 80
)

// settingsData is every setting, by group in the API's order.
type settingsData struct {
	order   []string
	groups  map[string][]api.SettingView
	ignored []string
}

func (u *UI) loadSettings(ctx context.Context, a api.Actor) (settingsData, error) {
	resp, err := u.svc.Settings(ctx, a)
	if err != nil {
		return settingsData{}, err
	}
	d := settingsData{groups: map[string][]api.SettingView{}, ignored: resp.Ignored}
	for _, v := range resp.Settings {
		if _, ok := d.groups[v.Group]; !ok {
			d.order = append(d.order, v.Group)
		}
		d.groups[v.Group] = append(d.groups[v.Group], v)
	}
	return d, nil
}

// groupTitle is a group's name on its tab: the registry's title for it
// ("backups" is Backups, "public" is Public entry).
func groupTitle(id string) string {
	if t := api.GroupTitle(id); t != "" {
		return t
	}
	if id == "" {
		return ""
	}
	return strings.ToUpper(id[:1]) + id[1:]
}

// settingsFirst shows the first group.
func (u *UI) settingsFirst(w http.ResponseWriter, r *http.Request, q *request) {
	d, err := u.loadSettings(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	if len(d.order) == 0 {
		http.NotFound(w, r)
		return
	}
	u.renderGroup(w, r, q, d, d.order[0], groupAnswer{code: http.StatusOK})
}

// settingsGroup shows one group.
func (u *UI) settingsGroup(w http.ResponseWriter, r *http.Request, q *request) {
	d, err := u.loadSettings(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	id := r.PathValue("group")
	if _, ok := d.groups[id]; !ok {
		http.NotFound(w, r)
		return
	}
	u.renderGroup(w, r, q, d, id, groupAnswer{code: http.StatusOK})
}

// settingsPreview is the dry run of a save: what it would change and do,
// and the button that confirms it. It changes nothing.
func (u *UI) settingsPreview(w http.ResponseWriter, r *http.Request, q *request) {
	d, id, form, ok := u.settingsForm(w, r, q)
	if !ok {
		return
	}
	values, changes, reset, err := planSave(d.groups[id], form)
	if err != nil {
		u.settingsRefused(w, r, q, d, id, form, err)
		return
	}
	pv := &pages.SettingsPreview{Group: id, Changes: changes, Reset: reset}
	if len(values) == 0 {
		pv.Nothing = true
		u.settingsPreviewAnswer(w, r, q, d, id, form, pv)
		return
	}
	res, err := u.svc.SaveSettings(r.Context(), u.actor(q), api.SettingsRequest{Values: values}, true)
	if err != nil {
		u.settingsRefused(w, r, q, d, id, form, err)
		return
	}
	pv.Effects, pv.Warnings, pv.Stops = res.Effects, res.Warnings, res.Stops
	pv.SecretNote = !isHTMX(r) && hasSecret(d.groups[id], values)
	_, targets := values["backup.targets"]
	_, self := values["backup.self_target"]
	pv.Proof = (targets || self) && !u.proved(q)
	u.settingsPreviewAnswer(w, r, q, d, id, form, pv)
}

// settingsSave saves the changed settings of a group; reset=<key> resets
// that key instead. A save that changes nothing saves nothing.
func (u *UI) settingsSave(w http.ResponseWriter, r *http.Request, q *request) {
	d, id, form, ok := u.settingsForm(w, r, q)
	if !ok {
		return
	}
	values, _, _, err := planSave(d.groups[id], form)
	if err != nil {
		u.settingsRefused(w, r, q, d, id, form, err)
		return
	}
	var saved *pages.SettingsSaved
	if len(values) > 0 {
		if err := u.proveTyped(r, q); err != nil {
			u.settingsRefused(w, r, q, d, id, form, err)
			return
		}
		// accept_stop is the preview's confirmation of the app domains the
		// save stops (SettingsResult.Stops), which its stop fields name: a
		// domain served since the preview is refused.
		var accept []string
		if form.Get("accept_stop") == "1" {
			accept = form["stop"]
		}
		res, err := u.svc.SaveSettings(r.Context(), u.actor(q), api.SettingsRequest{Values: values, AcceptStop: accept}, false)
		if err != nil {
			u.settingsRefused(w, r, q, d, id, form, err)
			return
		}
		saved = &pages.SettingsSaved{Effects: res.Effects}
		// htmx gets the group as it now is; a plain post is redirected to
		// it, unless something could not be applied, which the redirect
		// could not carry.
		if isHTMX(r) || len(res.Warnings) > 0 {
			u.renderSaved(w, r, q, id, saved, res.Warnings)
			return
		}
	}
	if !isHTMX(r) {
		http.Redirect(w, r, "/settings/"+id, http.StatusSeeOther)
		return
	}
	u.renderSaved(w, r, q, id, saved, nil)
}

// renderSaved answers a save with the group as it now is: the settings are
// read again after the save.
func (u *UI) renderSaved(w http.ResponseWriter, r *http.Request, q *request, id string, saved *pages.SettingsSaved, warnings []string) {
	d, err := u.loadSettings(r.Context(), q.actor)
	if err != nil {
		// The save went through; only the page could not be read back.
		log.Printf("sheerglassd: ui: %s %s: reading the settings after the save: %v", r.Method, routeOf(r), err)
		if !isHTMX(r) {
			http.Redirect(w, r, "/settings/"+id, http.StatusSeeOther)
			return
		}
		note := "Saved."
		if saved == nil {
			note = "Every value is as it was saved; nothing was saved."
		}
		w.Header().Set("HX-Retarget", "#settings-preview")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, http.StatusOK, pages.NoticeLine(pages.Notice{Message: note + " Reload the page to see it.", Details: warnings}))
		return
	}
	a := groupAnswer{code: http.StatusOK, saved: saved}
	if saved == nil {
		a.notices = []pages.WarnLine{{Word: "Unchanged", Message: "Every value is as it was saved; nothing was saved."}}
	}
	for _, m := range warnings {
		a.notices = append(a.notices, pages.WarnLine{Word: "Settings", Message: m})
	}
	u.renderGroup(w, r, q, d, id, a)
}

// settingsForm reads a settings form post: the settings and the group it
// names. It answers a group that does not exist itself.
func (u *UI) settingsForm(w http.ResponseWriter, r *http.Request, q *request) (settingsData, string, url.Values, bool) {
	d, err := u.loadSettings(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return d, "", nil, false
	}
	id := r.PathValue("group")
	if _, ok := d.groups[id]; !ok {
		http.NotFound(w, r)
		return d, "", nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return d, "", nil, false
	}
	return d, id, r.PostForm, true
}

// settingsRefused answers a refusal: the group with the error above it and
// on the field it names, and what was typed kept.
func (u *UI) settingsRefused(w http.ResponseWriter, r *http.Request, q *request, d settingsData, id string, form url.Values, err error) {
	code, msg := api.ErrorStatus(err)
	word := "Refused"
	if code == http.StatusInternalServerError {
		word = "Failed"
	}
	u.renderGroup(w, r, q, d, id, groupAnswer{
		code: code, form: form, errMsg: msg,
		notices: []pages.WarnLine{{Error: true, Word: word, Message: msg}},
	})
}

// settingsPreviewAnswer answers a preview: its fragment for htmx, the page
// with it in place otherwise.
func (u *UI) settingsPreviewAnswer(w http.ResponseWriter, r *http.Request, q *request, d settingsData, id string, form url.Values, pv *pages.SettingsPreview) {
	if isHTMX(r) {
		render(w, r, http.StatusOK, pages.SettingsPreviewPanel(*pv))
		return
	}
	u.renderGroup(w, r, q, d, id, groupAnswer{code: http.StatusOK, form: form, preview: pv})
}

// groupAnswer is what a group page shows besides the group: the status,
// notices above it, what was submitted (kept in the fields), a refusal's
// message, and the preview or the save's outcome.
type groupAnswer struct {
	code    int
	notices []pages.WarnLine
	form    url.Values
	errMsg  string
	saved   *pages.SettingsSaved
	preview *pages.SettingsPreview
}

// renderGroup renders group id: the whole page, or for an htmx post its
// content (an error answer names where it goes).
func (u *UI) renderGroup(w http.ResponseWriter, r *http.Request, q *request, d settingsData, id string, a groupAnswer) {
	g := pages.SettingsGroup{
		ID: id, Title: groupTitle(id), CSRF: q.csrf(), Ignored: d.ignored,
		Notices: a.notices, Saved: a.saved, Preview: a.preview,
	}
	tabs := make([]pages.SettingsTab, 0, len(d.order))
	for _, gid := range d.order {
		failed := ""
		for _, v := range d.groups[gid] {
			if v.Warning != "" {
				failed = v.Warning
			}
		}
		tabs = append(tabs, pages.SettingsTab{ID: gid, Title: groupTitle(gid), Current: gid == id, Failed: failed != ""})
		if gid == id {
			g.Failed = failed
		}
	}
	locked := u.systemLocked(q)
	// On the public listener no session is an operator's: a system setting
	// is shown, and changed by an operator on the private address.
	public := api.IsPublic(r.Context())
	// The Cloudflare page picks zones from the registrar's list (unless the
	// session may not change them: it shows the saved ones). On the public
	// listener there is no picker: listing zones is /v1/zones, a private
	// route, so the field is the plain JSON list there.
	var zones *api.ZonesView
	if id == zonesGroup && !locked(zonesKey) && !public {
		var notices []pages.WarnLine
		zones, notices = u.zonePicker(r.Context(), q.sess.Org)
		g.Notices = append(g.Notices, notices...)
	}
	for _, v := range d.groups[id] {
		f := fieldFor(v, a.form, a.errMsg)
		if v.Key == zonesKey && zones != nil {
			f.Kind, f.Zones = pages.FieldZones, zoneChoices(zones, a.form)
		}
		if !v.ReadOnly && locked(v.Key) {
			f.Locked, f.CanReset, f.Err = true, false, ""
			f.LockedPrivate = public
			if v.Key == zonesKey {
				f.Kind, f.Value = pages.FieldZones, zoneNames(v.Value)
			}
		}
		g.Fields = append(g.Fields, f)
	}
	if isHTMX(r) && r.Method == http.MethodPost {
		if a.code >= 400 { // htmx swaps an error answer only where told
			w.Header().Set("HX-Retarget", "#settings-group")
			w.Header().Set("HX-Reswap", "innerHTML")
		}
		render(w, r, a.code, pages.SettingsContent(g))
		return
	}
	render(w, r, a.code, pages.Settings(pages.SettingsProps{
		Layout: u.shell(r, q, "Settings", "settings"), Tabs: tabs, Group: g, UpdatesTab: u.svc.UpdatesOrg(q.sess.Org) && !public,
		Updates: u.updatesWhere(r, q),
	}))
}

// systemLocked says whether a key is one the session may see but not change:
// a system setting (settings.Entry.IsSystem) when the session holds no
// PermOperator. The service refuses such a save too; this keeps the page
// from offering it. The default organisation is the one UpdatesOrg names.
func (u *UI) systemLocked(q *request) func(key string) bool {
	if q.actor.Operator {
		return func(string) bool { return false }
	}
	org, def := q.sess.Org, ""
	if u.svc.UpdatesOrg(org) {
		def = org
	}
	return func(key string) bool {
		return api.IsSystemSetting(key, org, def)
	}
}

// fieldFor is v as the page shows it. form, when set, is what was last
// submitted: its values stay in the fields (never a secret's). A refusal
// that names the key shows on its field.
func fieldFor(v api.SettingView, form url.Values, errMsg string) pages.SettingField {
	f := pages.SettingField{
		Key: v.Key, Title: v.Title, Explain: v.Explain, Example: v.Example,
		Default: defaultText(v), Source: sourceText(v), Apply: applyText(v.Apply),
		SecretSet: v.Set, CanReset: v.Source == api.SettingSet && !v.Secret && !v.ReadOnly,
	}
	if errMsg != "" && namesKey(errMsg, v.Key) {
		f.Err = errMsg
	}
	typed, submitted := form[fieldPrefix+v.Key]
	text := ""
	if submitted && len(typed) > 0 {
		text = typed[len(typed)-1]
	}
	switch {
	case v.ReadOnly:
		f.Kind = pages.FieldReadOnly
		f.On = string(v.Value) == "true"
	case v.Secret || v.Masked:
		// A masked value is an operator's, and only operators change it.
		f.Kind = pages.FieldSecret
	case v.Type == "bool":
		f.Kind = pages.FieldBool
		f.On = string(v.Value) == "true"
		if submitted {
			f.On = text == "true"
		}
	case v.Type == "list" || v.Type == "map":
		f.Kind = pages.FieldJSON
		f.Value = indentJSON(v.Value)
		if submitted {
			f.Value = text
		}
	default:
		f.Kind = pages.FieldText
		f.Value = plainText(v.Value)
		if submitted {
			f.Value = text
		}
	}
	return f
}

// namesKey reports whether msg starts with key as its subject ("domain: ...").
func namesKey(msg, key string) bool {
	msg = strings.TrimPrefix(msg, "settings: ")
	return strings.HasPrefix(msg, key+":") || strings.HasPrefix(msg, key+" ")
}

// plainText is a scalar value as the text of its field: a string without
// its quotes, null (a required setting not yet set) as empty.
func plainText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return ""
	}
	return string(bytes.TrimSpace(raw))
}

// indentJSON is raw laid out for editing.
func indentJSON(raw json.RawMessage) string {
	var b bytes.Buffer
	if json.Indent(&b, raw, "", "  ") != nil {
		return string(raw)
	}
	return b.String()
}

// shown is raw as one short line, for a default or a change.
func shown(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s == "" {
			return `""`
		}
		return clip(s)
	}
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return clip(string(raw))
	}
	return clip(b.String())
}

func clip(s string) string {
	if r := []rune(s); len(r) > maxShown {
		return string(r[:maxShown]) + "…"
	}
	return s
}

// defaultText is a setting's default in words.
func defaultText(v api.SettingView) string {
	switch {
	case v.Secret:
		return "none, a secret"
	case v.Required:
		return "none, required"
	}
	return shown(v.Default)
}

// sourceText says where a value comes from.
func sourceText(v api.SettingView) string {
	if v.Source != api.SettingSet {
		return "default"
	}
	return "set" + byAt(v)
}

func byAt(v api.SettingView) string {
	s := ""
	if v.UpdatedBy != "" {
		s += " by " + v.UpdatedBy
	}
	if !v.UpdatedAt.IsZero() {
		layout := "2 Jan 15:04"
		if v.UpdatedAt.Year() != time.Now().Year() {
			layout = "2 Jan 2006 15:04"
		}
		s += " " + v.UpdatedAt.Local().Format(layout)
	}
	return s
}

// applyText says in words what saving the setting does.
func applyText(a string) string {
	switch a {
	case "live":
		return "Takes effect at once"
	case "next-deploy":
		return "Applies from each app's next deploy"
	case "recompose":
		return "Recreates the platform containers it affects"
	case "reschedule":
		return "Replans the backups"
	case "reconnect":
		return "Reconnects Cloudflare at its next use"
	}
	return a
}

func refuse(msg string) error {
	return &api.ServiceError{Kind: api.KindInvalid, Message: msg}
}

// planSave turns a group's submitted form into the save it asks for: only
// the values that differ from what is saved, so a form posted back
// unchanged saves nothing (and a setting still on its default stays there).
// reset=<key> asks to reset that key alone. changes describe the values;
// reset is the key being reset.
func planSave(views []api.SettingView, form url.Values) (values map[string]json.RawMessage, changes []pages.ChangeLine, reset string, err error) {
	values = map[string]json.RawMessage{}
	if keys := form["reset"]; len(keys) > 0 {
		key := keys[len(keys)-1]
		for _, v := range views {
			if v.Key != key {
				continue
			}
			switch {
			case v.Secret:
				return nil, nil, "", refuse(key + ": a secret cannot be reset; replace it, or turn its feature off")
			case v.ReadOnly:
				return nil, nil, "", refuse(key + ": is not editable here")
			case v.Source != api.SettingSet:
				return values, nil, key, nil // already the default
			}
			values[key] = json.RawMessage("null")
			changes = append(changes, pages.ChangeLine{Key: key, Title: v.Title, From: shown(v.Value), To: "default " + shown(v.Default)})
			return values, changes, key, nil
		}
		return nil, nil, "", refuse("reset: " + key + " is not a setting of this group")
	}
	if err := pickZones(views, form); err != nil {
		return nil, nil, "", err
	}
	for _, v := range views {
		if v.ReadOnly {
			continue
		}
		vals, posted := form[fieldPrefix+v.Key]
		if !posted || len(vals) == 0 {
			continue
		}
		text := vals[len(vals)-1]
		if v.Secret {
			if text = strings.TrimSpace(text); text != "" {
				b, _ := json.Marshal(text)
				values[v.Key] = b
				changes = append(changes, pages.ChangeLine{Key: v.Key, Title: v.Title, From: "(never shown)", To: "a new value"})
			}
			continue
		}
		raw, err := encodeField(v, text)
		if err != nil {
			return nil, nil, "", err
		}
		if sameValue(v, raw) {
			continue
		}
		values[v.Key] = raw
		// v.Value is already masked; a newly typed repository password
		// is masked here too.
		line := pages.ChangeLine{Key: v.Key, Title: v.Title, From: shown(v.Value), To: shown(api.MaskSettingValue(v.Key, raw))}
		if v.Key == zonesKey { // by name: the ids make a clipped line
			line.From, line.To = zoneNames(v.Value), zoneNames(raw)
		}
		changes = append(changes, line)
	}
	return values, changes, "", nil
}

// hasSecret reports whether the save replaces a secret.
func hasSecret(views []api.SettingView, values map[string]json.RawMessage) bool {
	for _, v := range views {
		if _, ok := values[v.Key]; ok && v.Secret {
			return true
		}
	}
	return false
}

// encodeField is the JSON of text, by the setting's type. A value of the
// wrong shape is refused here, naming the key.
func encodeField(v api.SettingView, text string) (json.RawMessage, error) {
	bad := func(want string) error {
		return refuse(v.Key + ": " + want)
	}
	switch v.Type {
	case "string":
		b, _ := json.Marshal(strings.TrimSpace(text))
		return b, nil
	case "int":
		n, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return nil, bad("must be a whole number")
		}
		return json.RawMessage(strconv.FormatInt(n, 10)), nil
	case "bool":
		switch text {
		case "true", "false":
			return json.RawMessage(text), nil
		}
		return nil, bad("must be on or off")
	case "list", "map":
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var x any
		if err := dec.Decode(&x); err != nil || dec.More() {
			return nil, bad("must be valid JSON")
		}
		var b bytes.Buffer
		if err := json.Compact(&b, []byte(text)); err != nil {
			return nil, bad("must be valid JSON")
		}
		_, isList := x.([]any)
		_, isMap := x.(map[string]any)
		if v.Type == "list" && !isList {
			return nil, bad("must be a JSON list, like [...]")
		}
		if v.Type == "map" && !isMap {
			return nil, bad("must be a JSON object, like {...}")
		}
		return b.Bytes(), nil
	}
	return nil, bad("has a type (" + v.Type + ") this page does not know")
}

// sameValue reports whether raw is the value v already has: the same JSON
// (whatever its layout), or an empty string for a required setting not yet
// set.
func sameValue(v api.SettingView, raw json.RawMessage) bool {
	cur := bytes.TrimSpace(v.Value)
	if string(raw) == `""` && (len(cur) == 0 || string(cur) == "null") {
		return true
	}
	a, b := canonical(cur), canonical(raw)
	return a != "" && a == b
}

// canonical is raw re-encoded with sorted keys and numbers as written, "" if
// it is not JSON.
func canonical(raw []byte) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var x any
	if dec.Decode(&x) != nil {
		return ""
	}
	b, err := json.Marshal(x)
	if err != nil {
		return ""
	}
	return string(b)
}
