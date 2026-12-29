package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// The guard for what a damaged value may stop. TestDamagedValueStopsOnlyItsOwn
// goes through every encrypted column (store.SealedColumns), damages one value
// at a time in a box with two organisations of two apps each on one node, and
// wants everything else to go on. A new encrypted column needs a case here,
// and so does a new secret of the platform's own.

// quietSpec is an app without a host name: nothing of it is in the ingress,
// so only its own containers tell whether it was left out.
const quietSpec = `name: quiet
services:
  worker:
    image: nginx:1.27
    secrets: [QUIET_KEY]
    mounts:
      /data: files
resources:
  files:
    volume:
      owner: "1000:1000"
`

// damage is one value that was damaged.
type damage struct {
	table, column string
	org           string // "" for a node's
	app           string // "" for an organisation's or a node's
	name          string // of a secret, an override or a setting; a run's or an import's state
	rowid         int64
}

func (d damage) String() string {
	return strings.Trim(strings.Join([]string{d.table + "." + d.column, d.org, d.app, d.name}, " "), " ")
}

// reach is which apps a damaged value may keep from being deployed until it is
// repaired.
type reach int

const (
	notListed reach = iota
	stopsNothing
	stopsItsApp
	stopsItsOrg
	stopsTheBox
)

// columnCase says what a damaged value of a column may stop, and how it is
// repaired.
type columnCase struct {
	// stops is what the value may stop; why is the reason when that is more
	// than its own app. Nothing may ever be lost from the node.
	stops func(d damage, started bool) (r reach, why string)
	// repair does what the docs say to do; after it the value can be opened
	// or is gone. nil: the value is a record that nothing needs again, or that
	// the node sends again.
	repair func(t *testing.T, b *columnBox, d damage)
	record string // why repair is nil
}

func fixed(r reach, why string) func(damage, bool) (reach, string) {
	return func(damage, bool) (reach, string) { return r, why }
}

const (
	historyRecord = "a record of what was: it is shown as unreadable, or left out"
	sentAgain     = "the node sends it again"
)

func columnCases() map[string]columnCase {
	history := columnCase{stops: fixed(stopsNothing, ""), record: historyRecord}
	return map[string]columnCase{
		"app_fragments.fragment_enc": {stops: fixed(stopsItsApp, ""), repair: deployAgain},
		"specs.raw_enc":              {stops: fixed(stopsItsApp, ""), repair: deployAgain},
		"overrides.value_enc":        {stops: fixed(stopsItsApp, ""), repair: setOverrideAgain},
		"secrets.value_enc": {repair: setSecretAgain, stops: func(d damage, _ bool) (reach, string) {
			switch {
			case d.app == notifyVaultApp:
				return stopsNothing, "" // that channel alone sends nothing
			case d.app != backup.PlatformApp:
				return stopsItsApp, ""
			}
			switch d.name {
			case ingress.TunnelTokenSecret:
				return stopsTheBox, "the ingress can't be composed without the tunnel's token; an operator sets it again"
			case "PUBLIC_DNS01_TOKEN":
				return stopsTheBox, "the public Caddy can't be composed without the DNS challenge token; an operator saves the setting again"
			case defaultNAS.PasswordSecret, acmeNAS.PasswordSecret, backup.LocalPasswordSecret:
				return stopsItsOrg, "its backups can't be composed without the password"
			case settings.RegistryPullTokenVault, // its pulls of private images alone
				settings.SMTPPasswordVault, // its mail alone
				"CLOUDFLARE_API_TOKEN":     // the calls to Cloudflare alone
				return stopsNothing, ""
			case settings.TailnetAuthKeyVault:
				// The tailnet pair alone: its routes are served on no edge,
				// the node says tailnet-auth-key-unreadable, and every other
				// route is composed as it was (TestTailnetNeedsAKey).
				return stopsNothing, ""
			}
			return notListed, ""
		}},
		"settings.value_enc": {repair: saveSettingAgain, stops: func(d damage, started bool) (reach, string) {
			switch {
			case !started:
				return stopsNothing, "" // in memory
			case d.org == org:
				return stopsTheBox, "the box's own settings are the default organisation's; sheerglassd doesn't start without them"
			}
			return stopsItsOrg, "its deploys need its settings"
		}},
		"assignments.body_enc":    {stops: fixed(stopsNothing, ""), record: "its first use makes it again (TestLostAssignment...)"},
		"assignments.applied_enc": {stops: fixed(stopsNothing, ""), record: "the node's next report makes it again"},
		"node_reports.body_enc":   {stops: fixed(stopsNothing, ""), record: sentAgain},

		"runs.pending_env_enc":                history,
		"runs.command_enc":                    history,
		"runs.output_enc":                     history,
		"runs.error_enc":                      history,
		"approval_holds.summary_enc":          history,
		"approval_holds.masked_request_enc":   history,
		"deployments.error_enc":               history,
		"deployments.warnings_enc":            history,
		"backup_runs.error_enc":               history,
		"imports.spec_enc":                    history,
		"imports.error_enc":                   history,
		"imports.result_enc":                  history,
		"audit.data_enc":                      history,
		"audit.old_hashes_enc":                history,
		"notify_events.title_enc":             history,
		"notify_events.body_enc":              history,
		"notify_deliveries.last_error_enc":    history,
		"notify_channels.disabled_reason_enc": history,
		"notify_state.data_enc":               history,
		"cleanup_runs.error_enc":              history,
	}
}

func TestEveryEncryptedColumnHasADamageCase(t *testing.T) {
	cases := columnCases()
	for _, c := range store.SealedColumns {
		k := c.Table + "." + c.New
		cc, ok := cases[k]
		switch {
		case !ok:
			t.Errorf("%s has no case in columnCases: say what a damaged value of it stops, and how it is repaired", k)
		case cc.repair == nil && cc.record == "":
			t.Errorf("%s: neither a repair nor the reason that it needs none", k)
		}
		delete(cases, k)
	}
	for k := range cases {
		t.Errorf("columnCases has %s, which is not an encrypted column", k)
	}
}

// channelURL is the address of each organisation's channel: no request ever
// goes there.
const channelURL = "https://hooks.example.net/x/t0ken"

// columnBox is the box of the guard.
type columnBox struct {
	*fixture
	acme store.Org
	apps []deployedApp
	was  map[string]string // the settings before the damage, by organisation and key
}

func (b *columnBox) app(orgID, name string) (deployedApp, bool) {
	i := slices.IndexFunc(b.apps, func(a deployedApp) bool { return a.org == orgID && a.app == name })
	if i < 0 {
		return deployedApp{}, false
	}
	return b.apps[i], true
}

// newColumnBox is two organisations with an app that has a host name and one
// that has none, all on one node, with a value in every encrypted column.
func newColumnBox(t *testing.T) *columnBox {
	t.Helper()
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	f.keyNode(t)
	if _, err := f.st.SetNodeRolling(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	f.opts.PublicListen, f.srv.service.publicListen = publicListen, publicListen
	// sg-edge's gateway, as the node reported it, kept over a start.
	f.opts.EdgeGatewaysFile = filepath.Join(t.TempDir(), EdgeGatewaysFile)
	f.srv.service.edgeGW.load(f.opts.EdgeGatewaysFile)
	f.srv.service.edgeGW.note(f.nodeID, listenAddr(publicListen).String(), edgeGatewaysOf(config.DefaultEdgeSubnet))
	f.opts.NotifyResolver = notifyResolver
	for _, s := range []struct {
		org    string
		values map[string]any
	}{
		{org, map[string]any{"cloudflare.api_token": "cf-t0ken-value", "cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef"}},
		// The public entry in direct mode, with the DNS challenge.
		{org, map[string]any{"ingress.caddy_image": dnsCaddyImage}},
		{org, map[string]any{"public.mode": "direct", "public.hostname": publicHost, "public.dns01": true, "public.dns01_token": dnsToken}},
		{org, map[string]any{"smtp.host": "hooks.example.net", "smtp.from": "box@example.net", "smtp.username": "box", "smtp.password": "mail-passw0rd"}},
		{org, map[string]any{"registry.username": "puller", "registry.pull_token": "pull-t0ken-value"}},
		{org, map[string]any{"tailnet.auth_key": "tskey-auth-t0ken-value"}},
		{acme.ID, map[string]any{"registry.username": "puller", "registry.pull_token": "acme-pull-t0ken"}},
		{acme.ID, map[string]any{"smtp.host": "ntfy.example.net", "smtp.from": "acme@acme.test", "smtp.username": "acme", "smtp.password": "acme-mail-passw0rd"}},
	} {
		snap, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, s.org), settingsRequest(t, s.values).Values)
		if err != nil {
			t.Fatal(err)
		}
		f.holder.Set(s.org, snap)
	}
	b := &columnBox{fixture: f, acme: acme, apps: []deployedApp{
		{org, "galerie", galerieSpec(t), galerieImages}, {org, "quiet", quietSpec, nil},
		{acme.ID, "shop", acmeShopSpec, nil}, {acme.ID, "quiet", quietSpec, nil},
	}}
	for _, o := range []string{org, acme.ID} {
		if err := f.vault.Set(ctx, allApps(f.st, o), "quiet", "QUIET_KEY", "quiet-value", "owner"); err != nil {
			t.Fatal(err)
		}
		for _, v := range []struct{ app, path, value string }{
			{"quiet", "worker.env.MODE", "night"},
			{"galerie", "caddy.expose.domain", "photos.example.net"}, {"galerie", "api.env.WARN_DAYS", "7"},
			{"shop", "web.expose.domain", "store.acme.test"}, {"shop", "web.env.MODE", "night"},
		} {
			if _, ok := b.app(o, v.app); !ok {
				continue
			}
			if err := allApps(f.st, o).PutOverride(ctx, v.app, v.path, v.value, "owner"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, a := range b.apps {
		deployAs(t, f, a.org, a.app, a.spec, a.images)
	}
	reportAllUp(t, f)

	now := time.Now().UnixNano()
	for _, o := range []string{org, acme.ID} {
		for i, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO runs(org_id,id,app,service,trigger,actor,node_id,image,command,pending_env,timeout_ns,state,error,output,output_len,created_at)
				VALUES(?,?,'quiet','worker','manual','o',?,'nginx:1.27','["true"]','{"A":"b"}',60000000000,'queued','','',0,?)`, []any{o, "rn-queued-" + o, f.nodeID, now}},
			{`INSERT INTO runs(org_id,id,app,service,trigger,actor,node_id,image,command,timeout_ns,state,error,output,output_len,created_at,finished_at)
				VALUES(?,?,'quiet','worker','manual','o',?,'nginx:1.27','["true"]',1,'failed','why','said',4,?,?)`, []any{o, "rn-done-" + o, f.nodeID, now, now}},
			{`INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,request_hash,summary,masked_request,state,created_at,expires_at)
				VALUES(?,?,'g','a','Deploy','r','deploy quiet','{}','pending',?,?)`, []any{"h-" + o, o, now, now + int64(time.Hour)}},
			{`INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at)
				VALUES(?,99,?,'quiet','files','local','backup',0,'why',0,?)`, []any{o, f.nodeID, now}},
			{`INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at) VALUES(?,?,?,'quiet','files','{"kind":"volume"}','o',?)`,
				[]any{o, "im-queued-" + o, f.nodeID, now}},
			{`INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at,done_at,ok,error,result) VALUES(?,?,?,'quiet','files','{}','o',?,?,0,'why','{}')`,
				[]any{o, "im-done-" + o, f.nodeID, now, now}},
			{`INSERT INTO notify_events(org_id,id,kind,severity,title,body,dedup_key,at) VALUES(?,?,'backup.failed','warning','t','b','k',?)`, []any{o, "ev-" + o, now}},
			{`INSERT INTO notify_channels(org_id,id,name,kind,service,display,disabled_reason,created_by,created_at) VALUES(?,?,'c','webhook','webhook','d','why','o',?)`, []any{o, "ch-" + o, now}},
			{`INSERT INTO notify_deliveries(org_id,id,event_id,medium,channel_id,next_at,last_error,created_at) VALUES(?,?,?,'channel',?,?,'why',?)`,
				[]any{o, "dl-" + o, "ev-" + o, "ch-" + o, now, now}},
			{`INSERT INTO notify_state(org_id,key,data) VALUES(?,'k','{}')`, []any{o}},
			{`INSERT INTO cleanup_runs(id,node_id,ok,error,started_at,finished_at) VALUES(?,?,0,'why',?,?)`, []any{"cl-" + o, f.nodeID, now, now}},
		} {
			if err := storetest.Exec(ctx, f.st, q.sql, q.args...); err != nil {
				t.Fatalf("row %d: %v", i, err)
			}
		}
		for name, v := range map[string]string{channelURLName("ch-" + o): channelURL, channelSigningName("ch-" + o): "whsec-value"} {
			if err := f.vault.Set(ctx, allApps(f.st, o), notifyVaultApp, name, v, "owner"); err != nil {
				t.Fatal(err)
			}
		}
	}
	return b
}

// values is one value of column c for each thing it can belong to: an app's
// secret, an organisation's setting, ... For a record, acme's newest alone.
func (b *columnBox) values(t *testing.T, c store.SealedColumn, record bool) []damage {
	t.Helper()
	q := store.Unscoped(b.st, "find the values to damage")
	has := func(col string) string {
		var n int
		if err := q.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM pragma_table_info('`+c.Table+`') WHERE name=?`, col).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return col
		}
		return "''"
	}
	name := "''"
	switch c.Table {
	case "secrets":
		name = "name"
	case "overrides":
		name = "path"
	case "settings":
		name = "key"
	case "runs":
		name = "state"
	case "imports":
		name = "CASE done_at WHEN 0 THEN 'queued' ELSE 'done' END"
	}
	rows, err := q.QueryContext(context.Background(), `SELECT `+has("org_id")+` o, `+has("app")+` a, `+name+` n, MAX(rowid) FROM `+c.Table+` GROUP BY o, a, n`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []damage
	for rows.Next() {
		d := damage{table: c.Table, column: c.New}
		if err := rows.Scan(&d.org, &d.app, &d.name, &d.rowid); err != nil {
			t.Fatal(err)
		}
		if record && c.Org != "" && d.org != b.acme.ID || record && d.name == "" && len(out) > 0 {
			continue
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("%s.%s: the box has no value to damage", c.Table, c.New)
	}
	return out
}

// hurt damages d's value; a column that is empty there gets one that no key
// opens.
func (b *columnBox) hurt(t *testing.T, d damage) {
	t.Helper()
	ctx := context.Background()
	q := store.Unscoped(b.st, "damage a value")
	var v []byte
	if err := q.QueryRowContext(ctx, `SELECT `+d.column+` FROM `+d.table+` WHERE rowid=?`, d.rowid).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v == nil {
		v = append([]byte{'S', 'G', 1}, bytes.Repeat([]byte{9}, 60)...)
	}
	v[len(v)-1] ^= 1
	if _, err := q.ExecContext(ctx, `UPDATE `+d.table+` SET `+d.column+`=? WHERE rowid=?`, v, d.rowid); err != nil {
		t.Fatal(err)
	}
}

func deployAgain(t *testing.T, b *columnBox, d damage) {
	a, _ := b.app(d.org, d.app)
	if _, err := tryDeploy(b.fixture, a.org, a.app, a.spec, a.images); err != nil {
		t.Errorf("repair: deploy %s again: %v", d.app, err)
	}
}

func setOverrideAgain(t *testing.T, b *columnBox, d damage) {
	ctx, svc, a := context.Background(), b.srv.Service(), OwnerActor(d.org, SourceCLI)
	var err error
	if svcName, host := strings.CutSuffix(d.name, ".expose.domain"); host {
		value := map[string]string{"galerie": "photos.example.net", "shop": "store.acme.test"}[d.app]
		_, err = svc.SetDomain(ctx, a, d.app, svcName, value, false)
	} else {
		err = svc.SetEnv(ctx, a, d.app, strings.Replace(d.name, ".env.", ".", 1), "night")
	}
	if err != nil {
		t.Errorf("repair: set %s again: %v", d.name, err)
	}
}

func setSecretAgain(t *testing.T, b *columnBox, d damage) {
	ctx, svc, a := context.Background(), b.srv.Service(), OwnerActor(d.org, SourceCLI)
	a.Operator = true
	var err error
	switch key := settingKeyOf(d.name); {
	case d.app == notifyVaultApp && strings.HasSuffix(d.name, "_SECRET"):
		_, err = svc.RotateWebhookSecret(ctx, a, "c")
	case d.app == notifyVaultApp:
		url := channelURL
		err = svc.UpdateChannel(ctx, a, "c", ChannelUpdate{URL: &url})
	case d.app == backup.PlatformApp && key != "":
		value := "set-again-value"
		if d.name == "PUBLIC_DNS01_TOKEN" {
			value = dnsToken // another one would make the public Caddy again
		}
		_, err = svc.SaveSettings(ctx, a, settingsRequest(t, map[string]any{key: value}), false)
	default:
		_, err = svc.SetSecret(ctx, a, d.app, d.name, "set-again-value")
	}
	if err != nil {
		t.Errorf("repair: set the secret %s/%s again: %v", d.app, d.name, err)
	}
}

func saveSettingAgain(t *testing.T, b *columnBox, d damage) {
	a := OwnerActor(d.org, SourceCLI)
	a.Operator = true
	// The value it had, from the box this one is a copy of.
	v := b.settingWas(t, d)
	if d.name == "cloudflare.zones" && d.org != org {
		v = json.RawMessage(`[]`) // from before v0.16.0: it can only be cleared
	}
	values := map[string]json.RawMessage{d.name: v}
	// Where a login goes can't be told, so it is given again.
	switch d.name {
	case "registry", "registry.username":
		values["registry.pull_token"] = json.RawMessage(`"set-again-value"`)
	case "smtp.host", "smtp.username":
		values["smtp.password"] = json.RawMessage(`"set-again-value"`)
	}
	if _, err := b.srv.Service().SaveSettings(context.Background(), a, SettingsRequest{Values: values}, false); err != nil {
		t.Errorf("repair: save %s again: %v", d.name, err)
	}
}

func (b *columnBox) settingWas(t *testing.T, d damage) json.RawMessage {
	t.Helper()
	v, ok := b.was[d.org+" "+d.name]
	if !ok {
		t.Fatalf("no value of %s", d.name)
	}
	return json.RawMessage(v)
}

// start does what sheerglassd does at its start.
func (b *columnBox) start() error {
	ctx, svc := context.Background(), b.srv.Service()
	if _, err := svc.RecomposeStale(ctx, org); err != nil {
		return fmt.Errorf("recompose: %w", err)
	}
	if err := svc.SettleApps(ctx, time.Now()); err != nil {
		return fmt.Errorf("settle: %w", err)
	}
	// It goes on past a damaged fragment, and names it in its error, which
	// sheerglassd logs (TestBackfillGoesOnPastADamagedFragment).
	if err := svc.ResealAll(ctx); err != nil && !strings.Contains(err.Error(), "fragment ") {
		return fmt.Errorf("reseal: %w", err)
	}
	return nil
}

// nodeWorks wants the node's calls answered, with the other organisation's
// queued work in them.
func (b *columnBox) nodeWorks(t *testing.T, d damage) {
	t.Helper()
	ctx := context.Background()
	if a, err := b.node.PollKey(ctx, b.nodeID, 0, "v0.18.0", false); err != nil || a.Assignment == nil {
		t.Errorf("the node's poll: %v", err)
	}
	after, _ := nodeAssignment(t, b.fixture, b.nodeID)
	rep := Report{}
	for _, c := range after.Containers {
		rep.Containers = append(rep.Containers, ContainerState{Name: c.Name, State: StateRunning, Health: HealthOK})
	}
	if err := b.node.Report(ctx, b.nodeID, rep); err != nil {
		t.Errorf("the node's report: %v", err)
	}
	other := org
	if d.org == org {
		other = b.acme.ID
	}
	if d.table != "runs" && d.table != "imports" {
		other = "" // only what is queued is looked at below
	}
	runs, err := b.node.NodeRuns(ctx, b.nodeID, 10)
	if err != nil {
		t.Errorf("the node's runs: %v", err)
	} else if other != "" && !slices.ContainsFunc(runs.Runs, func(r NodeRun) bool { return r.ID == "rn-queued-"+other }) {
		t.Errorf("the other organisation's run is not handed out: %+v", runs.Runs)
	}
	reqs, err := b.node.BackupRequests(ctx, b.nodeID)
	if err != nil {
		t.Errorf("the node's backup requests: %v", err)
	} else if other != "" && !slices.ContainsFunc(reqs, func(r BackupRequest) bool { return r.ID == "im-queued-"+other }) {
		t.Errorf("the other organisation's import is not handed out: %+v", reqs)
	}
	// What the history of a damaged app misses, the agent must keep.
	images, err := b.node.CleanupImages(ctx, b.nodeID)
	if err != nil {
		t.Errorf("the node's images: %v", err)
	}
	if hurt := (model.AppRef{Org: d.org, App: d.app}); d.table == "specs" && !slices.Contains(images.Incomplete, hurt) {
		t.Errorf("the node's images don't name %v as incomplete: %v", hurt, images.Incomplete)
	}
	if err := b.node.BackupResult(ctx, b.nodeID, BackupResult{Org: org, App: "quiet", Resource: "files", Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true, At: time.Now()}); err != nil {
		t.Errorf("the node's backup result: %v", err)
	}
}

// downIsTold wants each organisation told that the node is down, whatever
// is damaged: before the node sends anything that would replace it. What a
// start composed again is work the node may be silent for (nodeWorkMax), but a
// damaged report is no work.
func (b *columnBox) downIsTold(t *testing.T, d damage) {
	t.Helper()
	ctx, svc := context.Background(), b.srv.Service()
	now := time.Now()
	restartWatch(svc)
	after := nodeWorkMax + time.Minute
	if d.table == "node_reports" {
		after = nodeDownAfter + time.Minute
	}
	for _, at := range []time.Time{now, now.Add(after)} {
		if err := svc.NotifyWatch(ctx, at); err != nil {
			t.Logf("the watch pass: %v", err)
		}
	}
	for _, o := range []string{org, b.acme.ID} {
		if es := pendingOf(t, b.fixture, o, false, notify.NodeDown); len(es) != 1 {
			t.Errorf("%s was told %d times that the node is down, want once", o, len(es))
		}
	}
	restartWatch(svc)
}

// readsWork wants what an organisation's people see, and the server's own
// passes, to go on: orgs without the one whose settings can't be read.
func (b *columnBox) readsWork(t *testing.T, d damage, orgs ...string) {
	t.Helper()
	ctx, svc := context.Background(), b.srv.Service()
	for _, o := range orgs {
		a := OwnerActor(o, SourceCLI)
		a.Account = "someone"
		sc := allApps(b.st, o)
		for what, f := range map[string]func() error{
			"status":      func() error { _, err := svc.Status(ctx, a); return err },
			"apps":        func() error { _, err := svc.Apps(ctx, a); return err },
			"ps":          func() error { _, err := svc.PS(ctx, a, PSFilter{}); return err },
			"deployments": func() error { _, err := svc.Deployments(ctx, a, "quiet", 0); return err },
			"runs":        func() error { _, err := svc.Runs(ctx, a, "quiet", ""); return err },
			"output":      func() error { _, _, _, err := sc.RunOutput(ctx, "rn-done-"+o, 0); return err },
			"import":      func() error { _, err := svc.ImportStatus(ctx, a, "im-done-"+o); return err },
			"backups":     func() error { _, err := svc.Backups(ctx, a); return err },
			"holds":       func() error { _, err := sc.Holds(ctx, ""); return err },
			"events":      func() error { _, err := sc.PendingNotifyEvents(ctx, false, 10); return err },
			"channels":    func() error { _, err := sc.NotifyChannels(ctx, false); return err },
			"deliveries":  func() error { _, err := sc.DueDeliveries(ctx, time.Now(), false, 10); return err },
			"states":      func() error { _, err := sc.NotifyStates(ctx, ""); return err },
			"audit":       func() error { _, err := b.log.List(ctx, sc, audit.Filter{}); return err },
		} {
			if err := f(); err != nil {
				t.Errorf("%s of %s: %v", what, o, err)
			}
		}
	}
	if _, err := b.st.CleanupRuns(ctx, b.nodeID, 0); err != nil {
		t.Errorf("cleanup runs: %v", err)
	}
	if err := svc.JobTick(ctx, time.Now()); err != nil {
		t.Errorf("the job pass: %v", err)
	}
	// One notification pass: it sends through every organisation's channel but
	// the one that is damaged. Each send stops before it reaches the network.
	for _, o := range orgs {
		if _, err := store.Unscoped(b.st, "make the delivery due").ExecContext(ctx, `UPDATE notify_deliveries SET attempts=0, next_at=0, state='pending' WHERE org_id=?`, o); err != nil {
			t.Fatal(err)
		}
	}
	svc.deliver.beforeSend = func() { panic("a test sends nothing") }
	passErr := svc.NotifyDeliver(ctx, time.Now())
	if passErr != nil && len(orgs) > 1 { // with one organisation stopped, its own lane fails
		t.Errorf("the notification pass: %v", passErr)
	}
	for _, o := range orgs {
		mine := d.org == o && d.app == notifyVaultApp
		var tried int
		var state string
		if err := store.Unscoped(b.st, "read the attempts").QueryRowContext(ctx, `SELECT attempts, state FROM notify_deliveries WHERE id=?`, "dl-"+o).Scan(&tried, &state); err != nil {
			t.Fatal(err)
		}
		if !mine && tried != 1 || mine && (tried != 0 || state != store.DeliveryDead) {
			t.Errorf("the delivery of %s was tried %d times and is %s", o, tried, state)
		}
		cs, err := svc.NotifyChannels(ctx, OwnerActor(o, SourceCLI))
		if err != nil || len(cs) != 1 {
			t.Fatalf("the channels of %s: %+v, %v", o, cs, err)
		}
		if mine && (cs[0].Enabled || !strings.Contains(cs[0].DisabledReason, "can't be read")) || !mine && !cs[0].Enabled {
			t.Errorf("the channel of %s is shown as %+v", o, cs[0])
		}
	}
	// With a lost key it can note nothing of that organisation, and says so.
	if err := svc.NotifyWatch(ctx, time.Now()); err != nil && len(orgs) > 1 {
		t.Errorf("the watch pass: %v", err)
	}
}

func TestDamagedValueStopsOnlyItsOwn(t *testing.T) {
	src := newColumnBox(t)
	ctx := context.Background()
	for _, e := range settings.All() {
		if !e.Secret {
			continue
		}
		if _, err := src.vault.Resolve(ctx, allApps(src.st, org), settings.PlatformApp, e.VaultName); err != nil {
			t.Errorf("the box has no %s to damage: give newColumnBox one, and columnCases its case: %v", e.Key, err)
		}
	}
	was := map[string]string{}
	rows, err := storetest.Read(t, src.st).QueryContext(ctx, `SELECT org_id, key, value FROM settings`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var o, k, v string
		if err := rows.Scan(&o, &k, &v); err != nil {
			t.Fatal(err)
		}
		was[o+" "+k] = v
	}
	rows.Close()
	path := filepath.Join(t.TempDir(), "copy.db")
	if err := src.st.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	db, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	open := func(t *testing.T) (*columnBox, string) {
		path := filepath.Join(t.TempDir(), "state.db")
		if err := os.WriteFile(path, db, 0o600); err != nil {
			t.Fatal(err)
		}
		return &columnBox{fixture: src.reopened(t, path), acme: src.acme, apps: src.apps, was: was}, path
	}
	before, _ := nodeAssignment(t, src.fixture, src.nodeID)
	cases := columnCases()
	for _, c := range store.SealedColumns {
		cc, ok := cases[c.Table+"."+c.New]
		if !ok {
			continue // TestEveryEncryptedColumnHasADamageCase
		}
		for _, d := range src.values(t, c, cc.record != "") {
			for _, started := range []bool{false, true} {
				if !started && cc.record != "" {
					continue // nothing of a record is kept in memory
				}
				when := "running"
				if started {
					when = "after a start"
				}
				t.Run(d.table+"."+d.column+"/"+strings.Join([]string{map[bool]string{true: "default", false: "acme"}[d.org == org], d.app, d.name}, " ")+"/"+when, func(t *testing.T) {
					b, path := open(t)
					stops, why := cc.stops(d, started)
					if stops == notListed {
						t.Fatalf("%v has no case in columnCases: say what a damaged value of it stops", d)
					}
					if !started {
						// What a server that runs has in memory.
						for _, o := range []string{org, b.acme.ID} {
							if _, err := b.srv.Service().Status(ctx, OwnerActor(o, SourceCLI)); err != nil {
								t.Fatal(err)
							}
						}
						b.hurt(t, d)
					} else {
						b.hurt(t, d)
						if err := b.st.Close(); err != nil {
							t.Fatal(err)
						}
						b.fixture = src.reopened(t, path)
						if d.table == "settings" && stops == stopsTheBox {
							// So sheerglassd serves nothing: what the docs say to do
							// is to put a backup back.
							if _, err := b.holder.For(ctx, org); err == nil || !strings.Contains(err.Error(), d.name) {
								t.Errorf("the settings load: %v, want an error that names %s", err, d.name)
							}
							return
						}
						if err := b.start(); err != nil && stops != stopsTheBox {
							t.Errorf("at the start: %v", err)
						}
					}
					b.downIsTold(t, d)
					if stops != stopsTheBox {
						b.nodeWorks(t, d)
					}
					stopped := func(a deployedApp) bool {
						switch stops {
						case stopsItsApp:
							return a.org == d.org && a.app == d.app
						case stopsItsOrg:
							return a.org == d.org
						case stopsTheBox:
							return true
						}
						return false
					}
					for _, a := range b.apps {
						if a.app == "galerie" {
							a.images = map[string]string{"api": galerieImages["api"], "web": galerieImages["web"], "caddy": "ghcr.io/x/galerie-caddy@sha256:ddd"}
						} else {
							a.images = map[string]string{"web": "nginx:1.28", "worker": "nginx:1.28"}
							delete(a.images, map[bool]string{true: "web", false: "worker"}[a.app == "quiet"])
						}
						if stopped(a) {
							if stops == stopsItsApp {
								continue // its own deploy is the repair
							}
							if _, err := tryDeploy(b.fixture, a.org, a.app, a.spec, a.images); err == nil {
								t.Errorf("%s of %s can be deployed: the case says it is stopped", a.app, a.org)
							}
							continue
						}
						if _, err := tryDeploy(b.fixture, a.org, a.app, a.spec, a.images); err != nil {
							t.Errorf("%s of %s can't be deployed: %v", a.app, a.org, err)
						}
					}
					switch stops {
					case stopsTheBox:
					case stopsItsOrg:
						b.readsWork(t, d, map[bool]string{true: b.acme.ID, false: org}[d.org == org])
					default:
						b.readsWork(t, d, org, b.acme.ID)
					}
					// Nothing of what is stopped changes on the node.
					switch stops {
					case stopsItsApp:
						sameNode(t, b.fixture, before, d.org, d.app)
					case stopsItsOrg:
						sameNode(t, b.fixture, before, d.org, "")
					case stopsTheBox:
						if now, _ := nodeAssignment(t, b.fixture, b.nodeID); !reflect.DeepEqual(now, before) {
							t.Error("the node's assignment changed, and nothing could be composed")
						}
					default:
						sameNode(t, b.fixture, before, "", "")
					}
					if cc.repair != nil {
						cc.repair(t, b, d)
						if _, err := storetest.Plain(ctx, b.st, d.table, c.Old, "rowid=?", d.rowid); err != nil && d.table != "specs" { // an older spec stays as it is
							t.Errorf("after the repair: %v", err)
						}
						for _, a := range b.apps {
							if _, err := tryDeploy(b.fixture, a.org, a.app, a.spec, a.images); err != nil {
								t.Errorf("after the repair, %s of %s can't be deployed: %v", a.app, a.org, err)
							}
						}
						after := sameNode(t, b.fixture, before, "", "")
						for _, c := range before.Containers {
							if now, ok := container(after, c.Name); ok && stops > stopsItsApp && c.Labels[resolve.LabelApp] != resolve.PlatformApp && now.ConfigHash != c.ConfigHash {
								t.Errorf("container %s would be recreated after the repair", c.Name)
							}
						}
						b.nodeWorks(t, d)
					}
					if t.Failed() && why != "" {
						t.Logf("it may stop more: %s", why)
					}
				})
			}
		}
	}
}

// An organisation whose records key is lost stops by itself: what it has
// keeps running and everyone else goes on, also after a start. It is what
// docs/install.md says under "An organisation's key is lost".
func TestLostKeyStopsOnlyItsOrg(t *testing.T) {
	src := newColumnBox(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	if err := src.st.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	before, _ := nodeAssignment(t, src.fixture, src.nodeID)
	lost := src.reopened(t, path)
	if _, err := store.Unscoped(lost.st, "lose a key").ExecContext(ctx, `DELETE FROM data_keys WHERE org_id=? AND purpose='records'`, src.acme.ID); err != nil {
		t.Fatal(err)
	}
	if err := lost.st.Close(); err != nil {
		t.Fatal(err)
	}
	b := &columnBox{fixture: src.reopened(t, path), acme: src.acme, apps: src.apps}
	if err := b.start(); err != nil {
		t.Errorf("at the start: %v", err)
	}
	b.nodeWorks(t, damage{})
	for _, a := range b.apps {
		_, err := tryDeploy(b.fixture, a.org, a.app, a.spec, a.images)
		if mine := a.org == b.acme.ID; mine != (err != nil) {
			t.Errorf("deploy %s of %s: %v", a.app, a.org, err)
		}
	}
	sameNode(t, b.fixture, before, b.acme.ID, "")
	b.readsWork(t, damage{}, org)
}

// hurtAndStarted is b's copy with one value damaged, after a start.
func hurtAndStarted(t *testing.T, b *columnBox, table, column, where string, args ...any) *columnBox {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	if err := b.st.Backup(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	f := b.reopened(t, path)
	damageCell(t, f, table, column, where, args...)
	return &columnBox{fixture: f, acme: b.acme, apps: b.apps}
}

// What can't be read counts as different in the checks of the save that
// repairs it: a login isn't sent to another registry, and no new repository is
// taken from someone who is no operator.
func TestRepairingASettingKeepsItsChecks(t *testing.T) {
	src := newColumnBox(t)
	ctx := context.Background()
	if err := src.vault.Set(ctx, allApps(src.st, src.acme.ID), settings.PlatformApp, settings.RegistryPullTokenVault, "pull-token-value", "owner"); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"registry": "needs the token again", "backup.targets": "needs an operator"} {
		b := hurtAndStarted(t, src, "settings", "value_enc", "org_id=? AND key=?", src.acme.ID, key)
		value := any("ghcr.io/elsewhere")
		if key == "backup.targets" {
			value = []config.TargetConf{acmeNAS}
		}
		_, err := b.srv.Service().SaveSettings(ctx, adminOf(b.acme.ID), settingsRequest(t, map[string]any{key: value}), false)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", key, err, want)
		}
	}
}

// The save of a DNS challenge token goes on without its preview only when that
// token can't be read: a damaged tunnel token is named as itself.
func TestDNSTokenSaveNamesTheDamagedToken(t *testing.T) {
	src := newColumnBox(t)
	for _, c := range []struct {
		damaged []string
		saved   bool
	}{
		{[]string{"PUBLIC_DNS01_TOKEN"}, true},
		{[]string{ingress.TunnelTokenSecret}, false},
		{[]string{"PUBLIC_DNS01_TOKEN", ingress.TunnelTokenSecret}, true},
	} {
		b := src
		for _, name := range c.damaged {
			b = hurtAndStarted(t, b, "secrets", "value_enc", "org_id=? AND app=? AND name=?", org, settings.PlatformApp, name)
		}
		a := OwnerActor(org, SourceCLI)
		a.Operator = true
		for _, dryRun := range []bool{true, false} {
			res, err := b.srv.Service().SaveSettings(context.Background(), a, settingsRequest(t, map[string]any{"public.dns01_token": "another-t0ken"}), dryRun)
			switch {
			case c.saved && err != nil:
				t.Errorf("%v, dry run %v: %v", c.damaged, dryRun, err)
			case c.saved && dryRun && !slices.Equal(res.Effects, []string{effectNoPreview}):
				t.Errorf("%v: effects %q", c.damaged, res.Effects)
			case !c.saved && (err == nil || !strings.Contains(err.Error(), ingress.TunnelTokenSecret)):
				t.Errorf("%v, dry run %v: %+v, %v; want an error that names it", c.damaged, dryRun, res, err)
			}
		}
	}
}

// A run whose command or env can't be read is never handed to the node.
func TestDamagedRunIsNotStarted(t *testing.T) {
	src := newColumnBox(t)
	ctx := context.Background()
	for _, column := range []string{"command_enc", "pending_env_enc"} {
		id := "rn-queued-" + src.acme.ID
		b := hurtAndStarted(t, src, "runs", column, "org_id=? AND id=?", src.acme.ID, id)
		got, err := b.node.NodeRuns(ctx, b.nodeID, 10)
		if err != nil || slices.ContainsFunc(got.Runs, func(r NodeRun) bool { return r.ID == id }) {
			t.Errorf("%s: the node gets %+v, %v", column, got.Runs, err)
		}
		if r, err := b.srv.Service().RunInfo(ctx, OwnerActor(b.acme.ID, SourceCLI), id); err != nil || r.State != store.RunFailed || !strings.Contains(r.Error, "start it again") {
			t.Errorf("%s: the run is %s (%s), %v", column, r.State, r.Error, err)
		}
	}
}

// Nobody approves what can't be read.
func TestDamagedHoldCannotBeApproved(t *testing.T) {
	for _, column := range []string{"summary_enc", "masked_request_enc"} {
		h := newHoldFixture(t)
		ctx := context.Background()
		id := h.hold(t)
		damageCell(t, h.fixture, "approval_holds", column, "id=?", id)
		a := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: SourceUI, Access: adminOf(org).Access}
		if err := h.srv.Service().decide(ctx, a, id, "approved", "approval.approve", ticketFor, nil); err != errHoldUnreadable {
			t.Errorf("%s: approving it: %v", column, err)
		}
		if err := h.srv.Service().decide(ctx, a, id, "denied", "approval.deny", 0, nil); err != nil {
			t.Errorf("%s: denying it: %v", column, err)
		}
	}
}

// While an organisation's settings can't be read, what it holds for approval
// can't be told: an agent's every action is held.
func TestUnreadableSettingsHoldAnAgentsActions(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	a := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: SourceUI, Access: adminOf(org).Access}
	if r, err := h.srv.Service().assessRisk(ctx, a, "Deploy", HeldRequest{Path: map[string]string{"app": "blog"}, Body: []byte(toJSON(t, DeployRequest{Spec: blogSpec}))}); err != nil || r.Risky {
		t.Fatalf("fixture: an unchanged deploy is held: %+v, %v", r, err)
	}
	damageCell(t, h.fixture, "settings", "value_enc", "org_id=? AND key='domain'", org)
	h.srv.service.settings = settings.NewHolder(org, settingsLoad(h.settings, h.st))
	r, err := h.srv.Service().assessRisk(ctx, a, "Deploy", HeldRequest{Path: map[string]string{"app": "blog"}, Body: []byte(toJSON(t, DeployRequest{Spec: blogSpec}))})
	if err != nil || !r.Risky || !strings.Contains(r.Summary, "settings can't be read") {
		t.Errorf("%+v, %v", r, err)
	}
}

// signedColumns are the columns that the audit log's signatures are made of, or
// cover. They aren't encrypted, so columnCases doesn't have them. Each gets a
// value that its CHECK lets in and that is wrong.
var signedColumns = map[string][]string{
	"audit.hash":              {`'x'`, `''`, `printf('%064d', 1)`},
	"audit.prev_hash":         {`'x'`, `printf('%064d', 1)`},
	"audit_epochs.kind":       {`'next'`},
	"audit_epochs.public_key": {`zeroblob(32)`, `printf('%032d', 1)`},
	"audit_epochs.prev_hash":  {`printf('%032d', 1)`},
	"audit_epochs.logs_hash":  {`zeroblob(32)`},
	"audit_epochs.signature":  {`zeroblob(64)`},
	"audit_epochs.started_at": {`'noon'`},
	"audit_heads.epoch":       {`'x'`, `99`},
	"audit_heads.seq":         {`'x'`, `1`},
	"audit_heads.hash":        {`'x'`},
	"audit_heads.signature":   {`zeroblob(64)`, `printf('%064d', 1)`},
	"audit_heads.org_id":      {`'nobody'`},
	"audit.seq":               {`'x'`},
	"audit_epochs.epoch":      {`99`},
}

func TestEverySignedColumnHasADamageCase(t *testing.T) {
	f := newFixture(t, time.Second)
	rows, err := store.Unscoped(f.st, "the columns").QueryContext(context.Background(),
		`SELECT m.name||'.'||p.name FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.name IN ('audit_epochs','audit_heads')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		n++
		if len(signedColumns[c]) == 0 {
			t.Errorf("%s has no case in signedColumns: say what a damaged value of it is", c)
		}
	}
	if err := rows.Err(); err != nil || n == 0 {
		t.Fatal(n, err)
	}
}

// Damaged signatures, hashes or periods, and a lost signing key, stop nothing:
// the server starts, every app of every organisation deploys, every entry is
// written, people and nodes read what they did. Only the check says it.
func TestDamagedSignaturesStopNothing(t *testing.T) {
	src := newColumnBox(t)
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	if err := src.st.Backup(ctx, path); err != nil {
		t.Fatal(err)
	}
	sign := func(b *columnBox, dir string) {
		*b.log = *audit.New(b.st, audit.WithSigner(audit.FileSigner(dir, storetest.Master)))
	}
	b := &columnBox{fixture: src.reopened(t, path), acme: src.acme, apps: src.apps}
	sign(b, dir)
	for range 2 { // the first key, then the second
		if err := b.log.Start(ctx); err != nil {
			t.Fatal(err)
		}
		for _, o := range []string{org, b.acme.ID} {
			if _, err := b.log.Append(ctx, audit.Entry{OrgID: o, Actor: "owner", Action: "a.entry"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if r, err := b.log.CheckAll(ctx, 0); err != nil || len(r.Problems) > 0 {
		t.Fatalf("the box before the damage: %+v, %v", r, err)
	}
	before, _ := nodeAssignment(t, b.fixture, b.nodeID)
	copied := filepath.Join(dir, "copy.db")
	if err := b.st.Backup(ctx, copied); err != nil {
		t.Fatal(err)
	}
	db, err := os.ReadFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, audit.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	type spoil struct{ name, sql string }
	cases := []spoil{{"the signing key lost", ""}}
	for c, values := range signedColumns {
		table, col, _ := strings.Cut(c, ".")
		where := `org_id='` + org + `' AND epoch=2`
		switch table {
		case "audit":
			where = `org_id='` + org + `' AND seq=(SELECT MAX(seq) FROM audit WHERE org_id='` + org + `')`
		case "audit_epochs":
			where = `epoch=2`
			if col == "kind" {
				where = `epoch=1`
			}
		}
		for _, v := range values {
			cases = append(cases, spoil{c + "=" + v, `UPDATE ` + table + ` SET ` + col + `=` + v + ` WHERE ` + where})
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, raw := range map[string][]byte{"state.db": db, audit.KeyFile: key} {
				if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			b := &columnBox{fixture: src.reopened(t, filepath.Join(dir, "state.db")), acme: src.acme, apps: src.apps}
			sign(b, dir)
			q := store.Unscoped(b.st, "damage a signature")
			if c.sql == "" {
				if err := os.Remove(filepath.Join(dir, audit.KeyFile)); err != nil {
					t.Fatal(err)
				}
			} else if res, err := q.ExecContext(ctx, c.sql); err != nil {
				t.Fatal(err)
			} else if n, _ := res.RowsAffected(); n != 1 {
				t.Fatalf("%d rows damaged", n)
			}
			_ = b.log.Start(ctx) // serve logs its error
			if err := b.start(); err != nil {
				t.Errorf("at the start: %v", err)
			}
			entries := func() (n int) {
				if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			for _, a := range b.apps {
				n := entries()
				if _, err := tryDeploy(b.fixture, a.org, a.app, a.spec, a.images); err != nil {
					t.Errorf("%s of %s can't be deployed: %v", a.app, a.org, err)
				}
				if entries() == n {
					t.Errorf("the deploy of %s of %s left no entry", a.app, a.org)
				}
			}
			b.nodeWorks(t, damage{table: "audit", org: org})
			b.readsWork(t, damage{}, org, b.acme.ID)
			sameNode(t, b.fixture, before, "", "")
			if r, err := b.log.Verify(ctx, allApps(b.st, org)); err != nil || r.FirstBad == 0 {
				t.Errorf("Verify = %+v, %v; want it reported", r, err)
			}
		})
	}
}
