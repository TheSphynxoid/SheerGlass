package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// importActor is the actor of the import's rows, vault write and audit
// entry.
const importActor = "sheerglass"

// ImportResult is what Import did. It never holds a secret value.
type ImportResult struct {
	// Imported is true when this call wrote the settings.imported marker,
	// even if the database already held every value (then Keys is empty).
	Imported bool
	// Keys are the setting keys written, in registry order. Never nil
	// when Imported.
	Keys []string
	// Warnings are problems that did not stop the import, such as an
	// unreadable Cloudflare token file.
	Warnings []string
}

// Import copies the settings a legacy sheerglassd.yaml sets (l) into the
// settings of the handle's organisation (org below), once: it does nothing
// when org's audit log already holds the
// settings.imported marker (Store.Imported), or when l sets no setting.
//
// Everything is written in one transaction, with one settings.imported
// audit entry {keys} (source system, actor sheerglass) and no
// settings.change entry. Every value is validated through the registry,
// cross-key rules included; an invalid value fails the import with an error
// naming the key, the file and the rule, and nothing is written. A key org
// already holds (a stored row, or a secret already in the vault) keeps its
// stored value: the database wins. The marker is written whenever l sets a
// setting, even when every value was skipped that way or the token file was
// unreadable, so a later reset is never undone by the next start.
//
// cloudflare.api_token is read from l's api_token_file with readFile and
// stored in the vault; cloudflare.enabled is set when that file reads
// non-empty. An unreadable or empty file imports the account and zone,
// leaves Cloudflare off and returns a warning naming the file.
// telemetry.enabled is set when the file pins telemetry images.
//
// M1 read an empty or zero scalar as "use the default", so such a value
// counts as unset and is not imported. With no api_token_file M1 never used
// the Cloudflare account and zone, so they are not imported either (an old
// placeholder there must not stop the start).
func Import(ctx context.Context, s *Store, sc *store.Scoped, l *config.Legacy, readFile func(string) ([]byte, error)) (ImportResult, error) {
	if l == nil || len(l.Keys) == 0 {
		return ImportResult{}, nil
	}
	org := sc.Org()
	defer s.lock(org)()
	done, err := s.Imported(ctx, sc)
	if err != nil {
		return ImportResult{}, err
	}
	if done {
		return ImportResult{}, nil
	}
	ctx = audit.WithSource(ctx, audit.SourceSystem)
	values, warnings, err := legacyValues(l, readFile)
	if err != nil {
		return ImportResult{}, err
	}
	res := ImportResult{Warnings: warnings}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		in := sc.In(tx)
		rows, err := readRows(ctx, in)
		if err != nil {
			return err
		}
		set, err := secretsSet(ctx, in, s.vault)
		if err != nil {
			return err
		}
		for k := range values {
			if _, ok := rows[k]; ok || set[k] {
				delete(values, k)
			}
		}
		// The legacy zone is named by the file's domain; a domain the
		// database already holds wins, so it names the zone instead.
		if z, ok := values["cloudflare.zones"]; ok {
			if d, ok := rows["domain"]; ok {
				if values["cloudflare.zones"], err = renameZone(z, d.Value); err != nil {
					return fmt.Errorf("settings: import %s: cloudflare.zones: %w", l.Path, err)
				}
			}
		}
		// The marker is written even when nothing is left to write.
		if len(values) > 0 {
			p, err := plan(ctx, in, s.vault, values, true)
			if err != nil {
				return fmt.Errorf("settings: import %s: %w\n(fix the value in %s or remove the key, then start sheerglassd again)",
					l.Path, err, l.Path)
			}
			if _, err := write(ctx, in, s.vault, importActor, p); err != nil {
				return err
			}
		}
		keys := make([]string, 0, len(values))
		for k := range values {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int { return index[a] - index[b] })
		if _, err := s.log.In(tx).Append(ctx, audit.Entry{
			OrgID: org, Actor: importActor, Action: ActionImported, Target: "settings",
			Data: map[string]any{"keys": keys},
		}); err != nil {
			return fmt.Errorf("settings: audit the import: %w", err)
		}
		res.Imported, res.Keys = true, keys
		return nil
	})
	if err != nil {
		return ImportResult{}, err
	}
	return res, nil
}

// IgnoredKeys lists the settings l still sets (setting keys; config.LegacyPath
// names each in the file): the database owns them, so after the first start
// the file's values are ignored.
func IgnoredKeys(l *config.Legacy) []string {
	if l == nil || len(l.Keys) == 0 {
		return nil
	}
	return slices.Clone(l.Keys)
}

// m1Default reports whether v is a scalar zero value. M1 read "" and 0 as
// "use the default" (or "not used") for every scalar key it had, so such a
// value counts as unset rather than failing the registry's validators.
func m1Default(v any) bool {
	switch v := v.(type) {
	case string:
		return v == ""
	case int:
		return v == 0
	}
	return false
}

// legacyZones is the legacy zone_id as cloudflare.zones: the one zone,
// named by the file's domain. An empty zone_id is "" (unset, as M1 read
// it).
func legacyZones(l *config.Legacy) any {
	if l.Cloudflare.ZoneID == "" {
		return ""
	}
	return []config.ZoneConf{{ID: l.Cloudflare.ZoneID, Name: l.Domain}}
}

// renameZone names the one legacy zone in zones (JSON) by domain (JSON).
func renameZone(zones, domain json.RawMessage) (json.RawMessage, error) {
	var zs []config.ZoneConf
	var name string
	if err := json.Unmarshal(zones, &zs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(domain, &name); err != nil {
		return nil, err
	}
	for i := range zs {
		zs[i].Name = name
	}
	return json.Marshal(zs)
}

// legacyValues turns what l sets into setting values (JSON), the derived
// switches included.
func legacyValues(l *config.Legacy, readFile func(string) ([]byte, error)) (map[string]json.RawMessage, []string, error) {
	targets := l.Backup.Targets
	if targets == nil {
		targets = []config.TargetConf{}
	}
	images := l.Telemetry.Images
	if images == nil {
		images = map[string]string{}
	}
	from := map[string]any{
		"domain":                      l.Domain,
		"registry":                    l.Registry,
		"cloudflare.account_id":       l.Cloudflare.AccountID,
		"cloudflare.zones":            legacyZones(l),
		"ingress.node":                l.Ingress.Node,
		"ingress.edge_subnet":         l.Ingress.EdgeSubnet,
		"ingress.local_port":          l.Ingress.LocalPort,
		"ingress.caddy_image":         l.Ingress.CaddyImage,
		"ingress.cloudflared_image":   l.Ingress.CloudflaredImage,
		"backup.schedule":             l.Backup.Schedule,
		"backup.targets":              targets,
		"backup.self_target":          l.Backup.SelfTarget,
		"telemetry.node":              l.Telemetry.Node,
		"telemetry.images":            images,
		"telemetry.metrics_retention": l.Telemetry.MetricsRetention,
		"telemetry.logs_retention":    l.Telemetry.LogsRetention,
		"telemetry.vm_port":           l.Telemetry.VMPort,
		"telemetry.vl_port":           l.Telemetry.VLPort,
		"sizes":                       l.Sizes,
	}
	// Without a token file M1 never used the Cloudflare ids, so a
	// leftover placeholder there was harmless: they count as unset.
	cloudflareOff := l.Cloudflare.APITokenFile == ""
	out := map[string]any{}
	var warnings []string
	for _, k := range l.Keys {
		if k == "cloudflare.api_token" {
			continue
		}
		v, ok := from[k]
		if !ok {
			return nil, nil, fmt.Errorf("settings: import %s: %s: no legacy value for this setting", l.Path, k)
		}
		if m1Default(v) || cloudflareOff && (k == "cloudflare.account_id" || k == "cloudflare.zones") {
			continue
		}
		out[k] = v
	}
	if slices.Contains(l.Keys, "cloudflare.api_token") && !cloudflareOff {
		file := l.Cloudflare.APITokenFile
		const off = "Cloudflare stays off until you set the token (`sheerglass settings` or the UI) and turn it on"
		b, err := readFile(file)
		switch token := strings.TrimSpace(string(b)); {
		case err != nil:
			warnings = append(warnings, fmt.Sprintf("cloudflare.api_token: could not read %s (%v); %s", file, err, off))
		case token == "":
			warnings = append(warnings, fmt.Sprintf("cloudflare.api_token: %s is empty; %s", file, off))
		default:
			out["cloudflare.api_token"] = token
			out["cloudflare.enabled"] = true
		}
	}
	if slices.Contains(l.Keys, "telemetry.images") && len(images) > 0 {
		out["telemetry.enabled"] = true
	}
	values := make(map[string]json.RawMessage, len(out))
	for k, v := range out {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, nil, fmt.Errorf("settings: import %s: %s: %w", l.Path, k, err)
		}
		values[k] = b
	}
	return values, warnings, nil
}
