package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The zone picker on the Cloudflare settings page: the registrar's zones,
// each with a checkbox, in place of the cloudflare.zones JSON field. The
// ticks become that field's value, so a save goes through the settings
// save like any other (one settings.change entry). When the zones cannot
// be listed, the page says why and keeps the JSON field.

const (
	// zonesKey is the setting the picker edits.
	zonesKey = "cloudflare.zones"
	// pickerField marks a post from the picker: without it the form's
	// cloudflare.zones is left as it is (no ticks would otherwise mean
	// "none").
	pickerField = "zones.picker"
	// zoneField is one ticked zone, as "<id>:<name>".
	zoneField = "zone"
	// zonesGroup is the settings group the picker is on.
	zonesGroup = "cloudflare"
	// defaultZonesTimeout bounds listing the zones: each Cloudflare call
	// may take 30s and a listing makes several, so a slow Cloudflare
	// would otherwise hold the page for minutes.
	defaultZonesTimeout = 6 * time.Second
)

// zonePicker lists the registrar's zones for the Cloudflare page. It
// returns the view, or nil and the notices that say why there is none,
// plus a notice for any permission the token lacks. The listing is
// bounded by u.zonesTimeout: a Cloudflare that does not answer in time
// gets the same fallback as one that fails.
func (u *UI) zonePicker(ctx context.Context, org string) (*api.ZonesView, []pages.WarnLine) {
	ctx, cancel := context.WithTimeout(ctx, u.zonesTimeout)
	defer cancel()
	v, err := u.svc.Zones(ctx, org)
	if err != nil {
		_, msg := api.ErrorStatus(err)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			msg = fmt.Sprintf("Cloudflare did not list the zones within %s", u.zonesTimeout)
		}
		return nil, []pages.WarnLine{{Word: "Zones", Message: msg + "; type the zones in as JSON instead."}}
	}
	var notices []pages.WarnLine
	if len(v.Token.Missing) > 0 {
		notices = append(notices, pages.WarnLine{Word: "Token", Message: "the Cloudflare API token lacks " +
			strings.Join(v.Token.Missing, ", ") + ": add it to the token in the Cloudflare dashboard."})
	}
	return &v, notices
}

// zoneChoices are the picker's rows: ticked as saved, or as last posted
// when form is a post from the picker.
func zoneChoices(v *api.ZonesView, form url.Values) []pages.ZoneChoice {
	posted := map[string]bool{}
	_, fromForm := form[pickerField]
	for _, z := range form[zoneField] {
		posted[z] = true
	}
	out := make([]pages.ZoneChoice, 0, len(v.Zones))
	for _, z := range v.Zones {
		c := pages.ZoneChoice{ID: z.ID, Name: z.Name, Status: z.Status, Unlisted: z.Unlisted, Checked: z.Managed}
		if fromForm {
			c.Checked = posted[z.ID+":"+z.Name]
		}
		out = append(out, c)
	}
	return out
}

// zoneNames is a cloudflare.zones value as its zone names, "none" when
// empty, or as JSON when it is not a list of zones.
func zoneNames(raw json.RawMessage) string {
	var zs []config.ZoneConf
	if json.Unmarshal(raw, &zs) != nil {
		return shown(raw)
	}
	if len(zs) == 0 {
		return "none"
	}
	names := make([]string, 0, len(zs))
	for _, z := range zs {
		names = append(names, z.Name)
	}
	return clip(strings.Join(names, ", "))
}

// pickZones turns a picker post into the cloudflare.zones field: the
// ticked zones, those already saved first in their saved order (so ticks
// posted back unchanged save nothing), then the new ones as posted. A form
// without the picker is left alone.
func pickZones(views []api.SettingView, form url.Values) error {
	if _, ok := form[pickerField]; !ok {
		return nil
	}
	var saved []config.ZoneConf
	for _, v := range views {
		if v.Key == zonesKey {
			_ = json.Unmarshal(v.Value, &saved)
		}
	}
	ticked := []config.ZoneConf{}
	seen := map[string]bool{}
	for _, t := range form[zoneField] {
		id, name, ok := strings.Cut(t, ":")
		if !ok || id == "" || name == "" {
			return refuse(zonesKey + ": a ticked zone must be <id>:<name>")
		}
		if !seen[id] {
			ticked = append(ticked, config.ZoneConf{ID: id, Name: name})
			seen[id] = true
		}
	}
	zones := []config.ZoneConf{}
	for _, z := range saved {
		for _, t := range ticked {
			if t == z {
				zones = append(zones, z)
			}
		}
	}
	for _, t := range ticked {
		kept := false
		for _, z := range zones {
			kept = kept || z == t
		}
		if !kept {
			zones = append(zones, t)
		}
	}
	b, err := json.Marshal(zones)
	if err != nil {
		return err
	}
	form[fieldPrefix+zonesKey] = []string{string(b)}
	return nil
}
