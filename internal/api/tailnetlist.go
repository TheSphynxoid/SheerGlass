package api

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// A list's tailnet entries (spec.AllowEntry.Tailnet) let in devices of the
// box's own tailnet, through the ingress node's tailnet pair. The tailnet
// is the box's, as its host is (routes): only the default organisation's
// apps may name it, and any other organisation's deploy, override or
// agent's request that does is refused in one text, whoever asks.

// tailnetRefusedOutsideBoxOrg is that refusal. It names no organisation and
// tells nothing of the box's tailnet.
const tailnetRefusedOutsideBoxOrg = "an allow entry with tailnet lets in devices of the box's own tailnet: only the box's organisation may have one; remove tailnet from the list"

// tailnetDNSRefusal is why a's services, with the lists they are served
// with (the file's, or an override's), can't have their tailnet_dns: public
// needs every entry of the list to hold tailnet (spec.TailnetDNSRefusal).
// "" when each can.
func tailnetDNSRefusal(a *spec.App) string {
	if a == nil {
		return ""
	}
	for _, sn := range slices.Sorted(maps.Keys(a.Services)) {
		if e := a.Services[sn].Expose; e != nil {
			if msg := spec.TailnetDNSRefusal(sn, e, e.Allow); msg != "" {
				return msg
			}
		}
	}
	return ""
}

// tailnetStaysRefusal is the refusal of moving app, whose lists hold a
// tailnet entry (in its spec or an access override), out of the default
// organisation: only the box's organisation may have one, as only it may
// have routes (routesStayRefusal).
func tailnetStaysRefusal(app string) string {
	return fmt.Sprintf("app %q has an allow entry with tailnet, which lets in devices of the box's own tailnet, so it stays in the box's organisation: "+
		"remove tailnet from its lists (in its spec, and with `sheerglass access set` or `access clear` for an override) and deploy it before the move", app)
}

// tailnetUnreadStaysRefusal is the refusal of moving app out of the default
// organisation while the access overrides of its services unread can't be
// read: one of them may hold a tailnet entry, which only the box's
// organisation may have.
func tailnetUnreadStaysRefusal(app string, unread []string) string {
	return fmt.Sprintf("the access override of service %s of app %q can't be read, and may let in devices of the box's own tailnet, which only the box's organisation may: "+
		"set who may reach it again (`sheerglass access set`) or go back to the spec file's (`sheerglass access clear`) before the move", strings.Join(unread, ", "), app)
}
