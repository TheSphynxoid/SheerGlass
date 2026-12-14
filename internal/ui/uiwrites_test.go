package ui

import (
	"slices"
	"strings"
	"testing"
)

// The UI does what the API does: TestParity checks that whatever the UI
// changes the API and the CLI can; TestEveryWriteHasAUIRoute the other way,
// that every service write is reached by some UI route, or is exempt with
// one of the reasons below.

// The reasons a service write has no UI route. An exemption names one of
// them and nothing else.
const (
	// The server, a node, an OAuth client or the upgrader calls it; a
	// person never does.
	exemptMachinery = "machinery the person never calls directly"
	// It returns a credential: a method that does is not exported to the
	// UI at all (AGENTS.md).
	exemptCredential = "a credential the UI must never show"
	// Only an agent calls it; the person's side of it is already in the UI.
	exemptAgentOnly = "an agent-only flow"
)

// uiExempt are the service writes no UI route reaches, each with its
// reason.
var uiExempt = map[string]string{
	"AutoUpdate":        exemptMachinery, // the server's own update check, on its schedule
	"ExchangeCode":      exemptMachinery, // the OAuth token endpoint: a client trades its code
	"JobTick":           exemptMachinery, // the server's job scheduler
	"PollDevice":        exemptMachinery, // the OAuth device flow: the client polls (the person consents at /device)
	"RecomposeStale":    exemptMachinery, // the server recomposes nodes whose assignment went stale
	"RecordSelfBackup":  exemptMachinery, // the server records its own database backup
	"RecordUpgrade":     exemptMachinery, // `sheerglassd upgrade` records the upgrade it ran
	"RefreshGrant":      exemptMachinery, // the OAuth token endpoint: a client refreshes its token
	"RegisterClient":    exemptMachinery, // OAuth dynamic client registration
	"RenamePrefixes":    exemptMachinery, // the server's live rename of an app's container prefix
	"ResealAll":         exemptMachinery, // the server reseals every node at start; no API route or CLI command calls it
	"RevokeOAuthToken":  exemptMachinery, // the OAuth revocation endpoint, for a client (a person revokes a grant: POST /grants/{id}/revoke)
	"SettleApps":        exemptMachinery, // the server settles apps' states
	"StartDevice":       exemptMachinery, // the OAuth device flow: the client asks for a code
	"SweepOAuth":        exemptMachinery, // the server sweeps expired OAuth codes and grants
	"RevealSecret":      exemptCredential,
	"RequestSecretFill": exemptAgentOnly, // an agent asks; the person types the value at POST /approvals/{id}/fill
}

// uiNotYet are the service writes whose UI is still being built: a
// temporary list, empty when the work is done.
var uiNotYet = map[string]bool{
	"AssignHost": true, "CopyOut": true, "DeleteOrg": true, "Deploy": true, "GrantNode": true, "Import": true,
	"RenameOrg": true, "RevokeNodeGrant": true, "SetBackupSecret": true, "SetPlatformSecret": true,
	"StartRun": true, "UnassignHost": true,
}

// Every service write (serviceWrites) is reached by a UI route, through
// the same reach analysis the route checks use, or is in uiExempt with one
// of the reasons. An exempt write the UI reaches fails, and so does an
// exempt name that is not a service write.
func TestEveryWriteHasAUIRoute(t *testing.T) {
	ix := uiIndex(t)
	reached := map[string][]string{}
	reach := func(from, start string) {
		for m, p := range ix.ReachesAll(start, serviceWrites) {
			if _, ok := reached[m]; !ok {
				reached[m] = append([]string{from}, p...)
			}
		}
	}
	// The route guard (UI.wrap) runs before every handler: what it calls
	// (a refusal's audit entry) the UI reaches too.
	reach("the route guard", "UI.wrap")
	for _, rt := range routes {
		reach(routeKey(rt.Route), "UI."+handlerName(rt.h))
	}
	for _, m := range serviceWrites {
		_, exempt := uiExempt[m]
		_, hit := reached[m]
		switch {
		case hit && exempt:
			t.Errorf("(*api.Service).%s: in uiExempt, but %s reaches it", m, strings.Join(reached[m], " → "))
		case hit && uiNotYet[m]:
			t.Errorf("(*api.Service).%s: in uiNotYet, but %s reaches it: take it off the list", m, strings.Join(reached[m], " → "))
		case !hit && !exempt && !uiNotYet[m]:
			t.Errorf("(*api.Service).%s: no UI route reaches it and it is not in uiExempt", m)
		}
	}
	reasons := []string{exemptMachinery, exemptCredential, exemptAgentOnly}
	for m, reason := range uiExempt {
		if !slices.Contains(serviceWrites, m) {
			t.Errorf("uiExempt %s: not a service write", m)
		}
		if !slices.Contains(reasons, reason) {
			t.Errorf("uiExempt %s: reason %q is not one of the exemption reasons", m, reason)
		}
	}
	for m := range uiNotYet {
		if !slices.Contains(serviceWrites, m) {
			t.Errorf("uiNotYet %s: not a service write", m)
		}
	}
}
