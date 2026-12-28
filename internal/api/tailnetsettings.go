package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// tailnetClaimed reports whether box, the default organisation's settings,
// configures the tailnet, so that its pair's network (tailnet.subnet) is
// claimed: no app may pin a network over it (checkBoundaries). Until then
// the subnet claims nothing, so that the default subnet, which arrives
// with the upgrade, refuses no pin that deployed before it. The tailnet is
// configured once its key is set.
// TODO(Task 15): or once sg-tailnet exists (its objects record).
func tailnetClaimed(box *settings.Snapshot) bool { return box != nil && box.Tailnet.AuthKeySet }

// tailnetScanDue reports whether a save of values, which makes proposed,
// is checked against the networks every organisation's apps have
// (tailnetSubnetOverlap): a save of tailnet.subnet, and once the tailnet
// is configured, a save of its key or of ingress.node.
func tailnetScanDue(values map[string]json.RawMessage, proposed *settings.Snapshot) bool {
	if _, ok := values["tailnet.subnet"]; ok {
		return true
	}
	_, key := values["tailnet.auth_key"]
	_, node := values["ingress.node"]
	return (key || node) && tailnetClaimed(proposed)
}

// tailnetSubnetOverlap is why subnet can't be the tailnet pair's network,
// "" when it can: a network of an app, of any organisation, on any node
// (the ingress may move, as checkBoundaries refuses a pin on every node)
// overlaps it. The refusal names the node, never the organisation, its
// app or its network, nor whose they are. An app's record that can't be
// read is refused too: its networks can't be told.
func (s *Service) tailnetSubnetOverlap(ctx context.Context, subnet string) (string, error) {
	tail, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", nil // Propose refuses it
	}
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return "", err
	}
	slices.SortFunc(nodes, func(a, b store.Node) int { return strings.Compare(a.Name, b.Name) })
	for _, n := range nodes {
		orgs, err := s.st.NodeGrants(ctx, n.ID)
		if err != nil {
			return "", err
		}
		orgs = append(orgs, s.settings.DefaultOrg())
		slices.Sort(orgs)
		for _, o := range slices.Compact(orgs) {
			rows, err := carriedNodeFragments(ctx, s.st, s.systemScope(o), n.ID)
			if err != nil {
				return "", err
			}
			for _, r := range rows {
				var f model.Assignment
				if r.damaged != nil || json.Unmarshal([]byte(r.fragment), &f) != nil {
					return fmt.Sprintf("tailnet.subnet %s can't be checked: the record of an app on node %s can't be read, so its networks can't be told; "+
						"the app's next deploy writes it again", tail, n.Name), nil
				}
				if slices.ContainsFunc(networkSubnets(f.Networks), func(p pinnedSubnet) bool { return p.prefix.Overlaps(tail) }) {
					return fmt.Sprintf("tailnet.subnet %s overlaps a network an app has on node %s; save another tailnet.subnet, "+
						"a private /29 apart from every app's network", tail, n.Name), nil
				}
			}
		}
	}
	return "", nil
}

// checkTailnetKey refuses a save that changes the control server a stored
// tailnet.auth_key would be sent to (tailnet.control_url, compared as
// settings.TailnetControlServer does) without giving a new key: whoever
// can change the settings but does not hold the key could otherwise have
// the box's tailnet node send it to a server of their own. cur is the
// snapshot the save replaces, proposed the one it makes. The refusal names
// the server the key was made for (a host and a port, which a URL of the
// setting may hold alone: no user, query or fragment).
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
