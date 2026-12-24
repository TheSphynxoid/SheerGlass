package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A node's key, and whose consent it needs. An organisation's secrets are
// sealed to a node's key only with that organisation's consent. A key the
// node proves with its previous one (a rotation, on the report path) carries
// the consent given to that one. A re-registration (a join token minted to
// replace the node) brings a key that nothing proves: the organisation whose
// token it was consents by minting it, and every other organisation granted
// the node must have an owner approve it (ApproveNodeKey). Until each has,
// nothing at all is sealed to the node, nor sent to it in the clear
// (store.ErrKeyHeld): it gets no new assignment, run or registry login and
// runs on as it last applied, for every organisation with apps there. A
// re-registration with no key, of a node that had one, is refused.
//
// A grant is the other way to a node's key: an operator's grant of a node to
// an organisation is held for that organisation's approval of the node's key
// as it is (or of its having none) unless that organisation's own join token
// registered the node (grantHold). Until an owner approves it, none of its
// apps is placed on the node (resolve.Place), nothing of its is composed
// there (compose fails closed on such fragments), and the node is sent
// nothing of its (unheldOrgs); the node goes on for the other organisations.
// A move grants its target the app's nodes unheld: an owner of the target
// makes it, and the app runs there already. It never carries a hold: another
// organisation's grant hold is not copied (store.GrantNode), and a move onto
// a node whose key awaits the target's approval, by its own grant or a
// re-registration, is refused until the target approves (moveKeyHeld).
//
// While an organisation's approval is awaited, of either kind, what the node
// is sent of that organisation is only the stop of a run (unheldOrgs). What
// the node sends (its reports, and the results of what it runs) is still
// taken.
//
// Every change of a node's key is audited in the platform log and in the log
// of every organisation granted the node, and raises node.key_changed to
// each. What an organisation reads of it names the node and key ids, never
// another organisation.

// keyChange is one change of nodeID's key: what the audit entries and the
// events say of it.
type keyChange struct {
	nodeID, nodeName string
	actor            string // who made it: the node, or the join token's organisation's
	action           string // node.key_replace, node.key_set, node.key_rotate
	oldKeyID         string // "" for none
	newKeyID         string // "" for none
	// tokenOrg is the organisation whose join token re-registered the node
	// ("" for a change the node proved).
	tokenOrg string
	// held lists the organisations whose approval of the new key is awaited.
	held []string
}

// noteKeyChange audits c in the platform log and in the log of every
// organisation granted the node, and raises node.key_changed to each, in tx.
func (s *Service) noteKeyChange(ctx context.Context, tx *store.Store, c keyChange) error {
	grants, err := tx.NodeGrants(ctx, c.nodeID)
	if err != nil {
		return err
	}
	log := s.log.In(tx)
	data := func(org string) map[string]any {
		d := map[string]any{"node": c.nodeName}
		if c.oldKeyID != "" {
			d["old_key_id"] = c.oldKeyID
		}
		if c.newKeyID != "" {
			d["new_key_id"] = c.newKeyID
		}
		switch {
		case org == platformOrg && c.tokenOrg != "":
			d["token_org"] = c.tokenOrg
			d["awaiting"] = len(c.held)
		case slices.Contains(c.held, org):
			d["approval"] = "awaited"
		case org == c.tokenOrg:
			d["approval"] = "this organisation's join token"
		}
		return d
	}
	if _, err := log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: c.actor, Action: c.action, Target: c.nodeID,
		Data: data(platformOrg)}); err != nil {
		return err
	}
	for _, org := range grants {
		if _, err := log.Append(ctx, audit.Entry{OrgID: org, Actor: c.actor, Action: c.action, Target: c.nodeID,
			Data: data(org)}); err != nil {
			return err
		}
		s.raise(ctx, tx, keyChangedEvent(org, c))
	}
	return nil
}

// keyChangedEvent is node.key_changed for org of c: critical when org's
// approval is awaited, a warning otherwise.
func keyChangedEvent(org string, c keyChange) notify.Event {
	e := notify.Event{Kind: notify.NodeKeyChanged, Org: org, Node: c.nodeID, NodeName: c.nodeName,
		Subject: c.newKeyID, Severity: notify.Warning}
	if e.Subject == "" {
		e.Subject = store.NoKeyHold
	}
	switch {
	case slices.Contains(c.held, org):
		e.Severity = notify.Critical
		e.Body = fmt.Sprintf("Node %s re-registered with a new key%s. Nothing is sealed to it, or sent to it, until an owner of this "+
			"organisation approves the key: if the change was yours, run `sheerglass nodes approve-key %s %s` or use the Nodes page. "+
			"If it wasn't, don't approve it, and tell the box's operators.", c.nodeName, keyText(c.newKeyID), c.nodeName, e.Subject)
	case c.action == "node.key_replace":
		e.Body = fmt.Sprintf("Node %s re-registered with a new key%s, with a join token of this organisation's.", c.nodeName, keyText(c.newKeyID))
	default:
		e.Body = fmt.Sprintf("The sealing key of node %s changed%s; the node proved the change with its previous key. "+
			"Check that the change was yours.", c.nodeName, keyText(c.newKeyID))
	}
	return e
}

// grantHeldEvent is node.key_changed for org, critical: node (nodeID) was
// granted to org, and its key, hold, awaits the approval of an owner of org.
func grantHeldEvent(org, nodeID, node, hold string) notify.Event {
	what := "its key " + hold + ", which another organisation's join token registered"
	if hold == store.NoKeyHold {
		what = "it with no key, so that values would reach it in the clear"
	}
	return notify.Event{Kind: notify.NodeKeyChanged, Org: org, Node: nodeID, NodeName: node, Subject: hold, Severity: notify.Critical,
		Body: fmt.Sprintf("Node %s was granted to this organisation. None of its apps is placed on it, and nothing of its is sealed or sent to it, "+
			"until an owner approves %s: if you asked for the node, run `sheerglass nodes approve-key %s %s` or use the Nodes page. "+
			"If you didn't, don't approve it, and tell the box's operators.", node, what, node, hold)}
}

func keyText(id string) string {
	if id == "" {
		return ""
	}
	return " (" + id + ")"
}

// NodeKeyApproval is the body of POST /v1/org/nodes/{node}/approve-key.
type NodeKeyApproval struct {
	// KeyID is the key id the approval is for: the node's key now, as the
	// node's status and the notification name it ("none" for a node that
	// re-registered with no key).
	KeyID string `json:"key_id"`
}

// ApproveNodeKey records the organisation's approval of the key node
// re-registered with, as keyID names it: once every organisation granted the
// node has approved it, what is stored for the node is sealed to it and the
// node is served again. It needs an owner (members.manage at organisation
// scope) who is a member, never an agent. A key that is not the one awaiting
// the organisation's approval, or a node that awaits none, is refused.
// Audited as node.key_approve in the organisation's log and the platform log,
// and in the log of every other organisation granted the node (naming none).
func (s *Service) ApproveNodeKey(ctx context.Context, a Actor, node, keyID string) error {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "ApproveNodeKey"); err != nil {
		return err
	}
	if err := needPerm(a, authz.MembersManage); err != nil {
		return err
	}
	if _, err := s.scope(ctx, a, authz.MembersManage); err != nil {
		return err
	}
	if err := s.requireMember(ctx, a, "ApproveNodeKey"); err != nil {
		return err
	}
	// What is stored for the node is then sealed to the new key
	// (needProof).
	if err := s.needProof(ctx, a); err != nil {
		return err
	}
	if keyID == "" || len(keyID) > 128 {
		return serviceErr(KindInvalid, "key_id is required: the key id the approval is for")
	}
	var nodeID string
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		id, err := tx.NodeIDByName(ctx, node)
		if errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindNotFound, "no node %q in this organisation", node)
		}
		if err != nil {
			return err
		}
		grants, err := tx.NodeGrants(ctx, id)
		if err != nil {
			return err
		}
		if !slices.Contains(grants, a.Org) {
			return serviceErr(KindNotFound, "no node %q in this organisation", node)
		}
		holds, err := tx.NodeKeyHolds(ctx, id)
		if err != nil {
			return err
		}
		want, ok := holds[a.Org]
		if !ok {
			return serviceErr(KindConflict, "node %s awaits no approval of its key from this organisation", node)
		}
		if want != keyID {
			return serviceErr(KindConflict, "node %s's key is %s now, not %s: look at it again before you approve it", node, want, keyID)
		}
		if err := tx.ApproveNodeKey(ctx, id, a.Org, keyID); err != nil {
			return err
		}
		delete(holds, a.Org)
		rest := len(holds)
		log := s.log.In(tx)
		if _, err := log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "node.key_approve", Target: id,
			Data: map[string]any{"node": node, "key_id": keyID}}); err != nil {
			return err
		}
		if _, err := log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "node.key_approve", Target: id,
			Data: map[string]any{"node": node, "key_id": keyID, "org": a.Org, "awaiting": rest}}); err != nil {
			return err
		}
		// Every other organisation on the node reads that it was approved,
		// and by none it is named.
		for _, g := range grants {
			if g == a.Org {
				continue
			}
			if _, err := log.Append(ctx, audit.Entry{OrgID: g, Actor: "sheerglass", Action: "node.key_approve", Target: id,
				Data: map[string]any{"node": node, "key_id": keyID, "approved_by": "another organisation"}}); err != nil {
				return err
			}
		}
		nodeID = id
		return nil
	})
	if err != nil {
		return err
	}
	// Sealed to the key now, once nothing awaits; a failure is retried by
	// the node's next poll, which seals before it serves. A hold that is
	// left (another organisation's) is said by Status.
	if err := s.resealNode(ctx, nodeID); err != nil && !errors.Is(err, store.ErrKeyHeld) {
		LogInternal("api", fmt.Errorf("node %s: reseal after its key was approved: %w", node, err))
	}
	return nil
}

// keyHeldWhy is the failure of a run of an organisation that has not approved
// its node's key: the run is never sent to the node.
const keyHeldWhy = "the node's key awaits this organisation's approval, and nothing of this organisation's is sent to it until an owner approves it"

// unheldOrgs is orgs (organisations granted node nodeID) less those whose
// approval of the node's key is awaited, a re-registration's or a grant's:
// what the node is sent of an organisation (its log reads, volume copies,
// backup and import requests, registry logins and audit heads) is sent only
// of these. A stop of a run is sent whatever the hold: it names the run's id
// alone, and keeps a run that the organisation stopped from going on.
func (s *Service) unheldOrgs(ctx context.Context, nodeID string, orgs []string) ([]string, map[string]bool, error) {
	holds, err := s.st.NodeKeyHolds(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	held := map[string]bool{}
	out := make([]string, 0, len(orgs))
	for _, o := range orgs {
		if _, ok := holds[o]; ok {
			held[o] = true
			continue
		}
		out = append(out, o)
	}
	return out, held, nil
}

// heldNodeWarnings are Status's warnings of org's nodes whose key awaits an
// approval: org's own (with what to run), or another's (the node is sent
// nothing). They name no other organisation.
func (s *Service) heldNodeWarnings(ctx context.Context, org string, nodes []NodeStatus) ([]Warning, error) {
	var out []Warning
	for _, n := range nodes {
		holds, err := s.st.NodeKeyHolds(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		if len(holds) == 0 {
			continue
		}
		grantHolds, err := s.st.NodeGrantHolds(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		if id, ok := holds[org]; ok {
			if _, ok := grantHolds[org]; ok {
				out = append(out, Warning{Kind: WarnNodeKeyHeld, Key: n.Name, Message: "Node " + n.Name + " was granted to this organisation, and its key (" + id +
					") awaits this organisation's approval: none of its apps is placed on it, and nothing of its is sealed or sent to it, until then. " +
					"If you asked for the node, run `sheerglass nodes approve-key " + n.Name + " " + id + "`; if you didn't, don't, and tell the box's operators"})
				continue
			}
			out = append(out, Warning{Kind: WarnNodeKeyHeld, Key: n.Name, Message: "Node " + n.Name + " re-registered with a new key (" + id +
				") that awaits this organisation's approval; nothing is sealed to it or sent to it until then, for any organisation with apps there. " +
				"If the change was yours, run `sheerglass nodes approve-key " + n.Name + " " + id + "`; if it wasn't, don't, and tell the box's operators"})
			continue
		}
		if len(holds) == len(grantHolds) {
			continue // another organisation's grant awaits it: the node goes on for this one
		}
		out = append(out, Warning{Kind: WarnNodeKeyHeld, Key: n.Name, Message: "Node " + n.Name +
			" re-registered with a new key that awaits another organisation's approval; nothing is sealed to it or sent to it until then"})
	}
	return out, nil
}

// handleApproveNodeKey answers POST /v1/org/nodes/{node}/approve-key
// (Service.ApproveNodeKey).
func (s *Server) handleApproveNodeKey(w http.ResponseWriter, r *http.Request, p principal) {
	var req NodeKeyApproval
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.ApproveNodeKey(r.Context(), p.as(r.Context()), r.PathValue("node"), req.KeyID); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
