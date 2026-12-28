package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// VerifierKeyReplaced answers POST /v1/platform/nodes/{node}/verifier-key:
// the node, what its key was (verifier-key-missing or
// verifier-key-unreadable), how many apps had their token entries made
// again under the new key and how many entries that is, and how many
// tokens were left out (their secret is not set, or is no token): those
// answer 403 until the token is set. It names no app. Notice, when not
// empty, says the node is not composed yet (gate-pending), or, for a retry
// of a replacement that committed (Was empty then), that the key was
// replaced already.
type VerifierKeyReplaced struct {
	Node    string `json:"node"`
	Was     string `json:"was"`
	Apps    int    `json:"apps"`
	Entries int    `json:"entries"`
	Left    int    `json:"left"`
	Notice  string `json:"notice,omitempty"`
}

// keyNotComposed is what a replacement says when its node could not be
// composed after it committed.
const keyNotComposed = "the node is not composed yet: each poll of it tries again, and `sheerglass status` says `gate-pending` until then"

// regatedApp is one app's token entries on a node, made again under a new
// key, with its secrets as they were read (to see a set meanwhile).
type regatedApp struct {
	org, app string
	routes   map[string][]model.VerifyEntry
	before   []secrets.Masked
}

// ReplaceVerifierKey makes a new verifier key for the node named node, when
// the one it has can't be read or is gone, and makes every app's token
// entries on the node again from its tokens under it, then composes the
// node: the routes whose lists have a token are served again. A key that
// can be read is never replaced, and nothing replaces one by itself: an
// unreadable key is damage to look into, which a silent new key would hide.
// An operator's alone, never an agent's; audited in the platform log
// (node.verifier_key_replace, with counts only).
func (s *Service) ReplaceVerifierKey(ctx context.Context, a Actor, node string) (VerifierKeyReplaced, error) {
	if err := refuseAgent(a, "ReplaceVerifierKey"); err != nil {
		return VerifierKeyReplaced{}, err
	}
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return VerifierKeyReplaced{}, err
	}
	nodeID, err := s.st.NodeIDByName(ctx, node)
	if errors.Is(err, store.ErrNotFound) {
		return VerifierKeyReplaced{}, serviceErr(KindNotFound, "no node named %q", node)
	}
	if err != nil {
		return VerifierKeyReplaced{}, err
	}
	_, was, err := s.verifierKeyState(ctx, nodeID)
	if err != nil {
		return VerifierKeyReplaced{}, err
	}
	if was == "" {
		// A replacement that committed and could not compose the node is
		// done: its retry says so, and composes the node if it can now.
		if due, err := s.st.RecomposeDue(ctx, nodeID); err != nil {
			return VerifierKeyReplaced{}, err
		} else if due > 0 {
			res := VerifierKeyReplaced{Node: node, Notice: fmt.Sprintf("the verifier key of node %s can be read, so it is not replaced again (it was replaced already, or the node waited for another change), and ", node)}
			if err := s.keyRecompose(ctx, nodeID); err != nil {
				log.Printf("sheerglassd: api: recompose node %s, whose verifier key was replaced: %v", nodeID, err)
				res.Notice += keyNotComposed
				return res, nil
			}
			if err := s.st.ClearRecomposeDue(ctx, nodeID, due); err != nil {
				return VerifierKeyReplaced{}, err
			}
			res.Notice += "the node is composed now"
			return res, nil
		}
		return VerifierKeyReplaced{}, serviceErr(KindConflict,
			"the verifier key of node %s can be read: there is nothing to replace, and a key that can be read is never replaced", node)
	}
	key := make([]byte, verifierKeyLen)
	defer clear(key)
	for !slices.ContainsFunc(key, func(b byte) bool { return b != 0 }) {
		if _, err := rand.Read(key); err != nil {
			return VerifierKeyReplaced{}, err
		}
	}
	work, left, err := s.regateNode(ctx, nodeID, key)
	if err != nil {
		return VerifierKeyReplaced{}, err
	}
	res := VerifierKeyReplaced{Node: node, Was: was, Apps: len(work), Left: left}
	for _, w := range work {
		for _, es := range w.routes {
			res.Entries += len(es)
		}
	}
	def := s.settings.DefaultOrg()
	if h := s.beforeReplaceTx.Load(); h != nil {
		(*h)()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// The key as it was found: a deploy that made one meanwhile, or
		// another replacement, has hashes under it.
		if k, now, err := s.verifierKeyIn(ctx, s.systemScope(def).In(tx), nodeID); err != nil {
			return err
		} else if clear(k); now != was {
			return serviceErr(KindConflict, "the verifier key of node %s changed while it was being replaced; nothing was changed: see `sheerglass status`, and run it again if it still says %s", node, was)
		}
		if err := s.vault.Set(ctx, s.systemScope(def).In(tx), ingress.PlatformApp, verifierKeyName(nodeID),
			base64.RawURLEncoding.EncodeToString(key), a.Name); err != nil {
			return err
		}
		for _, w := range work {
			in := s.systemScope(w.org).In(tx)
			now, err := s.vault.List(ctx, in, w.app)
			if err != nil {
				return err
			}
			if !sameSetAt(now, w.before) {
				return serviceErr(KindConflict, "a secret of an app on node %s changed while its key was being replaced; nothing was changed: run it again", node)
			}
			if err := rewriteFragmentsOn(ctx, in, w.app, func(n string, f *model.Assignment) (bool, error) {
				if n != nodeID || f.Verify == nil {
					return false, nil
				}
				f.Verify = &model.VerifyTable{Routes: w.routes}
				return true, nil
			}); err != nil {
				return err
			}
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "node.verifier_key_replace",
			Target: nodeID, Data: map[string]any{"node": node, "was": was, "apps": res.Apps, "entries": res.Entries, "left": res.Left}})
		return err
	})
	if err != nil {
		return VerifierKeyReplaced{}, err
	}
	s.damagedSeen.Delete("verifier/" + nodeID)
	// A compose that read the old key and stores after the one below is
	// made again at the node's next poll.
	s.recomposeDue.Store(nodeID, true)
	if err := s.keyRecompose(ctx, nodeID); err != nil {
		log.Printf("sheerglassd: api: recompose node %s after its verifier key was replaced: %v", nodeID, err)
		s.markRecomposeDue(ctx, nodeID)
		res.Notice = keyNotComposed
	}
	return res, nil
}

// keyRecompose composes nodeID after its verifier key was replaced.
func (s *Service) keyRecompose(ctx context.Context, nodeID string) error {
	if h := s.beforeKeyRecompose.Load(); h != nil {
		if err := (*h)(); err != nil {
			return err
		}
	}
	_, err := s.recompose(ctx, []string{nodeID}, nil, false)
	return err
}

// regateNode makes, under key, the token entries of every app whose
// fragment on nodeID holds a verifier table, of every organisation the
// node serves, from the app's latest spec and its tokens as they are now.
// A token that is not set, or is no token, is left out (counted in left):
// its entry answers 403 until it is set. An app whose spec or fragment
// can't be read keeps no entry: its routes are carried closed. It reads
// the vault, so it runs before the transaction that writes.
func (s *Service) regateNode(ctx context.Context, nodeID string, key []byte) (work []regatedApp, left int, err error) {
	orgs, err := s.st.NodeGrants(ctx, nodeID)
	if err != nil {
		return nil, 0, err
	}
	orgs = append(orgs, s.settings.DefaultOrg())
	slices.Sort(orgs)
	for _, org := range slices.Compact(orgs) {
		sc := s.systemScope(org)
		rows, err := readableRows(nodeFragmentRows(ctx, sc, nodeID))
		if err != nil {
			return nil, 0, err
		}
		for _, r := range rows {
			var f model.Assignment
			if json.Unmarshal([]byte(r.fragment), &f) != nil || f.Verify == nil {
				continue
			}
			w := regatedApp{org: org, app: r.app, routes: map[string][]model.VerifyEntry{}}
			if w.before, err = s.vault.List(ctx, sc, r.app); err != nil {
				return nil, 0, err
			}
			raw, _, err := sc.LatestSpec(ctx, r.app)
			if err != nil {
				work = append(work, w)
				continue
			}
			sp, err := effectiveSpec(ctx, sc, r.app, raw)
			if err != nil {
				work = append(work, w)
				continue
			}
			for _, e := range ingress.ExposedDomains(sp) {
				for i, en := range e.List(sp) {
					if en.Token == "" || en.Tailnet { // as gateEntries
						continue
					}
					v, err := s.vault.Resolve(ctx, sc, r.app, en.Token)
					if errors.Is(err, store.ErrNotFound) || unreadable(err) || (err == nil && tokenValueRefusal(ownerOf(e).place(), en.Token, v) != "") {
						left++
						continue
					}
					if err != nil {
						return nil, 0, fmt.Errorf("%s of app %s: %w", ownerOf(e).entryText(i), r.app, err)
					}
					h := gateHeader(en)
					w.routes[e.Route.Domain] = append(w.routes[e.Route.Domain], model.VerifyEntry{
						Prefixes: slices.Clone(en.IPs), Header: h, Bearer: h == "Authorization",
						MAC: hex.EncodeToString(model.VerifyMAC(key, e.Route.Domain, h, v)), Secret: en.Token,
					})
				}
			}
			work = append(work, w)
		}
	}
	return work, left, nil
}

// sameSetAt reports whether a and b list the same secrets, each set at the
// same time.
func sameSetAt(a, b []secrets.Masked) bool {
	return slices.EqualFunc(a, b, func(x, y secrets.Masked) bool { return x.Name == y.Name && x.SetAt.Equal(y.SetAt) })
}

// handleReplaceVerifierKey answers POST /v1/platform/nodes/{node}/verifier-key.
func (s *Server) handleReplaceVerifierKey(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.ReplaceVerifierKey(r.Context(), p.as(r.Context()), r.PathValue("node"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ReplaceVerifierKey replaces the verifier key of node (by name) when it
// can't be read or is gone (operators only).
func (c *Client) ReplaceVerifierKey(ctx context.Context, node string) (VerifierKeyReplaced, error) {
	var out VerifierKeyReplaced
	_, err := c.do(ctx, http.MethodPost, "/v1/platform/nodes/"+seg(node)+"/verifier-key", c.Token, nil, &out)
	return out, err
}
