package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// errKeyMoved: the node's stored key changed between the proof check and the write.
var errKeyMoved = errors.New("node key changed")

// Proof of possession for a key rotation. A node's first key is taken as it
// comes (trust on first use); a later key is taken only from a node that
// shows it holds the current one. A node that asks for it (rotate=1 on its
// poll) is answered with a random nonce sealed to its current key, bound to
// the node, in KeyChallengeHeader; the agent opens it and sends the nonce
// back with the new key (Report.KeyProof). A nonce is good for keyChallengeTTL
// and for one use. They are kept in memory only: after a restart the agent
// asks again at its next poll.

// KeyChallengeHeader carries the sealed challenge on a poll's answer.
const KeyChallengeHeader = "Sheerglass-Key-Challenge"

// rotateQuery is the poll query key (value "1") of a node with a staged key.
const rotateQuery = "rotate"

// keyChallengeTTL is how long an issued challenge may be answered.
const keyChallengeTTL = 10 * time.Minute

// maxKeyChallenges bounds the challenges held for one node.
const maxKeyChallenges = 4

// ErrKeyProofRequired is what a refused rotation says (never more: no key, no
// nonce). The agent recognises the refusal by this text.
const ErrKeyProofRequired = "a new node key needs a proof of possession of the current key; run the agent so it can answer a challenge, or re-register the node with a join token (--replace)"

type keyChallenge struct {
	nonce   string
	keyID   string // the key it was sealed to: good only while that is the node's key
	expires time.Time
}

// keyChallenges holds the outstanding challenges, by node.
type keyChallenges struct {
	mu sync.Mutex
	by map[string][]keyChallenge
}

// issue makes a challenge for node key and returns its nonce.
func (c *keyChallenges) issue(key, keyID string, now time.Time) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	n := base64.StdEncoding.EncodeToString(b[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.by == nil {
		c.by = map[string][]keyChallenge{}
	}
	live := c.by[key][:0:0]
	for _, ch := range c.by[key] {
		if now.Before(ch.expires) {
			live = append(live, ch)
		}
	}
	if len(live) >= maxKeyChallenges {
		live = live[len(live)-maxKeyChallenges+1:]
	}
	c.by[key] = append(live, keyChallenge{nonce: n, keyID: keyID, expires: now.Add(keyChallengeTTL)})
	return n, nil
}

// consume reports whether proof answers an unexpired challenge of node key,
// and spends it.
func (c *keyChallenges) consume(key, keyID, proof string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	found := -1
	list := c.by[key]
	for i, ch := range list {
		// Every one is compared, so timing does not tell which matched.
		if subtle.ConstantTimeCompare([]byte(ch.nonce), []byte(proof)) == 1 && ch.keyID == keyID && now.Before(ch.expires) {
			found = i
		}
	}
	if found < 0 {
		return false
	}
	c.by[key] = append(list[:found:found], list[found+1:]...)
	return true
}

// forget drops node key's challenges (its key changed or was replaced).
func (c *keyChallenges) forget(key string) {
	c.mu.Lock()
	delete(c.by, key)
	c.mu.Unlock()
}

// setChallenge puts a sealed challenge on a poll's answer when the node has a
// key and asked for one. A failure is logged by node id and the poll goes on
// without one.
func (s *Service) setChallenge(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.URL.Query().Get(rotateQuery) != "1" {
		return
	}
	pub, ok, err := currentNodeKey(r.Context(), s.st, nodeID)
	if err != nil || !ok {
		return
	}
	nonce, err := s.challenges.issue(nodeKey(nodeID), seal.KeyID(pub), s.now())
	if err != nil {
		log.Printf("sheerglassd: node %s: cannot make a key challenge", nodeID)
		return
	}
	sealed, err := seal.Seal(pub, seal.ChallengeBinding(nodeID), seal.ChallengeName, nonce)
	if err != nil {
		log.Printf("sheerglassd: node %s: cannot seal a key challenge", nodeID)
		return
	}
	w.Header().Set(KeyChallengeHeader, sealed)
}

// acceptKey decides whether a report may carry newKey: the first key of a
// node, or the key it already has, always; a different one only with a valid
// proof, which is spent. Otherwise it answers 400 and audits the refusal
// (key ids only), and ok is false.
func (s *Server) acceptKey(w http.ResponseWriter, r *http.Request, p principal, newKey seal.PublicKey, proof string) (approvedOld string, ok bool) {
	ctx := r.Context()
	_, oldID, err := s.st.NodeKey(ctx, p.nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return "", false
	}
	newID := seal.KeyID(newKey)
	if oldID == "" || oldID == newID {
		return oldID, true
	}
	if proof != "" && s.challenges.consume(nodeKey(p.nodeID), oldID, proof, s.now()) {
		return oldID, true
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: p.actor(), Action: "node.key_rotate_refused",
		Target: p.nodeID, Data: map[string]any{"old_key_id": oldID, "new_key_id": newID}}); err != nil {
		internalError(w, err)
		return "", false
	}
	writeErrorCode(w, http.StatusBadRequest, CodeKeyProofRequired, ErrKeyProofRequired)
	return "", false
}
