package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

// The node's key pair and sealed secrets. The control plane seals every
// secret value to the node's public key (package seal); the agent opens
// them just before they reach the runtime. Opened values live only in the
// clone handed to the runtime: the assignment the agent keeps and persists
// stays sealed, and nothing here puts a value, or a key, in an error or a
// log line. An error names containers, env names and key ids.

// Key files in the state dir. node.key is the key the node opens with and
// reports; rotate-key stages a new one in node.key.next, and the old one is
// kept as node.key.prev until an assignment sealed to the new one is applied.
const (
	KeyFile     = "node.key"
	KeyNextFile = "node.key.next"
	KeyPrevFile = "node.key.prev"
)

// loadKeys loads the ring from the state dir, creating node.key when there
// is none (an agent upgraded from before sealing). created says it did. A
// current key that exists but cannot be used is an error, never replaced. A
// staged or retired key that cannot be used is logged (by path) and left out.
func loadKeys(dir string, logf func(string, ...any)) (ring *seal.KeyRing, created bool, err error) {
	cur, created, err := seal.LoadOrCreate(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, false, err
	}
	ring = &seal.KeyRing{Current: cur}
	// A staged key that is the current one already (a crash after the
	// switch) is not staged any more.
	if k, err := seal.Load(filepath.Join(dir, KeyNextFile)); err == nil && k.KeyID() == cur.KeyID() {
		_ = os.Remove(filepath.Join(dir, KeyNextFile))
	}
	for _, p := range []struct {
		file string
		into **seal.KeyPair
	}{{KeyNextFile, &ring.Next}, {KeyPrevFile, &ring.Prev}} {
		k, err := seal.Load(filepath.Join(dir, p.file))
		switch {
		case err == nil:
			*p.into = k
		case errors.Is(err, os.ErrNotExist):
		default:
			logf("sheerglass-agent: %v; ignoring it", err)
		}
	}
	return ring, created, nil
}

// RotateKey stages a new key pair in <stateDir>/node.key.next and returns its
// key id. The node must have a key already (join or run made it): the
// control plane takes a new key only with proof of the current one. A
// staged key is never replaced. The running agent reports the new key at its next poll;
// a stopped one at its next start.
func RotateKey(stateDir string) (keyID string, err error) {
	if _, err := seal.Load(filepath.Join(stateDir, KeyFile)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("there is no node key in %s to rotate; join or run this agent first", stateDir)
		}
		return "", err
	}
	// A rotation's retired key is kept until an assignment sealed to the new
	// key is kept; staging another now could leave nothing that opens it.
	if _, err := os.Stat(filepath.Join(stateDir, KeyPrevFile)); err == nil {
		return "", fmt.Errorf("a previous rotation is still finishing (%s exists); try again after the node has applied its next assignment", filepath.Join(stateDir, KeyPrevFile))
	}
	// The server may be sealing to a staged key already; replacing it
	// would strand what is sealed to it.
	if _, err := os.Stat(filepath.Join(stateDir, KeyNextFile)); err == nil {
		return "", fmt.Errorf("a rotation is already staged in %s; the running agent switches to it when the control plane has re-sealed this node's assignment, and the file then goes", filepath.Join(stateDir, KeyNextFile))
	}
	k, err := seal.GenerateKey()
	if err != nil {
		return "", err
	}
	if err := seal.Save(filepath.Join(stateDir, KeyNextFile), k); err != nil {
		return "", err
	}
	return k.KeyID(), nil
}

// promoteKey makes the staged key current once an assignment sealed to it is
// applied: the old current key goes to node.key.prev (kept until the next
// rotation), the staged one is saved as node.key and node.key.next goes. The
// files are written in an order a crash leaves loadable: the retired key is
// saved before the new current replaces it, and the staged file is removed
// last (a repeated promotion at the next start is harmless).
func promoteKey(dir string, ring *seal.KeyRing) (*seal.KeyRing, error) {
	if ring.Next == nil {
		return ring, nil
	}
	if ring.Current != nil {
		if err := seal.Save(filepath.Join(dir, KeyPrevFile), ring.Current); err != nil {
			return ring, err
		}
	}
	if err := seal.Save(filepath.Join(dir, KeyFile), ring.Next); err != nil {
		return ring, err
	}
	if err := os.Remove(filepath.Join(dir, KeyNextFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ring, err
	}
	return &seal.KeyRing{Current: ring.Next, Prev: ring.Current}, nil
}

// ring is the agent's keys; none (an Agent built without Run) opens nothing.
// A KeyRing is never changed once set (setKeys replaces it), so a goroutine
// that opened a value (a run's pull login) never meets a half-switched ring.
func (a *Agent) ring() *seal.KeyRing {
	a.keysMu.RLock()
	defer a.keysMu.RUnlock()
	if a.keys == nil {
		return &seal.KeyRing{}
	}
	return a.keys
}

func (a *Agent) setKeys(r *seal.KeyRing) {
	a.keysMu.Lock()
	a.keys = r
	a.keysMu.Unlock()
}

// needsOpening reports whether as holds any sealed value: the verifier's
// key always is.
func needsOpening(as *model.Assignment) bool {
	if as.Verify != nil {
		return true
	}
	for i := range as.Containers {
		if len(as.Containers[i].Sealed) > 0 {
			return true
		}
	}
	for i := range as.Backups {
		for _, t := range as.Backups[i].Targets {
			if t.PasswordSealed {
				return true
			}
		}
	}
	return false
}

// cannotOpen is the error for values the ring cannot open: names only.
type cannotOpen struct {
	what []string // "container NAME env VAR", "backup target NAME password"
	keys string   // the key id the assignment is sealed to, if known
}

func (e *cannotOpen) Error() string {
	msg := "cannot open sealed " + strings.Join(e.what, ", ")
	if e.keys != "" {
		msg += " (sealed to key " + e.keys + ")"
	}
	return msg
}

// openContainer opens the values c names in Sealed, in place: c.Env is
// replaced by a copy holding them, and Sealed is cleared. Only a name listed
// in Sealed is opened (a value that merely looks sealed is not). Failures
// are collected by env name.
func (a *Agent) openContainer(c *model.Container) (failed []string) {
	if len(c.Sealed) == 0 {
		return nil
	}
	env := maps.Clone(c.Env)
	for _, n := range c.Sealed {
		sv, ok := env[n]
		if !ok {
			failed = append(failed, fmt.Sprintf("container %s env %s", c.Name, n))
			continue
		}
		v, err := a.ring().Open(c.Name, n, sv)
		if err != nil {
			failed = append(failed, fmt.Sprintf("container %s env %s", c.Name, n))
			continue
		}
		env[n] = v
	}
	if len(failed) == 0 {
		c.Env, c.Sealed = env, nil
	}
	return failed
}

// openAssignment returns a copy of as with every sealed value opened (env
// values named in Sealed, backup target passwords); as is not changed. An
// assignment with nothing sealed is returned as it is. If any value cannot be
// opened, the error names where and nothing is returned.
func (a *Agent) openAssignment(as *model.Assignment) (*model.Assignment, error) {
	if !needsOpening(as) {
		return as, nil
	}
	out := *as
	out.Containers = make([]model.Container, len(as.Containers))
	copy(out.Containers, as.Containers)
	var failed []string
	for i := range out.Containers {
		failed = append(failed, a.openContainer(&out.Containers[i])...)
	}
	out.Backups = make([]model.BackupJob, len(as.Backups))
	copy(out.Backups, as.Backups)
	for i := range out.Backups {
		out.Backups[i].Targets = append([]model.BackupTarget(nil), as.Backups[i].Targets...)
		for j := range out.Backups[i].Targets {
			t := &out.Backups[i].Targets[j]
			if !t.PasswordSealed {
				continue
			}
			v, err := a.ring().Open(seal.BackupBinding(t.Name), seal.BackupPasswordName, t.Password)
			if err != nil {
				failed = append(failed, fmt.Sprintf("backup target %s password", t.Name))
				continue
			}
			t.Password, t.PasswordSealed = v, false
		}
	}
	// The verifier's key is opened here only to know it opens: the copy for
	// the runtime keeps it sealed, and syncVerifier opens it again for the
	// verifier alone.
	if as.Verify != nil {
		if key, err := a.openVerifierKey(as.Verify); err != nil {
			failed = append(failed, "verifier key")
		} else {
			clear(key)
		}
	}
	if len(failed) > 0 {
		return nil, &cannotOpen{what: failed, keys: as.SealedTo}
	}
	return &out, nil
}

// openVerifierKey is t's HMAC key, opened: verifyKeyLen bytes, not all
// zero, written as hex inside its sealed value. A key that is not sealed
// is refused, never used: one sent in the clear would be kept in the
// clear (the persisted assignment). The error names nothing but the key.
func (a *Agent) openVerifierKey(t *model.VerifyTable) ([]byte, error) {
	if !t.KeySealed || !strings.HasPrefix(t.Key, seal.Prefix) {
		return nil, errors.New("the verifier's key is not sealed")
	}
	v, err := a.ring().Open(seal.VerifierBinding, seal.VerifierKeyName, t.Key)
	if err != nil {
		return nil, errors.New("cannot open the verifier's sealed key")
	}
	key, err := hex.DecodeString(v)
	if err != nil || len(key) != verifyKeyLen {
		clear(key)
		return nil, errors.New("the verifier's key is not 32 bytes")
	}
	if !usableKey(key) {
		// 32 zero bytes is a key never filled in (an empty read, say):
		// each MAC would be a plain hash of its token.
		return nil, errors.New("the verifier's key is all zero")
	}
	return key, nil
}

// openRegistryAuth returns a copy of r with its password opened (nil stays
// nil). The error names nothing but the registry host.
func (a *Agent) openRegistryAuth(r *model.RegistryAuth) (*model.RegistryAuth, error) {
	if r == nil || !r.Sealed {
		return r, nil
	}
	v, err := a.ring().Open(seal.RegistryContainer, seal.RegistryPasswordName, r.Password)
	if err != nil {
		return nil, fmt.Errorf("cannot open the sealed registry login for %s", r.Host)
	}
	out := *r
	out.Password, out.Sealed = v, false
	return &out, nil
}

// openRunContainer opens the sealed env of a run's container in place, bound
// to the container's own name. The error names the container and the env
// names only.
func (a *Agent) openRunContainer(c *model.Container) error {
	if failed := a.openContainer(c); len(failed) > 0 {
		return &cannotOpen{what: failed}
	}
	return nil
}

// reportKey is the key a report carries, and the proof with it. While a new
// key is staged: it and the proof of the server's last challenge, or nothing
// (the server holds the old one until it is shown the proof). Otherwise the
// current key, unless the server refused it.
func (a *Agent) reportKey() (pub, proof string) {
	if a.keys == nil || a.keys.Current == nil {
		return "", ""
	}
	if a.keys.Next != nil {
		if a.keyProof == "" {
			// The server holds no key for this node (it answered the request
			// for a challenge with none): the current key is the first key,
			// taken on trust, and the rotation goes on from there.
			if a.noChallenge && !a.keyAcked && !a.keyRefused {
				return seal.EncodePublic(a.keys.Current.Public), ""
			}
			return "", ""
		}
		return seal.EncodePublic(a.keys.Next.Public), a.keyProof
	}
	if a.keyRefused {
		return "", ""
	}
	return seal.EncodePublic(a.keys.Current.Public), ""
}

// keyDue reports whether a report is due for a staged key: the server has
// answered with a challenge and the proof is in hand. (A key made at start is
// sent with the first report there is; one report more is not made for it.)
func (a *Agent) keyDue() bool {
	pub, proof := a.reportKey()
	return pub != "" && (proof != "" || (a.keys.Next != nil && a.noChallenge))
}

// takeChallenge opens the server's key challenge (a nonce sealed to the key
// the server holds for this node) and keeps the answer for the next report.
// Only an agent with a staged key uses it.
func (a *Agent) takeChallenge(sealed string) {
	if sealed == "" || a.keys == nil || a.keys.Next == nil {
		return
	}
	v, err := a.keys.Open(seal.ChallengeBinding(a.NodeID), seal.ChallengeName, sealed)
	if err != nil {
		a.logf("sheerglass-agent: cannot open the server's key challenge; the new key is not sent")
		return
	}
	a.keyProof = v
}

// promoteFor makes the staged key current when as, the assignment now
// persisted, is sealed to it, keeping the old key as node.key.prev until the
// caller has applied as (dropRetiredKey). It reports whether a key was
// promoted. A failure leaves the key files as they were and is logged.
func (a *Agent) promoteFor(as *model.Assignment) bool {
	if a.keys == nil || a.keys.Next == nil || as == nil || as.SealedTo != a.keys.Next.KeyID() {
		return false
	}
	ring, err := promoteKey(a.StateDir, a.keys)
	if err != nil {
		a.logf("sheerglass-agent: switching to the new node key %s: %v", as.SealedTo, err)
		return false
	}
	a.setKeys(ring)
	a.logf("sheerglass-agent: now using node key %s", as.SealedTo)
	return true
}

// promoteStaged makes the staged key current once the control plane has
// taken it (pub, its public key, was accepted with a proof).
func (a *Agent) promoteStaged(pub string) {
	if a.keys == nil || a.keys.Next == nil || seal.EncodePublic(a.keys.Next.Public) != pub {
		return
	}
	ring, err := promoteKey(a.StateDir, a.keys)
	if err != nil {
		a.logf("sheerglass-agent: switching to the new node key: %v", err)
		return
	}
	a.setKeys(ring)
	a.logf("sheerglass-agent: the control plane took the new node key %s", ring.Current.KeyID())
	if a.current == nil {
		// No assignment is held, so nothing is sealed to the old key and
		// nothing would ever retire it: drop it now, or rotate-key would
		// refuse for good.
		a.dropRetiredKey()
	}
}

// dropRetiredKeyFor deletes node.key.prev and forgets it once as, the
// assignment kept, is sealed to the current key: nothing needs the old one.
func (a *Agent) dropRetiredKeyFor(as *model.Assignment) {
	if a.keys == nil || a.keys.Prev == nil || a.keys.Current == nil || as == nil || as.SealedTo != a.keys.Current.KeyID() {
		return
	}
	a.dropRetiredKey()
}

// dropRetiredKey deletes node.key.prev and forgets it.
func (a *Agent) dropRetiredKey() {
	if a.keys == nil || a.keys.Prev == nil {
		return
	}
	if err := os.Remove(filepath.Join(a.StateDir, KeyPrevFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.logf("sheerglass-agent: removing %s: %v", KeyPrevFile, err)
		return
	}
	a.setKeys(&seal.KeyRing{Current: a.keys.Current, Next: a.keys.Next})
}

// keyUnacked reports whether the current key has not yet reached the control
// plane and may be sent now.
func (a *Agent) keyUnacked() bool {
	pub, _ := a.reportKey()
	return pub != "" && !a.keyAcked
}

// refreshStaged picks up a key staged by rotate-key while the agent runs.
func (a *Agent) refreshStaged() {
	ring := a.ring()
	if ring.Next != nil || ring.Current == nil {
		return
	}
	k, err := seal.Load(filepath.Join(a.StateDir, KeyNextFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && !a.stagedBad {
			a.stagedBad = true
			a.logf("sheerglass-agent: %v; ignoring it", err)
		}
		return
	}
	if k.KeyID() == ring.Current.KeyID() {
		return
	}
	a.setKeys(&seal.KeyRing{Current: ring.Current, Next: k, Prev: ring.Prev})
	a.logf("sheerglass-agent: a new node key %s is staged; asking the control plane to take it", k.KeyID())
}

// RegistryLogin asks the control plane for org's registry login for image
// and returns it opened; nil when there is none. own says whether the
// node's own login and images may serve the pull. The docker runtime's
// PullLogin is this.
func (a *Agent) RegistryLogin(ctx context.Context, image, org string) (*model.RegistryAuth, bool, error) {
	r, own, err := a.Client.RegistryLogin(ctx, a.NodeID, image, org)
	if err != nil || r == nil {
		return r, own, err
	}
	l, err := a.openRegistryAuth(r)
	if err == nil && l != nil {
		a.notePullPassword(l.Password) // Docker's text about the pull may quote it
	}
	return l, own, err
}
