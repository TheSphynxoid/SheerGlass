package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// The encryption page: what is encrypted at rest on this box, and what is
// still to be done, with the one command that does each. The work itself is
// done by box commands (sheerglassd scrub, rotate-keys, bind-key,
// check-recovery-key), which need the machine's root or its state folder;
// their state is read here, alike for the API, the CLI and the UI. The view
// carries states and counts, never a key, a key id or a path.

// AtRestHost is what the server knows of its own machine for the
// encryption page (Options.AtRest). Zero: a server that knows nothing of
// it, as in tests: the key is taken to be in a file, no TPM.
type AtRestHost struct {
	// StateDir is the server's state folder, where an unfinished rotation of
	// the master key leaves its files ("": none looked for).
	StateDir string
	// KeyFrom is where this start's master key came from: masterkey.FromFile,
	// FromCredential or FromTPM ("" is a file).
	KeyFrom string
	// TPM is this machine's systemd version when it has a TPM 2.0, 0 without
	// one (masterkey.TPMSystemd); nil is none. It is asked once, with a
	// context of the server's, not a request's, which may be gone.
	TPM func(context.Context) int
	// KeyIDs are the ids of the master keys this start opened with (the key,
	// and a rotation's next key), which Status compares with root's note of
	// the key whose recovery key was last shown (UpdatePaths.RecoveryKey).
	KeyIDs []string
}

// EncryptionView answers GET /v1/platform/encryption.
type EncryptionView struct {
	// ScrubPending: plain text from before encryption is still in the state
	// database's file (or in a copy beside it), because the start could not
	// remove it. ScrubbedAt is when the file was written anew.
	ScrubPending bool       `json:"scrub_pending"`
	ScrubbedAt   *time.Time `json:"scrubbed_at,omitempty"`
	// RotationLeft is how many values are still under a data key rotated
	// out, and RotationSince when that rotation began (nil: none unfinished).
	RotationLeft  int64      `json:"rotation_left"`
	RotationSince *time.Time `json:"rotation_since,omitempty"`
	// RotationStuck: the server's last step of it found only values that
	// don't open, so it can't finish by itself.
	RotationStuck bool `json:"rotation_stuck"`
	// MasterRotation: a rotation of the master key is unfinished (rotate-keys
	// --master was stopped); upgrades are refused until it is finished.
	MasterRotation bool `json:"master_rotation"`
	// MasterKey is where the master key comes from: "file" (master.key, the
	// default), "credential" (a systemd credential) or "tpm" (bound to this
	// machine's TPM).
	MasterKey string `json:"master_key"`
	// TPM: this machine has a TPM 2.0 (/sys/class/tpm) and systemd 250 or
	// newer, so the key could be bound to it. TPMSystemd is that systemd's
	// version: bind-key tries first, and 252 to 254 can't do it.
	TPM        bool `json:"tpm"`
	TPMSystemd int  `json:"tpm_systemd,omitempty"`
	// OldBackups is how many upgrade backups from before encryption still
	// hold the database as plain text and a copy of the master key, waiting
	// for check-recovery-key.
	OldBackups int `json:"old_backups"`
	// UnkeyedNodes have no sealing key (an older agent): secrets bound for
	// them travel and are stored in their assignment as plain text.
	UnkeyedNodes []string `json:"unkeyed_nodes"`
	// Telemetry: sg-otel runs (telemetry is on). SocketNodes are the nodes
	// where it still has the Docker socket, so it can read every container's
	// env: by choice (SocketByChoice, telemetry.collector_docker_socket) or
	// until the node's agent measures the containers itself.
	Telemetry      bool     `json:"telemetry"`
	SocketNodes    []string `json:"socket_nodes"`
	SocketByChoice bool     `json:"socket_by_choice"`
	// CloudflareToken: a Cloudflare API token is set. UnmanagedZones is how
	// many zones it reaches that SheerGlass doesn't manage; -1 when that
	// could not be told.
	CloudflareToken bool `json:"cloudflare_token"`
	UnmanagedZones  int  `json:"unmanaged_zones"`
}

// staleAfter is how long a rotation may run before it is a warning: the
// server finishes one by itself, a batch a minute.
const staleAfter = 24 * time.Hour

// tpmOnce remembers the answer of AtRestHost.TPM.
type tpmOnce struct {
	once    sync.Once
	systemd int
}

// tpmProbeLimit bounds the probe (it runs systemctl --version).
const tpmProbeLimit = 30 * time.Second

// handleEncryption answers GET /v1/platform/encryption.
func (s *Server) handleEncryption(w http.ResponseWriter, r *http.Request, p principal) {
	v, err := s.Encryption(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// Encryption is what is encrypted at rest and what is left to do. Only an
// operator reads it, never an agent, never on the public listener: it
// speaks of the whole box. It changes nothing; the zones are asked of
// Cloudflare.
func (s *Service) Encryption(ctx context.Context, a Actor) (EncryptionView, error) {
	if err := needOperator(a); err != nil {
		return EncryptionView{}, err
	}
	if a.IsAgent() || IsPublic(ctx) {
		return EncryptionView{}, serviceErr(KindForbidden, "forbidden: the encryption of the box is shown to an operator, on the private listener")
	}
	v := EncryptionView{MasterKey: s.atRest.KeyFrom, UnkeyedNodes: []string{}, SocketNodes: []string{}}
	if v.MasterKey == "" {
		v.MasterKey = "file"
	}
	scrub, err := s.st.ScrubState(ctx)
	if err != nil {
		return EncryptionView{}, err
	}
	v.ScrubPending = scrub.Pending
	if !scrub.DoneAt.IsZero() {
		t := scrub.DoneAt.UTC()
		v.ScrubbedAt = &t
	}
	rot, err := s.st.RotationState(ctx)
	if err != nil {
		return EncryptionView{}, err
	}
	if rot.Rotated > 0 {
		t := rot.Since.UTC()
		v.RotationSince = &t
		if v.RotationLeft, err = s.st.RotationLeft(ctx); err != nil {
			return EncryptionView{}, err
		}
		v.RotationStuck = s.st.RotationStuck()
	}
	_, v.MasterRotation = s.masterRotation()
	if s.atRest.TPM != nil {
		s.tpm.once.Do(func() {
			// Not the request's context: a request that is gone would leave
			// "no TPM" until the next start.
			pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tpmProbeLimit)
			defer cancel()
			s.tpm.systemd = s.atRest.TPM(pctx)
		})
		if s.tpm.systemd >= 250 {
			v.TPM, v.TPMSystemd = true, s.tpm.systemd
		}
	}
	if s.updatePaths.OldBackups != "" {
		if n, err := upgrade.ReadOldBackupsNote(s.updatePaths.OldBackups); err == nil && n.Waiting > 0 {
			v.OldBackups = n.Waiting
		}
	}
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return EncryptionView{}, err
	}
	for _, n := range nodes {
		if n.PublicKey == "" {
			v.UnkeyedNodes = append(v.UnkeyedNodes, n.Name)
		}
	}
	def := s.settings.DefaultOrg()
	snap, err := s.snapshot(ctx, def)
	if err != nil {
		return EncryptionView{}, err
	}
	if tp := telemetryNode(snap, nodes); tp != nil {
		v.Telemetry = true
		stats, err := s.st.NodeStats(ctx, tp.nodeID)
		if err != nil {
			return EncryptionView{}, err
		}
		v.SocketByChoice = snap.Telemetry.CollectorSocket
		if v.SocketByChoice || !stats {
			v.SocketNodes = append(v.SocketNodes, tp.nodeName)
		}
	}
	if snap.Cloudflare.TokenSet {
		v.CloudflareToken = true
		v.UnmanagedZones = s.unmanagedZones(ctx, def, snap)
	}
	return v, nil
}

// zoneCount is the encryption page's count of zones the Cloudflare token
// reaches and SheerGlass doesn't manage, kept for a while: Cloudflare is not
// asked on every look at the page.
type zoneCount struct {
	mu   sync.Mutex
	snap any // the settings snapshot it was counted under
	at   time.Time
	n    int
}

// How long a count is kept, and how long Cloudflare may take to answer.
const (
	zoneCountFor     = 5 * time.Minute
	zoneCountFailFor = time.Minute
	zoneCountLimit   = 10 * time.Second
)

// unmanagedZones counts the zones the token reaches that aren't managed, -1
// when Cloudflare can't tell within zoneCountLimit. A new snapshot (a saved
// setting) counts again.
func (s *Service) unmanagedZones(ctx context.Context, org string, snap *settings.Snapshot) int {
	c := &s.zoneCount
	c.mu.Lock()
	defer c.mu.Unlock()
	keep := zoneCountFor
	if c.n < 0 {
		keep = zoneCountFailFor
	}
	if c.snap == any(snap) && s.now().Sub(c.at) < keep {
		return c.n
	}
	zctx, cancel := context.WithTimeout(ctx, zoneCountLimit)
	defer cancel()
	n := -1
	if zs, err := s.Zones(zctx, org); err == nil {
		n = 0
		for _, z := range zs.Zones {
			if !z.Managed {
				n++
			}
		}
	}
	if ctx.Err() == nil { // a request that is gone counts nothing
		c.snap, c.at, c.n = snap, s.now(), n
	}
	return n
}

// masterRotation says whether a rotation of the master key is unfinished,
// and since when its file has been there.
func (s *Service) masterRotation() (time.Time, bool) {
	if s.atRest.StateDir == "" {
		return time.Time{}, false
	}
	p, ok := upgrade.RotationUnfinished(s.atRest.StateDir)
	if !ok {
		return time.Time{}, false
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return time.Time{}, true
	}
	return fi.ModTime(), true
}

// atRestWarnings are Status's warnings of encryption at rest: the old plain
// text still in the database, and a rotation unfinished for over a day.
// Only an operator gets them, never on the public listener: only an
// operator can do what they say, on the box.
func (s *Service) atRestWarnings(ctx context.Context, a Actor) ([]Warning, error) {
	if !a.Operator || IsPublic(ctx) {
		return nil, nil
	}
	var out []Warning
	scrub, err := s.st.ScrubState(ctx)
	if err != nil {
		return nil, err
	}
	from := s.atRest.KeyFrom
	switch {
	case scrub.Pending && !scrub.DoneAt.IsZero():
		out = append(out, Warning{Kind: WarnScrubPending, Message: "Old copies of the state database beside it may still hold plain text from before v0.20.0, " +
			"which the server's start could not remove; the database itself holds none. On the box, run `" + scrubCommand(from) + "`"})
	case scrub.Pending && !scrub.NextTry.IsZero():
		out = append(out, Warning{Kind: WarnScrubPending, Message: "The state database still holds plain text from before v0.20.0, " +
			"which the server's starts could not remove (" + strconv.Itoa(scrub.Attempts) + " tries). The first start after " +
			scrub.NextTry.Local().Format("2 Jan 15:04") + " tries again by itself, unless an update started it; or, on the box, run `" + scrubCommand(from) + "`"})
	case scrub.Pending:
		out = append(out, Warning{Kind: WarnScrubPending, Message: "The state database still holds plain text from before v0.20.0, " +
			"which the server's start could not remove. The next start tries again by itself, unless an update started it; or, on the box, run `" + scrubCommand(from) + "`"})
	}
	now := s.now()
	rot, err := s.st.RotationState(ctx)
	if err != nil {
		return nil, err
	}
	switch {
	case rot.Rotated > 0 && s.st.RotationStuck():
		out = append(out, Warning{Kind: WarnRotationUnfinished, Message: "A rotation of the data keys is stuck: values under the old keys don't open, so those keys are kept. " +
			"On the box, run `" + rotateCommand(from) + "`: it names them"})
	case rot.Rotated > 0 && now.Sub(rot.Since) > staleAfter:
		out = append(out, Warning{Kind: WarnRotationUnfinished, Message: "A rotation of the data keys began " + rot.Since.Local().Format("2 Jan 15:04") +
			" and isn't finished. On the box, run `" + rotateCommand(from) + "`: it finishes it, or names the values that keep it"})
	}
	if m := s.notRecoveryKeys(); m != "" {
		out = append(out, Warning{Kind: WarnMasterKeyChanged, Message: m})
	}
	if since, ok := s.masterRotation(); ok && !since.IsZero() && now.Sub(since) > staleAfter {
		out = append(out, Warning{Kind: WarnRotationUnfinished, Message: "A rotation of the master key isn't finished, and upgrades are refused until it is. " +
			"On the box, run `" + rotateMasterCommand + "`"})
	}
	return out, nil
}

// notRecoveryKeys is what Status says when root's note names a master key
// whose recovery key was last shown that is none of the keys this start
// opened with; "" when it does, or nothing is known.
func (s *Service) notRecoveryKeys() string {
	if s.updatePaths.RecoveryKey == "" || len(s.atRest.KeyIDs) == 0 {
		return ""
	}
	n, err := upgrade.ReadRecoveryKeyNote(s.updatePaths.RecoveryKey)
	if err != nil {
		logOnce("sheerglassd: " + s.updatePaths.RecoveryKey + " is unreadable and ignored")
		return ""
	}
	if n.KeyID == "" || slices.Contains(s.atRest.KeyIDs, n.KeyID) {
		return ""
	}
	return "T" + upgrade.NotRecoveryKeys[1:]
}

// The box commands the page and the warnings name. With the key bound to
// the TPM only root opens it, so the commands are root's then.
const rotateMasterCommand = "sudo sheerglassd rotate-keys --master"

// asWho is how a command that opens the state database is run, for a key
// from keyFrom: as the server's user, or as root when the key is bound.
func asWho(keyFrom string) string {
	if keyFrom == "tpm" {
		return "sudo sheerglassd"
	}
	return "sudo -u sheerglass sheerglassd"
}

func scrubCommand(keyFrom string) string {
	return "sudo systemctl stop sheerglassd.socket sheerglassd && " + asWho(keyFrom) + " scrub; sudo systemctl start sheerglassd.socket sheerglassd"
}

func rotateCommand(keyFrom string) string { return asWho(keyFrom) + " rotate-keys" }

// agentsDoc is where a node's agent that lags is explained.
const agentsDoc = `See "Agents on other nodes" in docs/install.md`

// Topics of the facts, in the order they are shown.
const (
	FactDatabase       = "State database"
	FactDataKeys       = "Data keys"
	FactMasterRotation = "Master key rotation"
	FactMasterKey      = "Master key"
	FactOldBackups     = "Older upgrade backups"
	FactNodes          = "Secrets sent to nodes"
	FactSocket         = "Docker socket of sg-otel"
	FactCloudflare     = "Cloudflare token"
)

// Kinds of fact: what a person has to do about it.
const (
	FactDone    = "done"    // nothing to do
	FactTodo    = "todo"    // something to do: Do says what
	FactWaiting = "waiting" // SheerGlass does it, or it waits for an upgrade
	FactChoice  = "choice"  // a choice, shown with its default
	FactNotice  = "notice"  // a choice this machine offers, not a warning
)

// EncryptionFact is one line of the encryption page and of
// `sheerglass platform encryption`: a topic, its state in words, and the one
// command (or step) that finishes it.
type EncryptionFact struct {
	Topic string `json:"topic"`
	Kind  string `json:"kind"`
	State string `json:"state"`
	Do    string `json:"do,omitempty"`
}

// Facts is the view in words, the page's and the CLI's alike. now dates a
// rotation.
func (v EncryptionView) Facts(now time.Time) []EncryptionFact {
	var out []EncryptionFact
	add := func(topic, kind, state, do string) {
		out = append(out, EncryptionFact{Topic: topic, Kind: kind, State: state, Do: do})
	}
	switch {
	case v.ScrubPending && v.ScrubbedAt != nil:
		add(FactDatabase, FactTodo, "Encrypted, and the file holds no plain text from before v0.20.0, but old copies of it beside it may: the server's start could not remove them.",
			scrubCommand(v.MasterKey))
	case v.ScrubPending:
		add(FactDatabase, FactTodo, "Encrypted, but plain text from before v0.20.0 is still in the file: the server's start could not remove it.",
			scrubCommand(v.MasterKey))
	default:
		s := "Encrypted. No plain text from before v0.20.0 is left in the file."
		if v.ScrubbedAt != nil {
			s = "Encrypted. No plain text from before v0.20.0 is left in the file, written anew on " + v.ScrubbedAt.Local().Format("2 Jan 2006") + "."
		}
		add(FactDatabase, FactDone, s, "")
	}
	switch {
	case v.RotationSince != nil && v.RotationStuck:
		add(FactDataKeys, FactTodo, fmt.Sprintf("A rotation began on %s and is stuck: of the %d values still under the old keys, some don't open, so those keys are kept. "+
			"The command names them.", v.RotationSince.Local().Format("2 Jan 15:04"), v.RotationLeft), rotateCommand(v.MasterKey))
	case v.RotationSince != nil && now.Sub(*v.RotationSince) > staleAfter:
		add(FactDataKeys, FactTodo, fmt.Sprintf("A rotation began on %s and isn't finished: %d values are still under the old keys. "+
			"The command finishes it, or names the values that keep it.", v.RotationSince.Local().Format("2 Jan 15:04"), v.RotationLeft), rotateCommand(v.MasterKey))
	case v.RotationSince != nil:
		add(FactDataKeys, FactWaiting, fmt.Sprintf("A rotation is under way: %d values left. The server works through it by itself, "+
			"and tries again a minute after an error.", v.RotationLeft), "")
	default:
		add(FactDataKeys, FactDone, "No rotation is unfinished. New data keys are made whenever you choose, with "+rotateCommand(v.MasterKey)+" on the box.", "")
	}
	if v.MasterRotation {
		add(FactMasterRotation, FactTodo, "A rotation of the master key isn't finished. Upgrades are refused until it is.", rotateMasterCommand)
	}
	switch v.MasterKey {
	case "tpm":
		add(FactMasterKey, FactDone, "Bound to this machine's TPM, by choice: a copy of the disk alone doesn't open the database. "+
			"If the machine or its TPM is lost, the recovery key is the way back. `sudo sheerglassd bind-key --undo` puts the key back in a file.", "")
	case "credential":
		add(FactMasterKey, FactDone, "Given to the server by systemd, as a credential.", "")
	default:
		const file = "In master.key in the state folder, the default: whoever copies the whole disk can open the database."
		switch {
		case v.TPM && v.TPMSystemd > 0 && v.TPMSystemd < 255:
			add(FactMasterKey, FactNotice, file+fmt.Sprintf(" This machine has a TPM 2.0 and systemd %d, so the key may be bound to it, by choice. ", v.TPMSystemd)+
				"bind-key checks first whether this systemd can do it, and changes nothing if not: systemd 252 to 254 can't, 255 or newer can.", "sudo sheerglassd bind-key")
		case v.TPM:
			add(FactMasterKey, FactNotice, file+" This machine has a TPM 2.0 and systemd 255 or newer, so the key can be bound to it, by choice. "+
				"bind-key checks first whether this systemd can do it, and changes nothing if not. systemd needs the tpm2-tss libraries for it, "+
				"which a minimal or cloud image may lack: libtss2-rc0t64 on Ubuntu 24.04, libtss2-rc0 on Debian.", "sudo sheerglassd bind-key")
		default:
			add(FactMasterKey, FactChoice, file+" Binding it to a TPM is a choice on a machine that has one.", "")
		}
	}
	if v.OldBackups > 0 {
		add(FactOldBackups, FactTodo, fmt.Sprintf("%d upgrade backups from before v0.20.0 still hold the state database as plain text, with a copy of the master key. "+
			"With the recovery key at hand, the command checks it, encrypts them and removes those copies.", v.OldBackups), "sudo sheerglassd check-recovery-key")
	} else {
		add(FactOldBackups, FactDone, "No upgrade backup holds the state database as plain text.", "")
	}
	if len(v.UnkeyedNodes) > 0 {
		have, them, their := " have no sealing key (older agents)", "them", "their assignments"
		if len(v.UnkeyedNodes) == 1 {
			have, them, their = " has no sealing key (an older agent)", "it", "its assignment"
		}
		add(FactNodes, FactTodo, strings.Join(v.UnkeyedNodes, ", ")+have+": secrets bound for "+them+" travel and are stored in "+their+" unsealed. "+
			"A later release will send "+them+" no new secrets. Agents follow the server by themselves, so such a node is offline, or its agent can't upgrade itself.",
			agentsDoc)
	} else {
		add(FactNodes, FactDone, "Every node has a sealing key: secrets bound for a node are sealed to it.", "")
	}
	switch {
	case !v.Telemetry:
		add(FactSocket, FactDone, "sg-otel doesn't run: telemetry is off.", "")
	case len(v.SocketNodes) > 0 && v.SocketByChoice:
		add(FactSocket, FactChoice, "sg-otel on "+strings.Join(v.SocketNodes, ", ")+" has the Docker socket, by choice (telemetry.collector_docker_socket), "+
			"so it can read every container's env. The default is off: the agent measures the containers itself.", "")
	case len(v.SocketNodes) > 0:
		add(FactSocket, FactWaiting, "sg-otel on "+strings.Join(v.SocketNodes, ", ")+" still has the Docker socket, and can read every container's env, "+
			"until the node's agent is v0.20.0 or newer and measures the containers itself. Agents follow the server by themselves.", agentsDoc)
	default:
		add(FactSocket, FactDone, "sg-otel has no Docker socket: the agent measures the containers, the default. "+
			"telemetry.collector_docker_socket gives it back, by choice.", "")
	}
	switch {
	case !v.CloudflareToken:
	case v.UnmanagedZones < 0:
		add(FactCloudflare, FactNotice, "Whether the token reaches zones that SheerGlass doesn't manage couldn't be told: Cloudflare didn't list them.", "")
	case v.UnmanagedZones > 0:
		add(FactCloudflare, FactNotice, fmt.Sprintf("The token also reaches %d zones that SheerGlass doesn't manage: whoever reads it can change their records. "+
			"If that is on purpose, nothing is to do; the default is a token limited to the managed zones.", v.UnmanagedZones),
			"To limit it: Cloudflare's dashboard, My Profile, API Tokens")
	default:
		add(FactCloudflare, FactDone, "The token reaches only the zones SheerGlass manages.", "")
	}
	return out
}
