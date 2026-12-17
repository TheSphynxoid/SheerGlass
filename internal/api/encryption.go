package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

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
	// TPM says whether this machine has a TPM 2.0 and a systemd that loads
	// encrypted credentials (250 or newer); nil is no. It is asked once.
	TPM func(context.Context) bool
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
	// MasterRotation: a rotation of the master key is unfinished (rotate-keys
	// --master was stopped); upgrades are refused until it is finished.
	MasterRotation bool `json:"master_rotation"`
	// MasterKey is where the master key comes from: "file" (master.key, the
	// default), "credential" (a systemd credential) or "tpm" (bound to this
	// machine's TPM).
	MasterKey string `json:"master_key"`
	// TPM: this machine has a TPM 2.0 (/sys/class/tpm) and systemd 250 or
	// newer, so the key could be bound to it.
	TPM bool `json:"tpm"`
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
	once sync.Once
	has  bool
}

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
	}
	_, v.MasterRotation = s.masterRotation()
	if s.atRest.TPM != nil {
		s.tpm.once.Do(func() { s.tpm.has = s.atRest.TPM(ctx) })
		v.TPM = s.tpm.has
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
		v.UnmanagedZones = -1
		if zs, err := s.Zones(ctx, def); err == nil {
			v.UnmanagedZones = 0
			for _, z := range zs.Zones {
				if !z.Managed {
					v.UnmanagedZones++
				}
			}
		}
	}
	return v, nil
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
	if scrub.Pending {
		out = append(out, Warning{Kind: WarnScrubPending, Message: "The state database still holds plain text from before v0.20.0, " +
			"which the server's start could not remove. On the box, run `" + scrubCommand + "`"})
	}
	now := s.now()
	rot, err := s.st.RotationState(ctx)
	if err != nil {
		return nil, err
	}
	if rot.Rotated > 0 && now.Sub(rot.Since) > staleAfter {
		out = append(out, Warning{Kind: WarnRotationUnfinished, Message: "A rotation of the data keys began " + rot.Since.Local().Format("2 Jan 15:04") +
			" and isn't finished. On the box, run `" + rotateCommand + "`: it finishes it, or names the values that keep it"})
	}
	if since, ok := s.masterRotation(); ok && !since.IsZero() && now.Sub(since) > staleAfter {
		out = append(out, Warning{Kind: WarnRotationUnfinished, Message: "A rotation of the master key isn't finished, and upgrades are refused until it is. " +
			"On the box, run `" + rotateMasterCommand + "`"})
	}
	return out, nil
}

// The box commands the page and the warnings name.
const (
	scrubCommand        = "sudo systemctl stop sheerglassd.socket sheerglassd && sudo -u sheerglass sheerglassd scrub; sudo systemctl start sheerglassd.socket sheerglassd"
	rotateCommand       = "sudo -u sheerglass sheerglassd rotate-keys"
	rotateMasterCommand = "sudo sheerglassd rotate-keys --master"
)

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
	if v.ScrubPending {
		add(FactDatabase, FactTodo, "Encrypted, but plain text from before v0.20.0 is still in the file, or in a copy beside it: the server's start could not remove it.",
			scrubCommand)
	} else {
		s := "Encrypted. No plain text from before v0.20.0 is left in the file."
		if v.ScrubbedAt != nil {
			s = "Encrypted. No plain text from before v0.20.0 is left in the file, written anew on " + v.ScrubbedAt.Local().Format("2 Jan 2006") + "."
		}
		add(FactDatabase, FactDone, s, "")
	}
	switch {
	case v.RotationSince != nil && now.Sub(*v.RotationSince) > staleAfter:
		add(FactDataKeys, FactTodo, fmt.Sprintf("A rotation began on %s and isn't finished: %d values are still under the old keys. "+
			"The command finishes it, or names the values that keep it.", v.RotationSince.Local().Format("2 Jan 15:04"), v.RotationLeft), rotateCommand)
	case v.RotationSince != nil:
		add(FactDataKeys, FactWaiting, fmt.Sprintf("A rotation is under way: %d values left. The server finishes it by itself, a batch a minute.", v.RotationLeft), "")
	default:
		add(FactDataKeys, FactDone, "No rotation is unfinished. New data keys are made whenever you choose, with "+rotateCommand+" on the box.", "")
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
		if v.TPM {
			add(FactMasterKey, FactNotice, file+" This machine has a TPM 2.0 and systemd 250 or newer, so the key can be bound to it, by choice. "+
				"bind-key checks first whether this systemd can do it, and changes nothing if not.", "sudo sheerglassd bind-key")
		} else {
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
			"A later release will send "+them+" no new secrets.", "Upgrade the agent on "+strings.Join(v.UnkeyedNodes, ", "))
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
			"until the node's agent is v0.20.0 or newer and measures the containers itself.", "Upgrade the agent on "+strings.Join(v.SocketNodes, ", "))
	default:
		add(FactSocket, FactDone, "sg-otel has no Docker socket: the agent measures the containers, the default. "+
			"telemetry.collector_docker_socket gives it back, by choice.", "")
	}
	switch {
	case !v.CloudflareToken:
	case v.UnmanagedZones < 0:
		add(FactCloudflare, FactNotice, "Whether the token reaches zones that SheerGlass doesn't manage couldn't be told: Cloudflare didn't list them.", "")
	case v.UnmanagedZones > 0:
		add(FactCloudflare, FactTodo, fmt.Sprintf("The token also reaches %d zones that SheerGlass doesn't manage: whoever reads it can change their records.", v.UnmanagedZones),
			"Limit the token to the managed zones in Cloudflare's dashboard (My Profile, API Tokens)")
	default:
		add(FactCloudflare, FactDone, "The token reaches only the zones SheerGlass manages.", "")
	}
	return out
}
