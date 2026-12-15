package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// This file is the intake of text from outside: the only one that reads an
// outsideText (TestOutsideTextReadOnlyAtIntake).
//
// A message of Docker's is never carried. What a node says of its engine (a
// container's error, an event, a run that did not start, a failed cleanup)
// is matched against the reasons below and replaced by SheerGlass's own
// sentence, which names only what SheerGlass knows from the node's
// assignment or its own records. The message itself is dropped here: it is
// not stored, audited, logged, shown or sent. An operator reads it in the
// agent's journal on the node.
//
// The classification is the server's, so it holds for an agent of any
// version. Text of other tools (restic, the Postgres tools, rsync) is
// redacted instead (takeToolText), except where it quotes Docker.

// outsideText is text that came from outside SheerGlass: a node, its
// engine, or a tool. It is a string on the wire. Printing or encoding one
// gives outsideWithheld, never the text.
type outsideText string

const outsideWithheld = "(text from outside, withheld)"

func (outsideText) String() string               { return outsideWithheld }
func (outsideText) GoString() string             { return outsideWithheld }
func (outsideText) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, outsideWithheld) }
func (outsideText) MarshalText() ([]byte, error) { return []byte(outsideWithheld), nil }

// UnmarshalText keeps the text as sent.
func (t *outsideText) UnmarshalText(b []byte) error { *t = outsideText(b); return nil }

// The bodies a node sends, as its handlers decode them: the wire type, with
// each field that holds text from outside shadowed by an outsideText of the
// same JSON name. The embedded type's own field stays empty until a take
// function fills it. TestNodeBodiesHoldNoFreeText keeps every string a node
// sends either an outsideText or listed with its reason.
type (
	reportIn struct {
		Report
		Containers []containerStateIn `json:"containers"`
		Events     []eventIn          `json:"events"`
		Upgrade    *upgradeRecordIn   `json:"upgrade,omitempty"`
	}
	containerStateIn struct {
		ContainerState
		Error outsideText `json:"error,omitempty"`
	}
	eventIn struct {
		Event
		Message outsideText `json:"message"`
	}
	upgradeRecordIn struct {
		UpgradeRecord
		Error outsideText `json:"error,omitempty"`
	}
	backupResultIn struct {
		BackupResult
		Error outsideText `json:"error,omitempty"`
	}
	importResultIn struct {
		ImportResult
		Error outsideText `json:"error,omitempty"`
	}
	runFinishIn struct {
		RunFinish
		Error outsideText `json:"error,omitempty"`
	}
	cleanupResultIn struct {
		model.CleanupResult
		Error outsideText `json:"error,omitempty"`
	}
)

// agentJournal is how an operator reads what the agent logged.
const agentJournal = "journalctl -u sheerglass-agent"

const (
	// reasonUnknown stands for a message of Docker's that no reason matches
	// and that the agent logs.
	reasonUnknown = "Docker gave a reason that SheerGlass does not recognise. An operator can read it on the node: " + agentJournal + "."
	// reasonUnlogged is reasonUnknown for a message the agent does not log.
	reasonUnlogged = "Docker gave a reason that SheerGlass does not recognise, and the agent's journal does not hold it."
	// eventUnknown stands for an event no form matches.
	eventUnknown = "The node sent an event that SheerGlass does not recognise. The agent's journal does not hold its text."
	// journalSays ends a reason that names only where a failure happened.
	journalSays = " The agent's journal says why: " + agentJournal + "."
	// reasonOther is a container that was not applied because another one
	// failed.
	reasonOther = "It was not applied: the node stopped at another container of its assignment."
	// runningKept ends the reason of an update that left the old container
	// serving.
	runningKept = " The running container was kept."
)

// subject is what SheerGlass knows of the container a message is about,
// from its own records. The zero value names nothing.
type subject struct {
	name, prior string
	image       string
	ports       []int // its host ports
}

func (s subject) imageName() string {
	if s.image == "" {
		return "the image"
	}
	return "the image " + s.image
}

func (s subject) portList() string {
	if len(s.ports) == 0 {
		return ""
	}
	out := make([]string, len(s.ports))
	for i, p := range s.ports {
		out[i] = strconv.Itoa(p)
	}
	return " (" + strings.Join(out, ", ") + ")"
}

// dockerReason is one meaning a message can have: match finds it, say is what
// SheerGlass says of it.
type dockerReason struct {
	name  string
	match *regexp.Regexp
	say   func(s subject) string
}

func said(text string) func(subject) string { return func(subject) string { return text } }

func re(expr string) *regexp.Regexp { return regexp.MustCompile(`(?is)` + expr) }

// dockerReasons are tried in order: the driver's own errors whose words would
// also match a wider reason first, then the engine's, then the driver's
// remaining ones, which say where a failure happened and not why. No
// sentence says "not found" or "no snapshot": a restore's reader looks for
// those in restic's text (preMoveNotFound).
var dockerReasons = []dockerReason{
	// The driver's and the agent's own.
	{"network held by a run", re(`must be recreated \(subnet changed\) but run `),
		said("A network it uses has to be made again, and a run is using it. The change is applied once the run ends.")},
	{"network held by a foreign container", re(`must be recreated \(subnet changed\) but .*which sheerglass does not manage`),
		said("A network it uses has to be made again, and a container that SheerGlass does not manage is using it.")},
	{"name held by a foreign object", re(`exists and is (not managed by sheerglass|a run container)`),
		said("Docker already has a container or a network of a name that is needed here, and SheerGlass did not make it. Rename or remove it by hand.")},
	{"dependency cycle", re(`dependency cycle: `), said("Its services depend on each other in a circle.")},
	{"dependency not ready", re(`dependency \S+( not ready after|: )`),
		said("A service it depends on did not become ready in time.")},
	{"no health check", re(`no health check: running is not healthy`),
		said("It has no health check, so SheerGlass cannot tell whether the new container works.")},
	{"unhealthy", re(`not healthy( after| \()|health check in `),
		said("It started, but its health check did not pass in time.")},
	{"image not open to the organisation", re(`gives no access to it|cannot check this organisation's access`),
		func(s subject) string {
			return "The organisation's registry login does not show access to " + s.imageName() + "."
		}},
	{"registry login file", re(`registry auth (file|for) `),
		said("The node's own registry login file cannot be used.")},
	{"environment refused", re(`\benv (has an? |variable )`),
		said("One of its environment variables has a name or a value that Docker cannot take.")},
	{"port wanted twice", re(`host port \d+ is also wanted by container`),
		func(s subject) string {
			return "Two containers of the node ask for the same host port" + s.portList() + "."
		}},
	{"port not valid", re(`invalid port binding|host ip "[^"]*"( is not an ip address|: )`),
		said("One of its ports, or a port's host address, is not valid.")},
	{"fixed address refused", re(`(alternate )?address \S+ on \S+: |network \S+: address "`),
		said("A fixed address it asks for cannot be used on its network.")},
	{"network settings refused", re(`network \S+: (subnet|range) "`),
		said("A network's address range is not valid.")},
	{"mount refused", re(`mount at "|mounts volume \S+, which`),
		said("One of its mounts cannot be used.")},
	{"network not given", re(`joins network \S+, which`), said("It joins a network that the node was not given.")},
	{"sealed values", re(`cannot open (the )?sealed`),
		said("The node cannot open the secret values sent to it: they are sealed to another key.")},
	{"would remove every container", re(`would remove all \d+ running containers`),
		said("The new assignment would remove every running container. Deploy again with confirm_remove_all to allow it.")},
	{"assignment not saved", re(`cannot persist it`), said("The node could not save its new assignment to its disk.")},
	{"run past its deadline", re(`deadline passed before it could start`),
		said("The run's time was up before it could start.")},
	{"run's container gone", re(`the run's container (was not found on the node|disappeared)|no such run container`),
		said("The run's container was no longer on the node.")},
	{"run never started", re(`the container never started`), said("The run's container never started.")},
	{"run not complete", re(`run \S+: (no image|no command|no deadline|the container's )|run id "`),
		said("The node was given a run that is not complete.")},
	{"image record unreadable", re(`images\.json cannot be read`),
		said("The node cannot read its record of the images it uses, so nothing is removed.")},
	{"agent fault", re(`recovered from a panic`), said("The agent hit a fault of its own. Its journal says more: " + agentJournal + ".")},
	{"container name in use", re(`already in use by container`),
		said("Docker already has a container of this name.")},

	// The engine's, and the operating system's.
	{"no space", re(`no space left|disk quota exceeded`), said("The node's disk is full.")},
	{"out of memory", re(`out of memory|cannot allocate memory|oom.?kill`), said("The node ran out of memory.")},
	{"rate limit", re(`toomanyrequests|too many requests|pull rate limit`),
		func(s subject) string {
			return "The registry refused to send " + s.imageName() + " for now: too many pulls."
		}},
	{"login refused", re(`pull access denied|unauthorized|authentication required|no basic auth|incorrect username or password|requested access to the resource is denied|403 forbidden`),
		func(s subject) string {
			return "The registry refused the login for " + s.imageName() + ", or the image does not exist there."
		}},
	{"wrong processor", re(`no matching manifest|exec format error|image.* platform .*does not match`),
		func(s subject) string { return capital(s.imageName()) + " is not built for this node's processor." }},
	{"image missing", re(`manifest unknown|manifest for .* not found|no such image|name unknown|repository .*not found|pull image .*: not found`),
		func(s subject) string { return capital(s.imageName()) + " does not exist in its registry." }},
	{"image name not valid", re(`invalid reference format`),
		func(s subject) string { return capital(s.imageName()) + " does not have a valid name." }},
	{"registry unreachable", re(`(pull image|/v2/|registry).*(no such host|timeout|deadline exceeded|connection refused|connection reset|unreachable|server misbehaving|x509|tls|eof|50\d )`),
		func(s subject) string { return "The node could not reach the registry of " + s.imageName() + "." }},
	{"port in use", re(`port is already allocated|address already in use|is held by (container|a host process)|cannot be bound`),
		func(s subject) string {
			return "A host port it needs is already in use on the node" + s.portList() + "."
		}},
	{"address ranges", re(`pool overlaps|non-overlapping|predefined address pools`),
		said("Docker has no free address range for a network, or the range overlaps another network's.")},
	{"command missing", re(`executable file not found|exec: .*(not found|no such file)|stat .*no such file or directory: unknown`),
		func(s subject) string { return "There is no such command in " + s.imageName() + "." }},
	{"device missing", re(`could not select device driver|error gathering device information|nvidia`),
		said("The node does not have a device, such as a GPU, that it asks for.")},
	{"permission denied", re(`permission denied|operation not permitted|read-only file system`),
		said("The node was not allowed to do it: permission denied.")},
	{"network missing", re(`network \S+ (not found|does not exist)|no such network`),
		said("A network it uses does not exist on the node.")},
	{"volume missing", re(`no such volume|has no directory at|volume \S+ not found`),
		said("A volume it uses does not exist on the node.")},
	{"container missing", re(`no such container`), said("The container no longer exists on the node.")},
	{"engine not answering", re(`cannot connect to the docker daemon|is the docker daemon running|docker_engine|docker\.sock|connection refused|(list (containers|networks|images|running containers|run containers)|observe containers|docker info)\b`),
		said("Docker on the node does not answer.")},
	{"start timed out", re(`deadline exceeded|timed out|timeout|did not finish within`),
		said("Docker did not finish in time.")},
	{"cancelled", re(`context canceled|was cancelled`), said("The agent stopped before it was done.")},

	// Where the driver was when something else went wrong.
	{"files", re(`files? directory|\bfiles? "|\bfile \S+: |data root "`),
		said("The node could not write its files." + journalSays)},
	{"volume", re(`\bvolume \S+: `),
		said("The node could not prepare a volume." + journalSays)},
	{"network", re(`(create|remove|inspect|join|leave|rejoin) network `),
		said("Docker could not make, change or remove a network." + journalSays)},
	{"image removal", re(`\buntag \S+: `),
		said("Docker did not remove an image." + journalSays)},
	{"replaced container left", re(`rolled start-first, but the old container`),
		said("The new container runs, but the old one could not be removed.")},
	{"rename", re(`\brename( |: )`),
		said("Docker could not rename a container during the update." + journalSays)},
}

// containerPrefix is how the agent names the container an error of a whole
// apply is about.
var containerPrefix = re(`^container (\S+): (.*)$`)

// classify is the sentence for text about s; logged says whether the agent
// writes text to its journal.
func classify(text string, s subject, logged bool) string {
	out := reasonUnknown
	if !logged {
		out = reasonUnlogged
	}
	for _, r := range dockerReasons {
		if r.match.MatchString(text) {
			out = r.say(s)
			break
		}
	}
	if !logged {
		out = strings.TrimSuffix(out, journalSays)
	}
	if strings.Contains(text, "the running one is kept") {
		out += runningKept
	}
	return out
}

// takeContainerError is the reason a container s was not applied or
// started. An error of the whole apply that another container caused says
// only that.
func takeContainerError(raw outsideText, s subject) string {
	text := string(raw)
	if text == "" {
		return ""
	}
	if m := containerPrefix.FindStringSubmatch(text); m != nil {
		if m[1] != s.name && m[1] != s.prior {
			return reasonOther
		}
		text = m[2]
	}
	return classify(text, s, true)
}

// takeRunError is the reason a run of image did not start or was lost.
func takeRunError(raw outsideText, image string) string {
	if raw == "" {
		return ""
	}
	return classify(string(raw), subject{image: image}, true)
}

// takeCleanupError is the reason an image cleanup failed.
func takeCleanupError(raw outsideText) string {
	if raw == "" {
		return ""
	}
	return classify(string(raw), subject{}, true)
}

// nodeKnows is what the node's stored assignment names.
type nodeKnows struct {
	containers        map[string]subject // by name, and by a pending rename's old name
	networks, volumes map[string]bool
}

// readNodeKnows reads it through tx; a node with no assignment knows none.
func readNodeKnows(ctx context.Context, tx *store.Store, nodeID string) (nodeKnows, error) {
	k := nodeKnows{containers: map[string]subject{}, networks: map[string]bool{}, volumes: map[string]bool{}}
	body, _, err := tx.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return k, nil
	}
	if err != nil {
		return k, err
	}
	var a model.Assignment
	if err := json.Unmarshal(body, &a); err != nil {
		return k, err
	}
	for _, c := range a.Containers {
		s := subject{name: c.Name, prior: c.PriorName, image: c.Image}
		for _, p := range c.Ports {
			if p.HostPort != 0 && !slices.Contains(s.ports, p.HostPort) {
				s.ports = append(s.ports, p.HostPort)
			}
		}
		k.containers[c.Name] = s
		if c.PriorName != "" {
			k.containers[c.PriorName] = s
		}
	}
	for _, n := range a.Networks {
		k.networks[n.Name] = true
	}
	for _, v := range a.Volumes {
		k.volumes[v.Name] = true
	}
	return k, nil
}

// takeReport is in with every text from outside replaced by SheerGlass's
// own words. The upgrade outcome is not in it (takeUpgrade).
func (s *Service) takeReport(ctx context.Context, tx *store.Store, nodeID string, in reportIn) Report {
	rep := in.Report
	rep.Upgrade = nil
	k, err := readNodeKnows(ctx, tx, nodeID)
	if err != nil {
		// The sentences then name nothing.
		log.Printf("sheerglassd: node %s: its assignment could not be read for its report's reasons: %v", nodeID, err)
	}
	if in.Containers != nil {
		rep.Containers = make([]ContainerState, len(in.Containers))
	}
	for i, c := range in.Containers {
		subj, ok := k.containers[c.Name]
		if !ok {
			subj = subject{name: c.Name}
		}
		rep.Containers[i] = c.ContainerState
		rep.Containers[i].Error = takeContainerError(c.Error, subj)
	}
	if in.Events != nil {
		rep.Events = make([]Event, len(in.Events))
	}
	for i, e := range in.Events {
		rep.Events[i] = e.Event
		rep.Events[i].Message = k.takeEvent(e)
	}
	return rep
}

// eventKindRuntime is the kind of the driver's account of an apply.
const eventKindRuntime = "runtime"

var generationPrefix = re(`^(persisted )?generation \d+( not applied)?: (.*)$`)

// takeEvent is e's message in SheerGlass's words. The driver's account is
// matched against eventForms; any other event is a failure, about a
// container when it names one.
func (k nodeKnows) takeEvent(e eventIn) string {
	text := string(e.Message)
	if text == "" {
		return ""
	}
	if e.Kind == eventKindRuntime {
		for _, f := range eventForms {
			if m := f.match.FindStringSubmatch(text); m != nil {
				return k.fill(f, m)
			}
		}
		// The agent's own listing failure has this kind too.
		if why := classify(text, subject{}, false); why != reasonUnlogged {
			return why
		}
		return eventUnknown
	}
	if m := generationPrefix.FindStringSubmatch(text); m != nil {
		text = m[3]
	}
	m := containerPrefix.FindStringSubmatch(text)
	if m == nil {
		return classify(text, subject{}, true)
	}
	subj, ok := k.containers[m[1]]
	if !ok {
		return "A container: " + classify(m[2], subject{}, true)
	}
	return subj.name + ": " + classify(m[2], subj, true)
}

// eventForm is one thing the driver says it did. In say, {c}, {d}, {n} and
// {v} are the containers, network and volume of match's groups of those
// names, each named only when the node's assignment has it, and {why} is
// the reason of the group's error.
type eventForm struct {
	match *regexp.Regexp
	say   string
}

func form(expr, say string) eventForm {
	expr = strings.NewReplacer("{c}", `(?P<c>\S+)`, "{d}", `(?P<d>\S+)`, "{n}", `(?P<n>\S+)`,
		"{v}", `(?P<v>\S+)`, "{why}", `(?P<why>.*)`).Replace(expr)
	return eventForm{re("^" + expr + "$"), say}
}

var eventForms = []eventForm{
	form(`recreated network {n} \(subnet changed\)`, "Made {n} again: its subnet changed."),
	form(`created network {n}`, "Made {n}."),
	form(`removed network {n} \(.*`, "Removed {n}: it is no longer needed."),
	form(`network {n} is not in the assignment but was not removed: {why}`, "Did not remove {n}, which is no longer needed. {why}"),
	form(`created volume directory .* for {v}`, "Made the directory of {v}."),
	form(`volume {v} is no longer assigned; .*`, "A volume is no longer used here. Its data is kept."),
	form(`wrote file .* of container {c}`, "Wrote a file of {c}."),
	form(`created container {c}`, "Created {c}."),
	form(`started container {c} \(.*`, "Started {c}, which was stopped."),
	form(`recreated container {c} stop-first \(.*`, "Replaced {c}: stopped the old one, then started the new one."),
	form(`rolled container {c} start-first \(.*`, "Replaced {c} without a stop."),
	form(`removed container {c} \(not in the assignment\)`, "Removed {c}: it is no longer assigned."),
	form(`removed container {c} to recreate network {n}`, "Removed {c} to make {n} again."),
	form(`container {c} is kept under its old name beside {d} .*`, "Kept {c} under its old name, beside the new one."),
	form(`container {c} was not created: rename to it was not possible: {why}`, "Did not create {c}: the old container could not take its name. {why}"),
	form(`container {c} kept its name: rename to {d} failed: {why}`, "Could not rename {c}, which keeps its old name and runs on. {why}"),
	form(`renamed container {c} back to {d} \(.*`, "Gave {d} its name back after an unfinished update."),
	form(`renamed container {c} to {d}`, "Renamed {c}."),
	form(`adopted container {c} as {d}`, "Finished an interrupted update of {d}."),
	form(`removed leftover container {c} \(an unfinished update of {d}\)`, "Removed what an unfinished update of {d} left."),
	form(`connected container {c} to network {n}`, "Connected {c} to {n}."),
	form(`container {c} could not leave network {n}: {why}`, "Could not disconnect {c} from {n}. {why}"),
	form(`disconnected container {c} from network {n}`, "Disconnected {c} from {n}."),
	form(`files directories were not swept: container {c} mounts .*`, "Did not remove old files directories: {c} mounts the directory they are in."),
	form(`files directories were not swept: {why}`, "Did not remove old files directories. {why}"),
	form(`files directory .* of container {c} was not removed: {why}`, "Did not remove an old files directory of {c}. {why}"),
	form(`removed files directory .* of container {c} \(.*`, "Removed an old files directory of {c}."),
}

func (k nodeKnows) fill(f eventForm, m []string) string {
	group := func(name string) string {
		if i := f.match.SubexpIndex(name); i >= 0 {
			return m[i]
		}
		return ""
	}
	container := func(name string) string {
		if _, ok := k.containers[name]; ok {
			return "container " + name
		}
		return "a container"
	}
	named := func(what, name string, known map[string]bool) string {
		if known[name] {
			return what + " " + name
		}
		return "a " + what
	}
	var why string
	if w := group("why"); w != "" {
		why = classify(w, subject{}, false)
	}
	return capital(strings.NewReplacer("{c}", container(group("c")), "{d}", container(group("d")),
		"{n}", named("network", group("n"), k.networks), "{v}", named("volume", group("v"), k.volumes),
		"{why}", why).Replace(f.say))
}

func capital(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// Other tools' text. It is redacted, not classified: docs/follow-ups.md
// ("Text of other tools is redacted, not replaced") lists each path.

var (
	// inContainer is how the driver names a command it ran in a container:
	// what follows is Docker's error, or one of driverSays.
	inContainer = re(`(exec in|export from) \S+: `)
	driverSays  = re(`^(\S+ exited with code \d+|container is not (managed by sheerglass|running)|container \S+ is managed by sheerglass|container (is managed by sheerglass|has no config)|container name "|container "[^"]*" is managed|empty command|"[^"]*" is not allowed)`)
)

// takeToolText is the error of a backup, a check or an import about app
// (see redactError), redacted and then cut to maxRunError. One that quotes
// Docker is replaced as a whole by the reason.
func (s *Service) takeToolText(ctx context.Context, sc *store.Scoped, app string, raw outsideText) string {
	text := string(raw)
	for rest := text; ; {
		at := inContainer.FindStringIndex(rest)
		if at == nil {
			break
		}
		rest = rest[at[1]:]
		if !driverSays.MatchString(rest) {
			return "A database tool could not be run in the container. " + classify(rest, subject{}, true)
		}
	}
	return truncateText(s.redactError(ctx, sc, app, text), maxRunError)
}

// takeRefusal is a node's reason for not answering a copy or a log read of
// app, redacted; it is only shown to who asked.
func (s *Service) takeRefusal(ctx context.Context, org, app string, raw outsideText) string {
	return s.redactError(ctx, s.eventScope(org, nil), app, string(raw))
}

// refusalHeader is the node's refusal in an answer's header, made safe to
// print; "" when it answered.
func refusalHeader(r *http.Request) outsideText {
	return outsideText(copyRefusal(r.Header.Get(HeaderCopyError)))
}

// copyRefusal is a node's refusal message made safe for a header and an
// error: printable characters only, at most maxCopyError bytes.
func copyRefusal(msg string) string {
	msg = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, msg)
	return truncateText(strings.TrimSpace(msg), maxCopyError)
}

// takeUpgrade is the outcome of an agent's self-upgrade, its error (of
// fetching, checking and starting the agent, never of an app) redacted of
// the box's own secrets.
func (s *Service) takeUpgrade(ctx context.Context, in upgradeRecordIn) *UpgradeRecord {
	up := in.UpgradeRecord
	up.Error = s.redactError(ctx, s.eventScope(s.settings.DefaultOrg(), nil), "", string(in.Error))
	return &up
}
