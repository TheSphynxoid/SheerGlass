package api

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// This file is the intake of text from outside: the only one that reads an
// outsideText (TestOutsideTextReadOnlyAtIntake).
//
// A message of Docker's is never carried. What a node says of its engine (a
// container's error, an event, a run that did not start, a failed cleanup)
// is matched against the reasons of nodereasons.go and replaced by
// SheerGlass's own sentence, which names only what SheerGlass knows from the
// node's assignment or its own records. The message itself is dropped here: it is
// not stored, audited, logged, shown or sent. An operator reads it in the
// agent's journal on the node.
//
// The classification is the server's, so it holds for an agent of any
// version. Text of other tools (restic, the Postgres tools, rsync) is
// redacted instead (takeToolText), except where it quotes Docker.

// outsideText is text that came from outside SheerGlass: a node, its
// engine, or a tool. It is a string on the wire. It is opaque: the text is
// behind a pointer, so no conversion, append or generic function gives it,
// and printing or encoding one gives outsideWithheld. A database refuses
// one. Only this file reads it, with raw.
type outsideText struct{ text *string }

const outsideWithheld = "(text from outside, withheld)"

// fromOutside is s as an outsideText.
func fromOutside(s string) outsideText { return outsideText{&s} }

// raw is the text. Only this file calls it.
func (t outsideText) raw() string {
	if t.text == nil {
		return ""
	}
	return *t.text
}

// given reports whether there is any text.
func (t outsideText) given() bool { return t.raw() != "" }

func (outsideText) String() string               { return outsideWithheld }
func (outsideText) GoString() string             { return outsideWithheld }
func (outsideText) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, outsideWithheld) }
func (outsideText) MarshalJSON() ([]byte, error) { return json.Marshal(outsideWithheld) }

// Value refuses to store one (driver.Valuer).
func (outsideText) Value() (driver.Value, error) {
	return nil, errors.New("api: text from outside is not stored: take it at the intake first")
}

// UnmarshalJSON keeps the text as sent.
func (t *outsideText) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("a text field is not a string")
	}
	*t = fromOutside(s)
	return nil
}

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

// The strings a node sends that are no outsideText. Each is checked
// against its form here, at the intake, or where plainNodeStrings
// (nodetext_guard_test.go) says; one that does not have it is left out.
var (
	dockerName  = re(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)
	hostForm    = re(`^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,252}))(:[0-9]{1,5})?$`)
	versionForm = re(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
	pathForm    = re(`^/[A-Za-z0-9._/@+:-]{0,255}$`)
	archForm    = re(`^[a-z0-9_]{1,16}$`)
	labelForm   = re(`^[\p{L}\p{N}][\p{L}\p{N} .,_()/+-]{0,63}$`)
	tableForm   = re(`^[\p{L}_"][\p{L}\p{N}_$."-]{0,199}$`)
	requestForm = re(`^br-[0-9a-f]{1,32}$`)
	imageRef    = re(`^(\[[0-9A-Fa-f:.]{2,45}\])?[A-Za-z0-9:][A-Za-z0-9._:/@-]*$`)
	imageID     = re(`^(sha256:)?[0-9a-f]{1,64}$`)
	digestForm  = re(`^sha256:[0-9a-f]{64}$`)
)

// Docker's container and health states.
var (
	containerStates = []string{"created", "running", "paused", "restarting", "removing", "exited", "dead"}
	healthStates    = []string{"none", "starting", "healthy", "unhealthy"}
	eventKinds      = []string{eventRejected, eventApplyFailed, eventKindRuntime} // the agent's
	diskNames       = []string{"docker", "data"}
)

// unknownState stands for a container state or an event kind that is none
// of those listed.
const unknownState = "unknown"

// formed is v when it has form, else "".
func formed(v string, form *regexp.Regexp) string {
	if form.MatchString(v) {
		return v
	}
	return ""
}

// listed is v when it is empty or one of known, else other.
func listed(v string, known []string, other string) string {
	if v == "" || slices.Contains(known, v) {
		return v
	}
	return other
}

// takeList is the values of in that have form; nil stays nil.
func takeList(in []string, form *regexp.Regexp) []string {
	if in == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(in), func(v string) bool { return !form.MatchString(v) })
}

// takeSchemes is the backends of in that read access keys from the
// environment (backup.IsKeyedScheme, an exact name), once each, and no more
// than there are: nothing else is kept.
func takeSchemes(in []string) []string {
	var out []string
	for _, s := range in {
		if len(out) == backup.KeyedSchemes() {
			break
		}
		if backup.IsKeyedScheme(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// maxReportImages is the most images a report's intake takes.
const maxReportImages = 4096

// takeImages is what a node had of its containers' images: an entry naming
// a container that has a container's name, with a digest that has a
// digest's form (else none); nil stays nil.
func takeImages(in []ImageReport) []ImageReport {
	if in == nil {
		return nil
	}
	out := []ImageReport{}
	for _, im := range in {
		if len(out) == maxReportImages {
			break
		}
		if dockerName.MatchString(im.Container) {
			im.Digest = formed(im.Digest, digestForm)
			out = append(out, im)
		}
	}
	return out
}

// maxNetworkConflicts is the most network conflicts a report's intake takes.
const maxNetworkConflicts = 256

// takeConflicts is what a node says of its networks in conflict: an entry
// naming a network of its assignment (known), with a range that is an
// address range written as netip writes it, once each; nothing else is
// kept.
func takeConflicts(in []NetworkConflict, known map[string]bool) []NetworkConflict {
	var out []NetworkConflict
	for _, c := range in {
		if len(out) == maxNetworkConflicts {
			break
		}
		p, err := netip.ParsePrefix(c.Range)
		if err != nil || p.Masked().String() != c.Range || !dockerName.MatchString(c.Network) || !known[c.Network] || slices.Contains(out, c) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// takeDisks is the first figures of each disk an agent measures.
func takeDisks(in []DiskUsage) []DiskUsage {
	var out []DiskUsage
	for _, d := range in {
		if slices.Contains(diskNames, d.Name) && !slices.ContainsFunc(out, func(o DiskUsage) bool { return o.Name == d.Name }) {
			out = append(out, d)
		}
	}
	return out
}

// takeNodeInfo is what a registering node says of itself; its name and
// arch are checked by the handler, which refuses a wrong one.
func takeNodeInfo(n NodeInfo) NodeInfo {
	n.Location = formed(n.Location, labelForm)
	n.Availability = listed(n.Availability, []string{"always-on", "best-effort"}, "")
	n.Disks, n.GPUs = slices.Clone(n.Disks), slices.Clone(n.GPUs)
	for i := range n.Disks {
		n.Disks[i].Mount = formed(n.Disks[i].Mount, pathForm)
	}
	for i := range n.GPUs {
		n.GPUs[i].Model = formed(n.GPUs[i].Model, labelForm)
	}
	return n
}

// eventUnknown stands for an event no form matches.
const eventUnknown = "The node sent an event that SheerGlass does not recognise. The agent's journal does not hold its text."

// containerPrefix is how the agent names the container an error of a whole
// apply is about.
var containerPrefix = re(`^container (\S+): (.*)$`)

// takeContainerError is the reason container s was not applied or started.
// The agent names the container an error is about, but for that container's
// own; an error of the whole assignment, which every container gets, is
// worded as such. names are the node's.
//
// The agent marks the error once (NotAppliedPrefix); a mark repeated is
// read as one, in a loop, and only after the text is known to be short
// enough to be read at all, and charged to its report's budget.
func takeContainerError(raw outsideText, s subject, names []string) string {
	return readContainerError(raw, s, about{names: names})
}

// readContainerError is takeContainerError with a's budget.
func readContainerError(raw outsideText, s subject, a about) string {
	text := raw.raw()
	if text == "" {
		return ""
	}
	rest, notApplied := strings.CutPrefix(text, NotAppliedPrefix)
	if !notApplied {
		if len(text) > maxNodeText {
			return reasonUnknown
		}
		if !a.budget.charge(text) {
			return reasonUnread
		}
		return containerReason(text, s, a)
	}
	if len(rest) > maxNodeText {
		return notAppliedYet + reasonUnknown
	}
	if !a.budget.charge(rest) {
		return notAppliedYet + reasonUnread
	}
	for strings.HasPrefix(rest, NotAppliedPrefix) {
		rest = rest[len(NotAppliedPrefix):]
	}
	why := containerReason(rest, s, a)
	if why == "" {
		why = reasonOther
	}
	return notAppliedYet + why
}

// maxNodeText is the longest text from a node that is read at all: a
// reason's (maxReasonText) and the agent's prefixes before it. A longer one
// has no reason SheerGlass can tell.
const maxNodeText = maxReasonText + 1<<10

// containerReason is takeContainerError of text without the not-applied
// mark.
func containerReason(text string, s subject, a about) string {
	if text == "" {
		return ""
	}
	if len(text) > maxNodeText {
		return reasonUnknown
	}
	if m := containerPrefix.FindStringSubmatch(text); m != nil {
		if m[1] != s.name && m[1] != s.prior {
			return reasonOther
		}
		return classify(m[2], s, a)
	}
	a.assigned = isAssignments(text)
	return classify(text, s, a)
}

// startPrefix is how the agent begins the error of a run that did not start.
var startPrefix = re(`^could not start the container: (run rn-[0-9a-f]+: )?`)

// takeRunError is the reason a run of image did not start or was lost.
func takeRunError(raw outsideText, image string) string {
	text := raw.raw()
	if text == "" {
		return ""
	}
	// The run's own checks (no command, ...) keep the prefix that tells them.
	for _, t := range []string{text[len(startPrefix.FindString(text)):], text} {
		if out := classify(t, subject{image: image}, about{names: imageForms(image)}); out != reasonUnknown {
			return out
		}
	}
	return reasonUnknown
}

// takeCleanupError is the reason an image cleanup failed.
func takeCleanupError(raw outsideText) string {
	if !raw.given() {
		return ""
	}
	return classify(raw.raw(), subject{}, about{})
}

// nodeKnows is what the node's stored assignment names.
type nodeKnows struct {
	generation        int64
	containers        map[string]subject // by name, and by a pending rename's old name
	networks, volumes map[string]bool
	names             []string // all of them, and the images' forms
	budget            *textBudget
}

// readNodeKnows reads it through tx; a node with no assignment knows none.
func readNodeKnows(ctx context.Context, tx *store.Store, nodeID string) (nodeKnows, error) {
	k := nodeKnows{containers: map[string]subject{}, networks: map[string]bool{}, volumes: map[string]bool{}}
	body, gen, err := tx.Assignment(ctx, nodeID)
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
	k.generation = gen
	for _, c := range a.Containers {
		s := subject{name: c.Name, prior: c.PriorName, image: c.Image, ports: c.Ports}
		k.containers[c.Name] = s
		k.names = append(append(k.names, c.Name), imageForms(c.Image)...)
		if c.PriorName != "" {
			k.containers[c.PriorName] = s
			k.names = append(k.names, c.PriorName)
		}
	}
	for _, n := range a.Networks {
		k.networks[n.Name] = true
		k.names = append(k.names, n.Name)
	}
	for _, v := range a.Volumes {
		k.volumes[v.Name] = true
		k.names = append(k.names, v.Name)
	}
	slices.Sort(k.names)
	k.names = slices.Compact(k.names)
	return k, nil
}

// container is what is known of container name in a text about generation
// gen: of an earlier (or a later) one than the stored, its name alone,
// since its image and ports may have been others.
func (k nodeKnows) container(name string, gen int64) (subject, bool) {
	s, ok := k.containers[name]
	if !ok {
		return subject{name: name}, false
	}
	if gen != k.generation {
		s.image, s.ports = "", nil
	}
	return s, true
}

// takeReport is in with every text from outside replaced by SheerGlass's
// own words. The upgrade outcome is not in it (takeUpgrade).
func (s *Service) takeReport(ctx context.Context, tx *store.Store, nodeID string, in reportIn) Report {
	rep, _ := s.takeReportOf(ctx, tx, nodeID, in)
	return rep
}

// takeReportOf is takeReport, and the generation of the assignment whose
// names its words use (-1 when it could not be read: the words name none).
func (s *Service) takeReportOf(ctx context.Context, tx *store.Store, nodeID string, in reportIn) (Report, int64) {
	k, err := readNodeKnows(ctx, tx, nodeID)
	if reportWordingHook != nil {
		reportWordingHook(in.Generation)
	}
	gen := k.generation
	if err != nil {
		// The sentences then name nothing, whatever the generation.
		log.Printf("sheerglassd: node %s: its assignment could not be read for its report's reasons: %v", nodeID, err)
		gen = -1
	}
	k.budget = newTextBudget()
	rep := plainReport(in, func(c containerStateIn) string {
		subj, _ := k.container(c.Name, in.Generation)
		return readContainerError(c.Error, subj, about{budget: k.budget, names: k.names})
	})
	if in.Events != nil {
		rep.Events = make([]Event, len(in.Events))
	}
	for i, e := range in.Events {
		rep.Events[i] = e.Event
		rep.Events[i].Message = k.takeEvent(e)
		rep.Events[i].Kind = listed(e.Kind, eventKinds, unknownState)
	}
	// Only of the networks its assignment names: the names are the
	// server's.
	rep.NetworkConflicts = takeConflicts(in.NetworkConflicts, k.networks)
	if k.budget.unread > 0 {
		// Counts and the node's id only: none of its text.
		logOnce("sheerglassd: api: node " + nodeID + ": a report of it was too large to read whole; the reasons past its first " +
			strconv.Itoa(reportTextBudget>>10) + " KiB were not read")
	}
	return rep, gen
}

// reportWordingHook, when set (tests), runs as a report's words are made,
// once its node's assignment is read, with the generation the report says
// it applied.
var reportWordingHook func(gen int64)

// failedAt reports, for a generation, whether in tells that it was not
// applied, or not all of it; a failure that names no generation counts as
// any's. in's events are read once, here, outside the report's transaction.
func failedAt(in reportIn) func(gen int64) bool {
	anyGen := false
	var gens []int64
	for _, e := range in.Events {
		if e.Kind != eventApplyFailed && e.Kind != eventRejected {
			continue
		}
		m := generationPrefix.FindStringSubmatch(e.Message.raw())
		if m == nil {
			anyGen = anyGen || e.Kind == eventApplyFailed
			continue
		}
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			anyGen = true
			continue
		}
		gens = append(gens, n)
	}
	return func(gen int64) bool { return anyGen || slices.Contains(gens, gen) }
}

// plainReport is in without its events and its upgrade's outcome: what has the
// form it should have, and why for each container's error.
func plainReport(in reportIn, why func(containerStateIn) string) Report {
	rep := in.Report
	rep.Upgrade, rep.Events = nil, nil
	if in.Containers != nil {
		rep.Containers = make([]ContainerState, len(in.Containers))
	}
	for i, c := range in.Containers {
		st := c.ContainerState
		st.Error = why(c)
		st.State, st.Health = listed(st.State, containerStates, unknownState), listed(st.Health, healthStates, "")
		rep.Containers[i] = st
	}
	rep.Containers = slices.DeleteFunc(rep.Containers, func(c ContainerState) bool { return !dockerName.MatchString(c.Name) })
	rep.Volumes = slices.DeleteFunc(slices.Clone(in.Volumes), func(v VolumeUsage) bool { return !dockerName.MatchString(v.Name) })
	rep.RegistryHosts = takeList(in.RegistryHosts, hostForm)
	rep.Disks = takeDisks(in.Disks)
	rep.BackupKeysMissing = takeSchemes(in.BackupKeysMissing)
	rep.Images = takeImages(in.Images)
	rep.NetworkConflicts = nil // takeReportOf, which knows the node's networks
	if gw, err := netip.ParseAddr(in.EdgeGateway); err != nil || !gw.Is4() {
		rep.EdgeGateway = ""
	}
	rep.Tailnet = takeTailnet(in.Tailnet)
	return rep
}

// The ranges a tailnet device's addresses are in, and the words of its
// state an agent sends (agent.tailnetStates).
var (
	tailnetV4     = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6     = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	tailnetStates = []string{"running", "needs-login", "needs-machine-auth", "stopped", "starting", "not-answering", unknownState}
)

// takeTailnet is what a node tells of the box's tailnet device: each
// address only in its range, as netip writes it (none otherwise), and the
// state one of tailnetStates (unknown otherwise).
func takeTailnet(in *TailnetFacts) *TailnetFacts {
	if in == nil {
		return nil
	}
	addr := func(s string, in netip.Prefix) string {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.Is4In6() || !in.Contains(a) {
			return ""
		}
		return a.String()
	}
	out := &TailnetFacts{IPv4: addr(in.IPv4, tailnetV4), IPv6: addr(in.IPv6, tailnetV6), State: unknownState}
	if slices.Contains(tailnetStates, in.State) {
		out.State = in.State
	}
	if serverHash.MatchString(in.Server) {
		out.Server = in.Server
	}
	return out
}

// serverHash is a control server's hash as ingress.TailnetServer makes it.
var serverHash = regexp.MustCompile(`^[0-9a-f]{16}$`)

// The kinds of an agent's events: an assignment it refused, one it could not
// apply, and the driver's account of an apply.
const (
	eventRejected    = "assignment.rejected"
	eventApplyFailed = "apply.failed"
	eventKindRuntime = "runtime"
)

var generationPrefix = re(`^(?:persisted )?generation (\d+)(?: not applied)?: (.*)$`)

// takeEvent is e's message in SheerGlass's words. The driver's account is
// matched against eventForms; any other event is a failure, about a
// container when it names one, else about the assignment.
func (k nodeKnows) takeEvent(e eventIn) string {
	text := e.Message.raw()
	if text == "" {
		return ""
	}
	if len(text) > maxNodeText {
		if e.Kind == eventKindRuntime {
			return eventUnknown
		}
		return reasonUnknown
	}
	if !k.budget.charge(text) {
		return reasonUnread
	}
	if e.Kind == eventKindRuntime {
		for _, f := range eventForms {
			if m := f.match.FindStringSubmatch(text); m != nil {
				return k.fill(f, m)
			}
		}
		// The agent's own listing failure has this kind too. It is logged.
		if rest, ok := strings.CutPrefix(text, "cannot "); ok {
			if why := classify(rest, subject{}, about{budget: k.budget, names: k.names}); why != reasonUnknown {
				return why
			}
		}
		return eventUnknown
	}
	gen := int64(-1) // not told: no generation's image is named
	if m := generationPrefix.FindStringSubmatch(text); m != nil {
		if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			gen = n
		}
		text = m[2]
	}
	m := containerPrefix.FindStringSubmatch(text)
	if m == nil {
		return classify(text, subject{}, about{budget: k.budget, names: k.names, assigned: true})
	}
	subj, ok := k.container(m[1], gen)
	who := "A container"
	if ok {
		who = subj.name
	}
	return who + ": " + classify(m[2], subj, about{budget: k.budget, names: k.names})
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
	form(`dropped volume \S+ \(the tailnet's state of a control server the box left\)`, "Removed the tailnet's state of a control server the box left."),
	form(`volume \S+ was not dropped: .*`, "Did not remove the tailnet's state of a control server the box left; the next apply tries again."),
	form(`volumes to drop were kept: .*`, "Did not remove the tailnet's state of a control server the box left; the next apply tries again."),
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
		why = classify(w, subject{}, about{budget: k.budget, names: k.names, unlogged: true})
	}
	return capital(strings.NewReplacer("{c}", container(group("c")), "{d}", container(group("d")),
		"{n}", named("network", group("n"), k.networks), "{v}", named("volume", group("v"), k.volumes),
		"{why}", why).Replace(f.say))
}

// Other tools' text. It is redacted, not classified: docs/follow-ups.md
// ("Text of other tools is redacted, not replaced") lists each path.

var (
	// inContainer is how the driver names a command it ran in a container:
	// what follows is Docker's error, or one of driverSays.
	inContainer = re(`(exec in|export from) \S+: `)
	// toolCut ends the error of a tool that its deadline cut off.
	toolCut    = re(`\bcontext deadline exceeded\s*$`)
	driverSays = re(`^(\S+ exited with code \d+|container is not (managed by sheerglass|running)|container \S+ is managed by sheerglass|container (is managed by sheerglass|has no config)|container name "|container "[^"]*" is managed|empty command|"[^"]*" is not allowed)`)
)

// maxToolTextRead is how much of a tool's error text is read: its first
// 16 KiB, of which the first maxRunError bytes are kept once redacted. The
// redaction's cost grows with the text times the secrets' forms, so what is
// read is bounded whatever the node sends.
const maxToolTextRead = 16 << 10

// takeToolText is the error of a backup, a check or an import about app
// (see redactError), redacted and then cut to maxRunError. One that quotes
// Docker is replaced as a whole by the reason. Only its first
// maxToolTextRead bytes are read: the redaction takes out the start of a
// secret that a cut leaves at the end (redact.Set). It is called outside
// any transaction (TestNoNodeTextInATransaction).
func (s *Service) takeToolText(ctx context.Context, sc *store.Scoped, app string, raw outsideText) string {
	text := raw.raw()
	if len(text) > maxToolTextRead {
		cut := maxToolTextRead
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
	}
	for rest := text; ; {
		at := inContainer.FindStringIndex(rest)
		if at == nil {
			break
		}
		rest = rest[at[1]:]
		switch {
		case driverSays.MatchString(rest):
		case toolCut.MatchString(rest):
			return "A database tool did not finish in time."
		default:
			return "A database tool could not do its work in the container. " + classify(rest, subject{}, about{})
		}
	}
	return truncateText(s.redactError(ctx, sc, app, text), maxRunError)
}

// takeRefusal is a node's reason for not answering a copy or a log read of
// app, redacted; it is only shown to who asked.
func (s *Service) takeRefusal(ctx context.Context, org, app string, raw outsideText) string {
	return s.redactError(ctx, s.eventScope(org, nil), app, raw.raw())
}

// refusalHeader is the node's refusal in an answer's header, made safe to
// print; "" when it answered.
func refusalHeader(r *http.Request) outsideText {
	return fromOutside(copyRefusal(r.Header.Get(HeaderCopyError)))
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
	up.From, up.To, up.Backup = formed(up.From, versionForm), formed(up.To, versionForm), formed(up.Backup, pathForm)
	up.Error = s.redactError(ctx, s.eventScope(s.settings.DefaultOrg(), nil), "", in.Error.raw())
	return &up
}

// Text stored before v0.18.0, when a message of Docker's, or of another tool,
// was kept as it came. Migration 0024 passes each through OldText as it
// encrypts it: encrypting alone would still show it to every member.

// OldReasonHidden is what is left of a reason from before v0.18.0 that has
// none of SheerGlass's own.
const OldReasonHidden = audit.OldReasonHidden

// OldText is what is kept of text, a value of table's column that was written
// before v0.18.0 (store.Options.OldText). The error of a deployment or a run
// gets one of SheerGlass's reasons, or OldReasonHidden; that of a backup or an
// import is OldReasonHidden, since other tools' text has no reasons. A node's
// report keeps its figures and states, until the next one replaces it. Any
// other column is kept.
func OldText(table, column, text string) string {
	if text == "" {
		return ""
	}
	raw := fromOutside(text)
	switch table + "." + column {
	case "deployments.error":
		return oldDeployError(raw)
	case "runs.error":
		return oldReason(takeRunError(raw, ""))
	case "backup_runs.error", "imports.error":
		return OldReasonHidden
	case "imports.result":
		return oldImportResult(raw)
	case "node_reports.body":
		return oldReport(raw)
	}
	return text
}

// oldReason is why, the sentence of an old text, unless it tells nothing.
func oldReason(why string) string {
	if strings.HasPrefix(why, reasonUnknown) {
		return OldReasonHidden
	}
	return why
}

// oldContainer is where an old deployment's error goes on to the next
// container: they were joined as "<container>: <its error>; ...".
var oldContainer = re(`(?:^|; )(sg-[a-z0-9_.-]+): `)

// oldDeployError is the reasons of an old deployment's error, each once. It
// names no container: what looks like one may be a part of a message.
func oldDeployError(raw outsideText) string {
	text := raw.raw()
	at := oldContainer.FindAllStringSubmatchIndex(text, -1)
	if len(at) == 0 || at[0][0] != 0 {
		return oldReason(takeContainerError(raw, subject{}, nil))
	}
	var names, out []string
	for _, m := range at {
		names = append(names, text[m[2]:m[3]])
	}
	for i, m := range at {
		end := len(text)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		why := oldReason(takeContainerError(fromOutside(text[m[1]:end]), subject{name: names[i]}, names))
		if why != "" && !slices.Contains(out, why) {
			out = append(out, why)
		}
	}
	if len(out) == 0 {
		return OldReasonHidden
	}
	return strings.Join(out, " ")
}

// oldImportResult is an old import's result with its figures alone.
func oldImportResult(raw outsideText) string {
	var in importResultIn
	if err := json.Unmarshal([]byte(raw.raw()), &in); err != nil {
		return ""
	}
	res := in.ImportResult
	if in.Error.given() {
		res.Error = OldReasonHidden
	}
	res.Mismatched = takeList(res.Mismatched, tableForm)
	if !backup.ValidSnapshotID(res.Snapshot) {
		res.Snapshot = ""
	}
	b, err := json.Marshal(res)
	if err != nil {
		return ""
	}
	return string(b)
}

// oldReport is an old report without the texts in it. One that does not parse
// is an empty report.
func oldReport(raw outsideText) string {
	var in reportIn
	if err := json.Unmarshal([]byte(raw.raw()), &in); err != nil {
		in = reportIn{}
		in.ContainersUnknown = true
	}
	in.PublicKey, in.KeyProof = "", ""
	b, err := json.Marshal(plainReport(in, func(containerStateIn) string { return "" }))
	if err != nil {
		return "{}"
	}
	return string(b)
}
