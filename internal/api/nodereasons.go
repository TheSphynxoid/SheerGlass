package api

import (
	"cmp"
	"net"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// The reasons: what a message of Docker's, or of the driver or agent that
// quotes it, means in SheerGlass's words. A wrong reason is worse than the
// general sentence, so a message has a reason only when one fits best:
// the names in it are taken out first (plainText), and of two reasons of
// one strength that fit, neither is given.

// agentJournal is how an operator reads what the agent logged.
const agentJournal = "journalctl -u sheerglass-agent"

const (
	// reasonUnknown stands for a message that has no reason and that the
	// agent logs.
	reasonUnknown = "Docker gave a reason that SheerGlass does not recognise. An operator can read it on the node: " + agentJournal + "."
	// reasonUnread is the reason of a text past its report's budget
	// (textBudget): it was not read, so nothing is known of it.
	reasonUnread = "The node's report was too large to read whole, so this reason was not read."
	// reasonUnlogged is reasonUnknown for a message the agent does not log.
	reasonUnlogged = "Docker gave a reason that SheerGlass does not recognise, and the agent's journal does not hold it."
	// journalSays ends a reason that names only where a failure happened.
	journalSays = " The agent's journal says why: " + agentJournal + "."
	// assignmentFailed begins the reason of a failure of the node's whole
	// assignment. Every container of the node is told the same, whoever's
	// network or port it was: it may be another organisation's, or the
	// box's own.
	assignmentFailed = "The node could not apply its assignment: "
	// reasonOther is a container the apply did not get to, or may not have:
	// another one failed. It says no more, since that one may be another
	// organisation's.
	reasonOther = "The node could not apply its whole assignment, so this container may not be up to date."
	// notAppliedYet begins the reason of a container that runs without what
	// its assignment asks, as the apply stopped before it (api's
	// NotAppliedPrefix): the deployment that asked is not applied yet, and
	// stays open (tracking.go). The reason of the apply's error follows.
	notAppliedYet = "Not applied yet. "
	// The reasons of an image the node gives up, or is having beside its
	// apply (runtime/docker's imagejobs.go): watchGivenUpPulls and the
	// service watch know them.
	reasonPullGivenUp  = "The node gave up pulling %s: the registry sent too little of it for too long."
	reasonCheckGivenUp = "The node gave up asking the registry whether the organisation may use %s: it did not answer in time."
	reasonPullBackoff  = "The node gave up pulling an image of this app a while ago, so it does not pull %s yet: " + pullRetryWhen
	pullRetryWhen      = "it tries again by itself 15 minutes after giving up, then after 30, doubling up to 4 hours; a deploy of the app meanwhile waits for that too."
	reasonPulling      = "The node is pulling %s; the deploy goes on once it has it."
	reasonAppWaits     = "Not changed yet: another service or resource of its app waits for its image, which the node is pulling."
	reasonNetworkWaits = "Not changed yet: a network it joins is kept as it was while another app on it waits for its image."
	// containerGone is the reason of a deployment whose container the node
	// no longer has, though nothing failed to apply: something removed it
	// after the node made it.
	containerGone = "The container is no longer on the node: something removed it after the node made it."
	// runningKept ends the reason of an update that left the old container
	// serving.
	runningKept = " The running container was kept."
	// maxReasonText is the longest message that is matched at all.
	maxReasonText = 16 << 10
)

// subject is what SheerGlass knows of the container a message is about,
// from its own records. The zero value names nothing.
type subject struct {
	name, prior string
	image       string
	ports       []model.PortBinding
	named       []int // the host ports of ports that the message names
}

func (s subject) imageName() string {
	if s.image == "" {
		return "the image"
	}
	return "the image " + shownImage(s.image)
}

// portList names the ports the message and the container's record share.
func (s subject) portList() string {
	if len(s.named) == 0 {
		return ""
	}
	out := make([]string, len(s.named))
	for i, p := range s.named {
		out[i] = strconv.Itoa(p)
	}
	return " (" + strings.Join(out, ", ") + ")"
}

// How strongly a reason's words tell the cause. A stronger one that fits
// wins over a weaker one; of two of one strength, neither is given.
const (
	isStep  = iota + 1 // where it failed, not why
	isWeak             // a cause that others often come with ("permission denied")
	isCause            // a cause
	isExact            // the driver's or the agent's own wording, or one of Docker's that says all
)

// dockerReason is one meaning a message can have: match finds it in the
// plain text, unless not does too. say is what SheerGlass says of it when
// it is about one container, run or cleanup. whole is what follows
// assignmentFailed when it is about the node's assignment ("": the message
// then has no reason).
type dockerReason struct {
	name     string
	strength int
	match    *regexp.Regexp
	not      *regexp.Regexp
	say      func(s subject) string
	whole    func(s subject) string
}

func said(text string) func(subject) string { return func(subject) string { return text } }

func re(expr string) *regexp.Regexp { return regexp.MustCompile(`(?is)` + expr) }

// ofImage is a sentence that names the image where %s stands.
func ofImage(text string) func(subject) string {
	return func(s subject) string { return capital(strings.ReplaceAll(text, "%s", s.imageName())) }
}

// ofPorts is text, then the ports, then the full stop.
func ofPorts(text string) func(subject) string {
	return func(s subject) string { return text + s.portList() + "." }
}

// onSocket is a failure to reach Docker itself, which shares its words with
// a failure to reach a registry.
const onSocket = `docker daemon|docker api|error during connect|dial unix|for api route`

// No sentence says "not found" or "no snapshot": a restore's reader looks
// for those in restic's text (preMoveNotFound). None tells that something
// else on the node, which may be another organisation's, is the cause.
var dockerReasons = []dockerReason{
	// The driver's and the agent's own words.
	{name: "network held by a run", strength: isExact, match: re(`must be recreated \(subnet changed\) but run `),
		say:   said("A network it uses has to be made again, and is still in use. The change is applied once it is free."),
		whole: said("a network in it has to be made again and is still in use. The change is applied once the network is free.")},
	{name: "network held by a foreign container", strength: isExact, match: re(`must be recreated \(subnet changed\) but .*which sheerglass does not manage`),
		say:   said("A network it uses has to be made again, and something that SheerGlass does not manage is using it."),
		whole: said("a network in it has to be made again, and something that SheerGlass does not manage is using it.")},
	{name: "name held by a foreign object", strength: isExact, match: re(`\S+ exists and is (not managed by sheerglass|a run container)`),
		say:   said("Docker already has a container or a network of a name that is needed here, and SheerGlass did not make it. An operator has to rename or remove it by hand."),
		whole: said("Docker already has a container or a network of a name in it, and SheerGlass did not make it. An operator has to rename or remove it by hand.")},
	{name: "dependency cycle", strength: isExact, match: re(`^dependency cycle: `),
		say: said("Its services depend on each other in a circle."), whole: said("containers in it depend on each other in a circle.")},
	{name: "dependency stopped", strength: isExact, match: re(`dependency \S+ not ready after \S+ \(not running\)`),
		say: said("A service it depends on is not running.")},
	{name: "dependency not ready", strength: isExact, match: re(`dependency \S+ not ready after \S+ \(`), not: re(`\(not running\)`),
		say: said("A service it depends on did not become ready in time.")},
	{name: "dependency not checked", strength: isExact, match: re(`^dependency \S+: `), not: re(`^dependency cycle: `),
		say: said("SheerGlass could not tell whether a service it depends on is ready." + journalSays)},
	{name: "no health check", strength: isExact, match: re(`no health check: running is not healthy`),
		say: said("It has no health check, so SheerGlass cannot tell whether the new container works.")},
	{name: "stopped by itself", strength: isExact, match: re(`not healthy after \S+ \(not running\)`),
		say: said("It stopped by itself after it was started. Its own log may say why.")},
	{name: "unhealthy", strength: isExact, match: re(`not healthy after \S+ \(|health check in \S+ failed \((exit code \d+|the check did not finish)`), not: re(`\(not running\)`),
		say: said("It started, but its health check did not pass in time.")},
	{name: "health check not run", strength: isExact, match: re(`health check in \S+ failed \(the check could not be started`),
		say: said("It started, but its health check could not be run in it.")},
	{name: "pull given up", strength: isExact, match: re(`^pull image \S+: the pull (made no progress for|took too long in) \d`),
		say: ofImage(reasonPullGivenUp)},
	{name: "registry check given up", strength: isExact, match: re(`^pull image \S+: the registry did not answer in \d`),
		say: ofImage(reasonCheckGivenUp)},
	{name: "pull given up earlier", strength: isExact, match: re(`^pull image \S+: the pull was given up earlier; it is tried again after \S+`),
		say: ofImage(reasonPullBackoff)},
	{name: "pull not recognised", strength: isExact, match: re(`^pull image \S+: the pull failed for a reason that the node does not keep`),
		say: ofImage("The node could not pull %s, for a reason SheerGlass does not recognise; the node keeps none of it.")},
	{name: "image being pulled", strength: isExact, match: re(`^the image .* is being pulled`),
		say: ofImage(reasonPulling)},
	{name: "app waits for an image", strength: isExact, match: re(`^another container of its app waits for its image`),
		say: said(reasonAppWaits)},
	{name: "network kept for a waiting app", strength: isExact, match: re(`^its network \S+ is kept as it is while an app on it waits for its image`),
		say: said(reasonNetworkWaits)},
	{name: "registry not reached", strength: isExact, match: re(`^(pull )?image .*: nothing is sent there: `),
		say: ofImage("The node did not contact the registry of %s: its address is not one the node may send its logins to now.")},
	{name: "network kept for a held app", strength: isExact, match: re(`^not applied: its network \S+ is kept as it is, as an app held back runs on it`),
		say: said("Not changed: a network it joins is kept as it was while another app on it is held back.")},
	{name: "app held back", strength: isExact, match: re(`^not applied: another container of its app could not be applied, so the app is left as it was`),
		say: said("Not changed: another service or resource of its app could not be applied, so the node left the app as it was.")},
	{name: "update not confirmed yet", strength: isExact, match: re(`^the new container of its update is not confirmed ready yet`),
		say: said("Not changed yet: the node restarted while updating this service, and waits for its new container to get ready; the deploy goes on once it is, or fails.")},
	{name: "tailnet engine too old", strength: isExact, match: re(`^tailnet-engine-too-old: `),
		say: said("Not started: the tailnet routes need Docker 28 or later on this node, which keeps their traffic off the apps' networks. Upgrade Docker on the node; nothing else on it is held.")},
	{name: "tailnet route unsafe", strength: isExact, match: re(`^tailnet-route-unsafe: `),
		say: said("Stopped: the tailnet's network had a way out through an app's network, so its routes are off. They are tried again when the tailnet's settings or the routes' apps change.")},
	{name: "tailnet route unread", strength: isExact, match: re(`^tailnet-route-unread: `),
		say: said("Stopped: the node could not read the routes of the tailnet's network, so its routes are off. The node tries again within a minute.")},
	{name: "tailnet route foreign", strength: isExact, match: re(`^tailnet-route-foreign: `),
		say: said("Stopped: Docker on this node runs in a process namespace of its own (nested, rootless or sysbox), so the node can't read the routes of the tailnet's network, and its routes are off. The node tries again within a minute; the tailnet routes need Docker that runs on the host itself.")},
	{name: "update undone", strength: isExact, match: re(`the new container did not get ready after its update; the old container was started again`),
		say: said("The new container did not get ready after its update, so the node started the old one again.")},
	{name: "image not open to the organisation", strength: isExact, match: re(`registry login gives no access to it`),
		say: ofImage("The organisation's registry login does not show access to %s.")},
	{name: "image access not checked", strength: isExact, match: re(`cannot check this organisation's access to it`),
		say: ofImage("The node could not check that the organisation may use %s.")},
	{name: "registry login file", strength: isExact, match: re(`registry auth file |encode registry auth for `),
		say: said("The node's own registry login file cannot be used.")},
	{name: "environment refused", strength: isExact, match: re(`\benv (has an? (empty )?variable name|variable (name )?\S+ (contains|has a value containing))`),
		say: said("One of its environment variables has a name or a value that Docker cannot take.")},
	{name: "port wanted twice", strength: isExact, match: re(`host port \d+ is also wanted by container`),
		say: ofPorts("A host port it needs is already in use on the node")},
	{name: "port not valid", strength: isExact, match: re(`invalid port binding|^port \d+: host ip "`),
		say: said("One of its ports, or a port's host address, is not valid.")},
	{name: "fixed address refused", strength: isExact, match: re(`^(alternate )?address \S+ on \S+: |network \S+: address "|user specified ip address is supported only|no configured subnet contains ip address`),
		say: said("A fixed address it asks for cannot be used on its network.")},
	{name: "network settings refused", strength: isExact, match: re(`^network \S+: (subnet|range) "`),
		say: said("A network's address range is not valid."), whole: said("the address range of a network in it is not valid.")},
	{name: "pinned range used on the node", strength: isExact, match: re(`^network \S+: pinned range \S+ overlaps what the node uses`),
		say:   said("A network pins an address range that the node already uses or reaches: an address, route or gateway of the node, another network, the control plane's address, its DNS resolver, a backup server or a registry. Pin another range, or none."),
		whole: said("a network in it pins an address range that the node already uses or reaches: one of its addresses, routes or gateways, a network it has, the control plane's address, its DNS resolver, a backup server or a registry.")},
	{name: "node's ranges unread", strength: isExact, match: re(`^network \S+: pinned range \S+: the (node's addresses and routes|control plane's address|addresses the node reaches) can't be`),
		say:   said("The node could not read the addresses and routes it uses or reaches, so a network that pins an address range was not made." + journalSays),
		whole: said("the node could not read the addresses and routes it uses or reaches, so a network in it that pins an address range was not made." + journalSays)},
	{name: "volume settings refused", strength: isExact, match: re(`volume \S+: (path "~" is not inside|owner "~" is not numeric)`),
		say: said("A volume's directory or owner is not valid."), whole: said("the directory or the owner of a volume in it is not valid.")},
	{name: "file settings refused", strength: isExact, match: re(`data root "~" is not an absolute|container name "~" is not a single path|files directory is not inside|files? "~"( and "~")?( appears twice|: (path must|must be|all files))`),
		say: said("One of its files, or the node's data_root, has a path that cannot be used.")},
	{name: "mount refused", strength: isExact, match: re(`^mount at "|mounts volume \S+, which`),
		say: said("One of its mounts cannot be used.")},
	{name: "network not given", strength: isExact, match: re(`joins network \S+, which`), say: said("It joins a network that the node was not given.")},
	{name: "sealed values", strength: isExact, match: re(`cannot open (the )?sealed`),
		say:   said("The node cannot open the secret values sent to it: they are sealed to another key."),
		whole: said("the node cannot open the secret values in it, which are sealed to another key.")},
	{name: "would remove every container", strength: isExact, match: re(`would remove all \d+ running containers`),
		say:   said("The new assignment would remove every running container. Deploy again with confirm_remove_all to allow it."),
		whole: said("it would remove every running container. Deploy again with confirm_remove_all to allow it.")},
	{name: "older assignment", strength: isExact, match: re(`is not newer than applied generation`),
		say: said("The assignment is not newer than the one the node runs."), whole: said("it is not newer than the one the node runs.")},
	{name: "assignment not saved", strength: isExact, match: re(`cannot persist it`),
		say: said("The node could not save its new assignment to its disk."), whole: said("the node could not save it to its disk.")},
	{name: "run past its deadline", strength: isExact, match: re(`deadline passed before it could start`),
		say: said("The run's time was up before it could start.")},
	{name: "run's container gone", strength: isExact, match: re(`the run's container (was not found on the node|disappeared)|no such run container`),
		say: said("The run's container was no longer on the node.")},
	{name: "run never started", strength: isExact, match: re(`the container never started`), say: said("The run's container never started.")},
	{name: "run not complete", strength: isExact, match: re(`run \S+: (no image|no command|no deadline|the container's )|run id "`),
		say: said("The node was given a run that is not complete.")},
	{name: "image record unreadable", strength: isExact, match: re(`images\.json cannot be read`),
		say: said("The node cannot read its record of the images it uses, so nothing is removed.")},
	{name: "agent fault", strength: isExact, match: re(`^recovered from a panic`), say: said("The agent hit a fault of its own." + journalSays)},
	{name: "replaced container left", strength: isExact, match: re(`rolled start-first, but the old container`),
		say: said("The new container runs, but the old one could not be removed.")},
	{name: "update half done", strength: isExact, match: re(`renaming the old container back failed too`),
		say: said("The update stopped half way. The old and the new container both run, and the next apply finishes it.")},
	{name: "rename refused", strength: isExact, match: re(`such a container keeps its name|not the same service's container|holds that name`),
		say: said("The container cannot take its new name as it is.")},
	{name: "list not complete", strength: isExact, match: re(`the engine (listed an image without an|names no image) id`),
		say: said("Docker's list of images or containers is not complete, so nothing is removed.")},

	// Docker's words that say all.
	{name: "container name in use", strength: isExact, match: re(`container name "~" is already in use`),
		say: said("Docker already has a container of this name.")},
	{name: "memory limit", strength: isExact, match: re(`oom-killed \(memory limit too low|minimum memory limit allowed`),
		say: said("Its memory limit is too low for it to start.")},
	{name: "working directory", strength: isExact, match: re(`chdir to cwd `),
		say: ofImage("Its working directory is missing from %s, or cannot be opened.")},
	{name: "agent not allowed", strength: isExact, match: re(`permission denied while trying to connect to the docker`),
		say: said("The agent is not allowed to use Docker on the node."), whole: said("the agent is not allowed to use Docker on the node.")},
	{name: "versions apart", strength: isExact, match: re(`client version \S+ is too (new|old)|requires api version \S+, but the docker daemon`),
		say: said("The agent and the node's Docker have no version in common."), whole: said("the agent and the node's Docker have no version in common.")},
	{name: "docker too old", strength: isExact, match: re(`container cannot be connected to network endpoints`),
		say: said("The node's Docker is too old: before Docker 25 it cannot create a container on more than one network. Upgrade Docker on the node.")},
	{name: "no address left", strength: isExact, match: re(`no available ipv[46] addresses`),
		say: said("Its network has no free address left.")},
	{name: "fixed address taken", strength: isExact, match: re(`(join network \S+: |container networking: |daemon: )(error response from daemon: )?(failed to set up container networking: )?address already in use`),
		say: said("The fixed address it asks for is already taken on its network.")},
	{name: "cancelled", strength: isExact, match: re(`context canceled|was cancelled`), not: re(`^dependency |rolled start-first|renaming the old|cannot persist|cannot check this`),
		say: said("The agent stopped before it was done."), whole: said("the agent stopped before it was done.")},

	// Causes, the engine's and the operating system's.
	{name: "no space", strength: isCause, match: re(`\bno space left on device\b`), not: re(`\bcgroups?\b|inotify`),
		say: said("The node's disk is full."), whole: said("the node's disk is full.")},
	{name: "disk quota", strength: isCause, match: re(`\bdisk quota exceeded\b`),
		say: said("A disk quota on the node is used up."), whole: said("a disk quota on the node is used up.")},
	{name: "out of memory", strength: isCause, match: re(`\b(out of memory|cannot allocate memory)\b`),
		say: said("There was not enough memory."), whole: said("there was not enough memory.")},
	{name: "rate limit", strength: isCause, match: re(`\b(toomanyrequests|too many requests|pull rate limit)\b`),
		say: ofImage("The registry refused to send %s for now: too many pulls.")},
	{name: "login refused", strength: isCause, match: re(`\bpull access denied\b|\bunauthorized\b|\bauthentication required\b|\bno basic auth\b|incorrect username or password|requested access to the resource is denied|no pull access|\baccess forbidden\b|\bunauthenticated request|\b403 forbidden\b|^pull image \S+: (.*: )?denied\b`),
		say: ofImage("The registry refused access to %s: the login is missing or wrong, or the image does not exist.")},
	{name: "image missing", strength: isCause, match: re(`\bmanifest unknown\b|\bmanifest for \S+ not found\b|\bname unknown\b|^pull image \S+: .*~"?: not found\b`),
		say: ofImage("%s does not exist in its registry.")},
	{name: "image not on the node", strength: isCause, match: re(`\bno such image\b`), say: ofImage("%s is not on the node.")},
	{name: "image name not valid", strength: isCause, match: re(`\binvalid reference format\b|\brepository name must be\b`),
		say: ofImage("%s does not have a valid name.")},
	{name: "wrong processor", strength: isCause, match: re(`\bno matching manifest for\b|image with reference .* platform .* does not match`),
		say: ofImage("%s is not built for this node's processor.")},
	{name: "command cannot run here", strength: isCause, match: re(`\bexec format error\b`),
		say: ofImage("This node cannot run the command of %s: it is built for another processor, or is a script that names no interpreter.")},
	{name: "registry not trusted", strength: isCause, match: re(`^pull image .*(\bx509: |certificate (has expired|is not valid|signed by)|http response to https client)`), not: re(onSocket),
		say: ofImage("The node does not trust the registry of %s: its certificate is not valid here, or it does not use HTTPS.")},
	{name: "registry unreachable", strength: isCause, match: re(`^pull image .*(\bno such host\b|\bconnection refused\b|\bconnection reset\b|\b(network|host) is unreachable\b|\bno route to host\b|\bi/o timeout\b|\btls handshake timeout\b|\bserver misbehaving\b|temporary failure in name resolution|request canceled while waiting for connection|client\.timeout exceeded|\bunexpected eof\b|: eof\b)`), not: re(onSocket),
		say: ofImage("The node could not reach the registry of %s, or lost the connection.")},
	{name: "registry fault", strength: isCause, match: re(`^pull image .*(\b50\d (internal server error|bad gateway|service unavailable|gateway time-?out)|unexpected (http )?status( code)?:? .*\b50\d\b)`), not: re(onSocket),
		say: ofImage("The registry of %s has a fault of its own. Try again later.")},
	{name: "port in use", strength: isCause, match: re(`\bport is already allocated\b|\bbind: address already in use\b|failed to bind host port .*\baddress already in use\b|^port \S+ is held by (container|a host process)`),
		say: ofPorts("A host port it needs is already in use on the node"), whole: ofPorts("a host port in it is already in use")},
	{name: "port address not on the node", strength: isCause, match: re(`\bcannot assign requested address\b`),
		say:   ofPorts("The host address of one of its ports is not an address of the node"),
		whole: ofPorts("the host address of a port in it is not an address of the node")},
	{name: "port not allowed", strength: isCause, match: re(`(\bcannot be bound: .*|\bbind: )permission denied\b`),
		say: ofPorts("The node was not allowed to open a host port it needs"), whole: ofPorts("the node was not allowed to open a host port in it")},
	{name: "address ranges", strength: isCause, match: re(`\bpool overlaps\b|non-overlapping ipv4|predefined address pools`),
		say:   said("Docker has no free address range for a network, or the range is already used."),
		whole: said("Docker has no free address range for a network in it, or the range is already used.")},
	{name: "command missing", strength: isCause, match: re(`\bexecutable file not found\b|\bexec:? ("~"|/~):( stat \S+:)? no such file or directory\b`),
		say: ofImage("%s does not have the command, or what the command needs to run.")},
	{name: "command not executable", strength: isCause, match: re(`\bexec:? ("~"|/~): (permission denied|is a directory)\b`),
		say: ofImage("The command of %s is not a file that can be executed.")},
	{name: "mount source missing", strength: isCause, match: re(`\bmounting .*\bno such file or directory\b|\bbind source path does not exist\b`),
		say: said("One of its mounts uses a path that does not exist.")},
	{name: "mount of two kinds", strength: isCause, match: re(`\bmounting .*\bnot a directory\b|mount a directory onto a file`),
		say: said("One of its mounts puts a file where a directory is, or a directory where a file is.")},
	{name: "mount not allowed", strength: isCause, match: re(`\bmounting .*\b(permission denied|operation not permitted|read-only file system)\b`),
		say: said("The node was not allowed to make one of its mounts.")},
	{name: "device missing", strength: isCause, match: re(`could not select device driver|error gathering device information|\bnvidia-container-cli: |unresolvable cdi devices`),
		say: said("A device it asks for, such as a GPU, is missing on the node or cannot be used.")},
	{name: "network missing", strength: isCause, match: re(`\bnetwork \S+ (not found|does not exist)\b|\bno such network\b|could not find a network matching`),
		say: said("A network it uses does not exist on the node."), whole: said("a network in it no longer exists on the node.")},
	{name: "volume missing", strength: isCause, match: re(`\bno such volume\b|\bvolume \S+ has no directory at\b`),
		say: said("A volume it uses does not exist on the node.")},
	{name: "container missing", strength: isCause, match: re(`\bno such container\b`), say: said("The container no longer exists on the node."),
		whole: said("a container went away while it was applied.")},
	{name: "removal under way", strength: isCause, match: re(`removal of container \S+ is already in progress|is marked for removal`),
		say: said("Docker is still removing the old container. Try again later.")},
	{name: "engine not answering", strength: isCause, match: re(`cannot connect to the docker daemon|is the docker daemon running|docker daemon is not running|failed to connect to the docker api|\bdial unix \S+ (connect: )?(connection refused|no such file or directory)\b`),
		say: said("Docker on the node does not answer."), whole: said("Docker on the node does not answer.")},

	// Causes that come with others, or of something not told.
	{name: "permission denied", strength: isWeak, match: re(`(^|[^_])\b(permission denied|operation not permitted)\b`),
		say: said("The node was not allowed to do it: permission denied."), whole: said("the node was not allowed to do a part of it: permission denied.")},
	{name: "read-only", strength: isWeak, match: re(`\bread-only file system\b`),
		say: said("A file system it has to write to is read-only."), whole: said("a file system it has to write to is read-only.")},
	{name: "pull timed out", strength: isWeak, match: re(`^pull image .*\bcontext deadline exceeded\b`), not: re(`client\.timeout`),
		say: ofImage("The node could not pull %s in time.")},
	{name: "timed out", strength: isWeak, match: re(`\bcontext deadline exceeded\b`), not: re(`^pull image |client\.timeout`),
		say: said("Docker did not finish in time."), whole: said("Docker did not finish in time.")},
	{name: "port cannot be used", strength: isWeak, match: re(`^port \S+ cannot be bound: `),
		say: ofPorts("A host port it needs cannot be used"), whole: ofPorts("a host port in it cannot be used")},

	// Where the driver was when something else went wrong.
	{name: "mount", strength: isStep, match: re(`\bmounting "~"|\berror mounting\b`), say: said("One of its mounts could not be made." + journalSays)},
	{name: "files", strength: isStep, match: re(`\bfiles? directory: |\bfile /~: `),
		say: said("The node could not write its files." + journalSays)},
	{name: "volume", strength: isStep, match: re(`^volume \S+: `),
		say:   said("The node could not prepare a volume." + journalSays),
		whole: said("a volume in it could not be prepared." + journalSays)},
	{name: "network", strength: isStep, match: re(`\b(create|remove|inspect|join|leave|rejoin) network `),
		say:   said("Docker could not make, change or remove a network." + journalSays),
		whole: said("Docker could not make, change or remove a network." + journalSays)},
	{name: "list", strength: isStep, match: re(`\b(list (containers|networks|images|running containers|run containers)|observe containers): `),
		say:   said("Docker could not say what is on the node." + journalSays),
		whole: said("Docker could not say what is on the node." + journalSays)},
	{name: "image removal", strength: isStep, match: re(`^untag \S+: `),
		say: said("Docker did not remove an image." + journalSays)},
	{name: "rename", strength: isStep, match: re(`\brename( \S+ to| the (old|running) container|: )`),
		say: said("Docker could not rename a container during the update." + journalSays)},
}

// ownStep finds, at the start of a message without a container's name, the
// steps of the apply that are about one container: the agent gives such a
// message to that container alone. Anything else is about the assignment,
// and the agent gives it to every container. A new step of the whole
// assignment must therefore not begin its message with words listed here:
// each container would be told of it as a failure of its own.
var ownStep = re(`^(mounts volume|joins network|mount at|files? |data root|container name|start:|create:|stop:|remove:|inspect:|leftover |adopt leftover|remove leftover|rename |(alternate )?address |new container|rolled start-first|health check in|not healthy|no health check|dependency \S+( not ready|: )|(inspect|pull) image |image \S+( is on|: )|invalid port binding|port \d+: host|host port|network \S+: address|join network|env )`)

var wholeStep = re(`^dependency cycle: `)

var (
	// keptTail is what the driver adds to a failed update's error: how
	// taking the new container away went.
	keptTail = re(`(;| new container) (removing \S+ failed \(.*\); |removed it, )the running one is kept$`)

	// imageStep finds the reference of the image a message is about.
	imageStep  = re(`\b(?:pull image|inspect image|untag|no such image:) (\S+?)(?::? |:?$)|\bimage (\S*[:/@]\S*?)(?::? |:?$)`)
	cgroupPath = re(`/sys/fs/cgroup[^\s"':;,)]*`)
	runID      = re(`\brn-[0-9a-f]+\b`)
	urlText    = re(`\b[a-z][a-z0-9+.-]*://[^\s"']*[^\s"':;,.)]`)
	quotedText = re(`"[^"]*"`)
	pathText   = re(`(^|[\s("'=:,\[])/[^\s"':;,)\]]+`)
)

// plainText is text with every name taken out, so that a reason matches
// only the message's own words: names, the references of the images the
// message is about, run ids, URLs, paths and whatever is quoted. An image
// may be called by one plain word ("registry", "running"), which is also a
// word of the message: that one is taken out only where an image is named.
//
// Its cost is linear in text: the images it names are taken once each, at
// most maxNamedImages of them (a message of Docker's names one or two), and
// their plain words are taken out in one pass.
func plainText(text string, names []string) string {
	text = strings.ReplaceAll(text, `\"`, `"`)
	var refs, words []string
	for _, m := range imageStep.FindAllStringSubmatch(text, -1) {
		ref := m[1] + m[2]
		if slices.Contains(refs, ref) {
			continue
		}
		if len(refs) == maxNamedImages {
			break
		}
		refs = append(refs, ref)
		names = append(slices.Clip(names), imageForms(ref)...)
		for _, w := range imageWords(ref) {
			if !slices.Contains(words, w) {
				words = append(words, w)
			}
		}
	}
	if len(words) > 0 {
		// The longest first, so that a word that begins another does not
		// stand for it.
		slices.SortFunc(words, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
		alt := make([]string, len(words))
		for i, w := range words {
			alt[i] = regexp.QuoteMeta(w)
		}
		text = re(`(`+imageSpot+`)(?:`+strings.Join(alt, "|")+`)([\s:,;)]|$)`).ReplaceAllString(text, "${1}~${2}")
	}
	names = slices.Clone(names)
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	for _, n := range slices.Compact(names) {
		text = withoutName(text, n)
	}
	text = runID.ReplaceAllString(text, "~")
	text = urlText.ReplaceAllString(text, "~")
	text = cgroupPath.ReplaceAllString(text, "cgroup") // its "disk" is not the node's
	text = quotedText.ReplaceAllString(text, `"~"`)
	return pathText.ReplaceAllString(text, "${1}/~")
}

// maxNamedImages is the most images whose names plainText takes out of
// one message.
const maxNamedImages = 8

// imageSpot is where a message about an image names it.
const imageSpot = `\b(?:(?:pull|inspect|referenced) image|untag|no such image:|delete|for|reference|repository) `

// imageForms are the forms in which a message may name the image ref: with
// and without its digest, its tag and its registry, and the registry; but
// for those of one plain word (imageWords).
func imageForms(ref string) []string {
	return slices.DeleteFunc(allImageForms(ref), isWord)
}

// imageWords are the forms of ref that are one plain word.
func imageWords(ref string) []string {
	return slices.DeleteFunc(allImageForms(ref), func(f string) bool { return f == "" || !isWord(f) })
}

func isWord(form string) bool { return !strings.ContainsAny(form, ".:/@") }

func allImageForms(ref string) []string {
	ref = strings.Trim(ref, `"'`)
	out := []string{ref}
	name, _, _ := strings.Cut(ref, "@")
	out = append(out, name)
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
		out = append(out, name)
	}
	if host, path, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		out = append(out, host, path)
	}
	return out
}

// tempName is what the driver adds to the name of a container that it is
// updating.
var tempName = regexp.MustCompile(`^-(next|old)-[A-Za-z0-9]+`)

// withoutName is text with each name that stands by itself replaced by ~.
func withoutName(text, name string) string {
	if name == "" || name == "~" {
		return text
	}
	part := func(c byte) bool {
		return c == '_' || c == '-' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
	}
	if !strings.Contains(text, name) {
		return text
	}
	var b strings.Builder
	for at := 0; ; {
		i := strings.Index(text[at:], name)
		if i < 0 {
			b.WriteString(text[at:])
			return b.String()
		}
		from, to := at+i, at+i+len(name)
		to += len(tempName.FindString(text[to:]))
		if from > 0 && (part(text[from-1]) || text[from-1] == '.') || to < len(text) && part(text[to]) {
			b.WriteString(text[at : from+1])
			at = from + 1
			continue
		}
		b.WriteString(text[at:from] + "~")
		at = to
	}
}

// boundPort finds the host port in Docker's messages about one.
var boundPort = re(`(?:\bbind for \S*|\blisten (?:tcp|udp)\d? \S*|\bfailed to bind host port for [^\s:]*|\bfailed to bind host port (?:\S*?)):(\d+)\b|\bhost port (\d+) is also wanted`)

// ownPorts is s with the ports text names that are s's own. A message of
// the driver's may join several ports; when some are s's, only their parts
// are left in the text.
func ownPorts(text string, s subject) (string, subject) {
	s.named = nil
	add := func(p int) {
		if !slices.Contains(s.named, p) {
			s.named = append(s.named, p)
		}
	}
	if rest, ok := strings.CutPrefix(text, "port "); ok {
		var mine []string
		for _, part := range strings.Split(rest, "; port ") {
			addr, _, _ := strings.Cut(part, " ")
			for _, p := range s.ports {
				if p.HostPort != 0 && net.JoinHostPort(p.HostIP, strconv.Itoa(p.HostPort)) == addr {
					mine = append(mine, part)
					add(p.HostPort)
				}
			}
		}
		if len(mine) > 0 {
			text = "port " + strings.Join(mine, "; port ")
		}
		return text, s
	}
	for _, m := range boundPort.FindAllStringSubmatch(text, -1) {
		n, err := strconv.Atoi(m[1] + m[2])
		if err == nil && slices.ContainsFunc(s.ports, func(p model.PortBinding) bool { return p.HostPort == n }) {
			add(n)
		}
	}
	return text, s
}

// about says how classify reads a message.
type about struct {
	names    []string    // the names it may hold: they are no words of it
	assigned bool        // it is about the node's assignment, not one container
	unlogged bool        // the agent does not write it to its journal
	budget   *textBudget // nil: no bound
}

// reportTextBudget is how many bytes of a report's text are read at all,
// each reading charged before any pass over it: the prefixes, the steps, the
// kept tail, the ports, the event forms and the reasons. Reading costs about
// a microsecond a byte; this bounds what one report costs, wherever it is
// read. An agent's report holds a few errors of well under a kilobyte, which
// hundreds of containers may share. Past the budget a text is not read, and
// its reason says so (reasonUnread).
const reportTextBudget = 256 << 10

// textBudget is what is left of reportTextBudget, the texts left unread,
// and the reasons found, each text's once.
type textBudget struct {
	left   int
	unread int
	found  map[string]budgetReason
}

type budgetReason struct {
	r  dockerReason
	ok bool
}

func newTextBudget() *textBudget {
	return &textBudget{left: reportTextBudget, found: map[string]budgetReason{}}
}

// charge takes text's length from the budget, and reports whether it may
// be read. Once one text is refused, so is every later one: the report is
// read up to a point, not in parts. A nil budget has no bound.
func (b *textBudget) charge(text string) bool {
	if b == nil {
		return true
	}
	if len(text) > b.left {
		b.left = 0
		b.unread++
		return false
	}
	b.left -= len(text)
	return true
}

// reason is findReason(plainText(text, names)), each text looked into once;
// names are the same on every call. Its reading was charged already.
func (b *textBudget) reason(text string, names []string) (dockerReason, bool) {
	if b == nil {
		return findReason(plainText(text, names))
	}
	if f, ok := b.found[text]; ok {
		return f.r, f.ok
	}
	r, ok := findReason(plainText(text, names))
	b.found[text] = budgetReason{r, ok}
	return r, ok
}

// reasonNeeds is reasonWords of each of dockerReasons. Looking for them first
// makes findReason many times faster on a long text.
var reasonNeeds = func() [][]string {
	out := make([][]string, len(dockerReasons))
	for i, r := range dockerReasons {
		out[i] = reasonWords(r.match)
	}
	return out
}()

// foldWords is text as reasonWords spells its words: in lower case, where
// (?i) takes two more letters for an s and a k.
func foldWords(text string) string {
	return strings.ReplaceAll(strings.ToLower(text), "\u017f", "s")
}

// hasWord reports whether words (foldWords') has one of any, or any is empty.
func hasWord(words string, any []string) bool {
	return len(any) == 0 || slices.ContainsFunc(any, func(w string) bool { return strings.Contains(words, w) })
}

// reasonWords are texts of which every match of e has at least one, read off
// the expression itself; nil when there are none.
func reasonWords(e *regexp.Regexp) []string {
	tree, err := syntax.Parse(e.String(), syntax.Perl)
	if err != nil {
		return nil // regexp compiled it
	}
	return needs(tree)
}

func needs(t *syntax.Regexp) []string {
	switch t.Op {
	case syntax.OpLiteral:
		return []string{foldWords(string(t.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return needs(t.Sub[0])
	case syntax.OpRepeat:
		if t.Min > 0 {
			return needs(t.Sub[0])
		}
	case syntax.OpAlternate:
		var all []string
		for _, s := range t.Sub {
			n := needs(s)
			if n == nil {
				return nil
			}
			all = append(all, n...)
		}
		return all
	case syntax.OpConcat:
		// The part whose shortest text is the longest is the rarest.
		var best []string
		for _, s := range t.Sub {
			if n := needs(s); n != nil && (best == nil || shortest(n) > shortest(best)) {
				best = n
			}
		}
		return best
	}
	return nil
}

func shortest(words []string) int {
	n := len(words[0])
	for _, w := range words {
		n = min(n, len(w))
	}
	return n
}

// findReason is the one reason that plain (plainText's) has.
func findReason(plain string) (dockerReason, bool) {
	var best dockerReason
	one := false
	words := foldWords(plain)
	for i, r := range dockerReasons {
		if r.strength < best.strength || !hasWord(words, reasonNeeds[i]) || !r.match.MatchString(plain) || r.not != nil && r.not.MatchString(plain) {
			continue
		}
		one = r.strength > best.strength // a second one of this strength clears it
		best = r
	}
	return best, one
}

// classify is the sentence for text about s.
func classify(text string, s subject, a about) string {
	unknown := reasonUnknown
	if a.unlogged {
		unknown = reasonUnlogged
	}
	if len(text) > maxReasonText {
		return unknown
	}
	kept := ""
	if m := keptTail.FindStringIndex(text); m != nil {
		text, kept = text[:m[0]], runningKept
	}
	text, s = ownPorts(text, s)
	r, ok := a.budget.reason(text, a.names)
	out := unknown
	switch {
	case ok && !a.assigned:
		out = r.say(s)
	case ok && r.whole != nil:
		out = assignmentFailed + r.whole(s)
	}
	if a.unlogged {
		out = strings.TrimSuffix(out, journalSays)
	}
	return out + kept
}

// isAssignments reports whether text, an error the agent gave to a
// container without naming one, is about the whole assignment.
func isAssignments(text string) bool {
	return wholeStep.MatchString(text) || !ownStep.MatchString(text)
}

func capital(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
