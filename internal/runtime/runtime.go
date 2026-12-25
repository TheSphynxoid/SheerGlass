// Package runtime is the agent's view of the container engine. The agent
// hands it whole assignments; implementations (runtime/docker) create, update
// and remove only objects labelled sheerglass.managed=true.
package runtime

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Container states and health values, shared with the API.
const (
	StateRunning = api.StateRunning
	HealthOK     = api.HealthOK
)

// WaitingPrefix begins the reason of a held container (Report.Held) that
// waits, for an image being had beside the apply: its deploy is not
// applied yet, and goes on once it is (api's NotAppliedPrefix, the same
// mark). Any other held container failed.
const WaitingPrefix = api.NotAppliedPrefix

// Waits reports whether reason, a held container's, is a wait.
func Waits(reason string) bool { return strings.HasPrefix(reason, WaitingPrefix) }

// Waker is a Runtime with work beside the apply (an image it pulls): Wake
// fires when some of it ended, and the assignment is to be applied again.
type Waker interface {
	Wake() <-chan struct{}
}

// Runtime reconciles the machine to an assignment.
type Runtime interface {
	// Apply makes the managed containers, networks and volumes match a,
	// restarting failed containers, and reports what it observed after.
	Apply(ctx context.Context, a *model.Assignment) (Report, error)
	// Exec runs cmd in a managed container, writing its output to stdout.
	Exec(ctx context.Context, container string, cmd []string, stdout io.Writer) error
	// ExecInput is Exec with stdin fed to cmd until it ends; the command
	// sees end of input then. It returns when cmd exits or ctx ends.
	ExecInput(ctx context.Context, container string, cmd []string, stdin io.Reader, stdout io.Writer) error
	// ExportFrom runs cmd in a running container SheerGlass does NOT
	// manage, writing its output to stdout: the one sanctioned exception
	// to touching only managed objects, used to import a hand-run
	// database. It is read-only: it refuses managed containers and any
	// name starting with "sg-" (readonly.CheckSource), runs only the pg_dump
	// and psql argv readonly.CheckCommand allows (no shell, no other
	// program), sets readonly.PGOptions so every transaction is read-only,
	// and never starts, stops, or changes the container. Errors carry no
	// env.
	ExportFrom(ctx context.Context, container string, cmd []string, stdout io.Writer) error
	// Running lists the managed (sheerglass.managed=true) containers only.
	Running(ctx context.Context) ([]Observed, error)

	// StartRun creates and starts a throwaway run container for spec. It
	// pulls the image if needed but never creates a network or a volume
	// directory: a missing one fails the run. Run containers carry
	// resolve.LabelRun, and Apply never stops, recreates or removes them.
	StartRun(ctx context.Context, spec RunSpec) error
	// RunLogs copies run id's stdout and stderr, interleaved as they
	// arrive and from since (zero: the start), to w until the container
	// exits or ctx ends.
	RunLogs(ctx context.Context, id string, since time.Time, w io.Writer) error
	// WaitRun waits for run id's container to stop and returns its exit
	// code.
	WaitRun(ctx context.Context, id string) (exitCode int, err error)
	// StopRun sends run id's container SIGTERM, then SIGKILL after 10 s.
	StopRun(ctx context.Context, id string) error
	// RemoveRun removes run id's container, killing it if it still runs.
	RemoveRun(ctx context.Context, id string) error
	// Runs lists the managed run containers, running or not.
	Runs(ctx context.Context) ([]RunContainer, error)

	// ContainerLogs writes the past stdout and stderr of managed container
	// name from since (zero: the start) to w, as lines
	// "<RFC3339Nano time> <message>\n" in Docker's order. It refuses, before
	// reading, a container that is not managed or is a run container; the
	// error carries no log output. A missing container wraps ErrNoContainer.
	ContainerLogs(ctx context.Context, name string, since time.Time, w io.Writer) error
	// FollowLogs is ContainerLogs that keeps going: after the output from
	// since (to the nanosecond) it writes each new line as it arrives. It
	// returns nil when the container's stream ends and ctx's error when ctx
	// ends; the checks, framing and errors are ContainerLogs's.
	FollowLogs(ctx context.Context, name string, since time.Time, w io.Writer) error

	// Watch calls changed on each die, start, restart or health_status
	// event of a managed (sheerglass.managed=true) container that is not a
	// run container. It returns when ctx ends (ctx's error) or the event
	// stream breaks (the error that broke it); the caller watches again.
	// changed must not block. Events carry no env: nothing of one is kept.
	Watch(ctx context.Context, changed func()) error
	// Disks measures the filesystems of Docker's root directory ("docker")
	// and of the data root ("data"). A runtime that cannot measure them
	// returns nil.
	Disks(ctx context.Context) ([]Disk, error)

	// Images lists the images on the node, each with whether any container
	// uses it: running or stopped, SheerGlass's or not. It is an error,
	// never a partial list, when the engine does not give both lists whole.
	Images(ctx context.Context) ([]Image, error)
	// UntagImage removes ref, one of image id's tags or repo digests as
	// Images gave it, and the image with it when that was its last
	// reference. It never forces and never prunes parents. It removes
	// nothing and wraps ErrImageKept when ref does not name image id now, a
	// container uses the image, ref is a digest and the image has a tag, or
	// the engine refuses. deleted says the image itself is gone.
	UntagImage(ctx context.Context, id, ref string) (deleted bool, err error)
}

// Image is one image on the node, as the engine lists it: its ID, its tags
// and repo digests in the engine's own spelling, its size (layers it shares
// with other images included), and whether any container uses it.
type Image struct {
	ID            string
	Tags, Digests []string
	Size          int64
	InUse         bool
}

// ErrImageKept is wrapped by an UntagImage that left the image as it was.
var ErrImageKept = errors.New("the image is kept")

// Disk is one filesystem's use, in bytes.
type Disk struct {
	Name                  string // "docker" or "data"
	UsedBytes, TotalBytes int64
}

// ErrNoContainer is wrapped by ContainerLogs when there is no such container.
var ErrNoContainer = errors.New("no such container")

// ErrRunHoldsNetwork is wrapped by an Apply refused because a network it
// must recreate (subnet changed) is used by a run container. Nothing was
// changed; applying the same assignment after the run ends succeeds.
var ErrRunHoldsNetwork = errors.New("a run container uses the network")

// ErrNoRunContainer is wrapped by the Run methods when the run has no
// container (it was removed, or never created).
var ErrNoRunContainer = errors.New("no such run container")

// RunSpec is one run to start: the service's container adjusted by the
// control plane (Cmd set; ports, health, aliases and files cleared), the
// networks and volumes it uses, and when it must end. The container's
// sheerglass.app label names its app; Container.Name is its name from the
// server (names.Run), used when it is that form for the run's app and id.
// The Run methods find a run's container by its sheerglass.run label,
// never by its name. Container.Env carries secret values: it goes to the
// engine and nowhere else.
type RunSpec struct {
	ID        string // "rn-<hex>"
	Container model.Container
	Networks  []model.NetworkSpec
	Volumes   []model.VolumeSpec
	Deadline  time.Time
	// OnImage, when set, is called once StartRun has the run's image on the
	// node (found or pulled), before the container is created, with its use
	// (Service "run:run", no Deployment). It must not block.
	OnImage func(ImageUse)
}

// RunContainer is one run container as the engine sees it.
type RunContainer struct {
	ID        string // the run id (resolve.LabelRun)
	Running   bool
	ExitCode  int
	Deadline  time.Time
	StartedAt time.Time
}

// Observed is one managed container as the engine sees it. Error is built
// from engine error messages only, never from env or secret values.
// StartedAt is when the running container last started (zero when it is
// not running): a live rename leaves it unchanged. RestartCount is how
// often the engine restarted it under its restart policy, ExitCode and
// FinishedAt its last exit (zero when it never exited or the runtime could
// not read them).
type Observed struct {
	Name, State, Health, ConfigHash, Error string
	Labels                                 map[string]string
	StartedAt                              time.Time
	RestartCount, ExitCode                 int
	FinishedAt                             time.Time
}

// Report is the outcome of an Apply. Images is every image the apply had
// on the node for a container (found or pulled), one entry per container,
// also when the apply failed after it had them.
type Report struct {
	Containers []Observed
	Events     []string
	Images     []ImageUse
	// NetworkConflicts are the networks of the assignment that pin a range
	// the node now uses, as the apply read it, live (none: an empty list).
	// Such a network is kept as it is: nothing is removed or stopped. nil,
	// unknown, when the apply stopped before it read them or could not read
	// what the node uses: the agent then keeps what it last reported.
	NetworkConflicts []NetworkConflict
	// Held is, by name, each container of an app the apply held back, and
	// why: the apply went on with every other app, and left the held one
	// as it was (none: nil). The reason is the runtime's, as an error's.
	Held map[string]string
	// RunHolds says an app is held back because a run container is on a
	// network of it to be made again (its pin changed): applying the same
	// assignment once the run ends applies it.
	RunHolds bool
}

// NetworkConflict is a network of the assignment, by its name on the node,
// whose pinned range (Range, as netip writes it) overlaps what the node uses:
// one of its addresses or routes, another network, or the control plane's
// address.
type NetworkConflict struct {
	Network, Range string
}

// ImageUse is one image a container of SheerGlass's uses, as the engine
// identifies it: Ref is the reference the container names, ID the local
// image ID and Digests its repo digests (both from the engine's inspect,
// never parsed from text). Pulled says this use pulled it. Org, App,
// Service and Deployment come from the container's labels: Service is the
// service's name, "resource:<name>" for a resource and "run:run" for a run.
// It carries no registry credential.
type ImageUse struct {
	Ref, ID                       string
	Digests                       []string
	Pulled                        bool
	Org, App, Service, Deployment string
	// Container is the assignment's container the image is for ("" for a
	// run's); Labelled says the image carries sheerglass.* labels, which
	// the container does not take (the runtime sets its own).
	Container string `json:",omitempty"`
	Labelled  bool   `json:",omitempty"`
}

// ContainerStats is what the agent sends VictoriaMetrics of one managed
// container: its CPU counter, memory without the inactive file cache, and
// restarts, with what names it.
type ContainerStats struct {
	ID, Name, Image, Hostname string
	Labels                    map[string]string
	// CPUNanos is the CPU time used since the container started.
	CPUNanos uint64
	// MemoryBytes is the memory used, the inactive file cache left out.
	MemoryBytes uint64
	Restarts    int
}

// StatsReader is a Runtime that measures its managed containers (the Docker
// driver).
type StatsReader interface {
	Stats(ctx context.Context) ([]ContainerStats, error)
}
