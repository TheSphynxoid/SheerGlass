// Package runtime is the agent's view of the container engine. The agent
// hands it whole assignments; implementations (runtime/docker) create, update
// and remove only objects labelled sheerglass.managed=true.
package runtime

import (
	"context"
	"io"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Container states and health values, shared with the API.
const (
	StateRunning = api.StateRunning
	HealthOK     = api.HealthOK
)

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
}

// Observed is one managed container as the engine sees it. Error is built
// from engine error messages only, never from env or secret values.
type Observed struct {
	Name, State, Health, ConfigHash, Error string
	Labels                                 map[string]string
}

// Report is the outcome of an Apply.
type Report struct {
	Containers []Observed
	Events     []string
}
