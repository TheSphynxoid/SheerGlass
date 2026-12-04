// Package data runs managed resources (databases) for apps.
package data

import (
	"context"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// Output is one value a resource offers to services, e.g. a postgres url.
type Output struct {
	Value  string
	Secret bool
}

// Driver turns a managed resource into containers, volumes and outputs.
type Driver interface {
	Containers(ctx context.Context, org, app, name string, r spec.Resource) ([]model.Container, []model.VolumeSpec, error)
	Outputs(ctx context.Context, org, app, name string, r spec.Resource) (map[string]Output, error)
}
