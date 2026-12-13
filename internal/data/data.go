// Package data runs managed resources (databases) for apps.
package data

import (
	"context"
	"errors"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Output is one value a resource offers to services, e.g. a postgres url.
type Output struct {
	Value  string
	Secret bool
}

// Driver turns a managed resource into containers, volumes and outputs.
// nm is the app's names table: every container and volume is named
// through it. An output never carries a container's name: a service
// reaches the resource by the resource's name, its alias on the app's
// networks.
//
// id is the app's data identity, the organisation and name its data was
// made under: the volume's path, the role, the database and the health
// check come from it, never from the app's current organisation and name,
// so a renamed or moved app keeps its data. org and app (the app's current
// organisation and name) are used only for the vault, where the app's
// secrets are.
type Driver interface {
	Containers(ctx context.Context, nm *names.Table, id store.DataIdentity, org, app, name string, r spec.Resource) ([]model.Container, []model.VolumeSpec, error)
	Outputs(ctx context.Context, nm *names.Table, id store.DataIdentity, org, app, name string, r spec.Resource) (map[string]Output, error)
}

// noCreateKey marks a context in which a driver must not create anything,
// such as a resource's password.
type noCreateKey struct{}

// ErrNotCreated is returned (wrapped) by a driver asked, under NoCreate, for
// something it would have to create first.
var ErrNotCreated = errors.New("not created: lookups only")

// NoCreate returns ctx marked lookups-only: Containers and Outputs return an
// error wrapping ErrNotCreated instead of creating a missing secret.
func NoCreate(ctx context.Context) context.Context {
	return context.WithValue(ctx, noCreateKey{}, true)
}

// CreateAllowed reports whether ctx lets a driver create what is missing.
func CreateAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(noCreateKey{}).(bool)
	return !v
}
