package authz

import (
	"context"
	"errors"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// ErrNoAccess is a principal that may do a permission nowhere in its
// organisation: no scope, so no handle.
var ErrNoAccess = errors.New("authz: no access")

// StoreScope is the store scope where p may do perm in its organisation:
// every app, or the apps Apps lists. A principal that may do perm on no
// app at all gets ErrNoAccess, never a scope over every app.
func StoreScope(ctx context.Context, z Authorizer, p Principal, perm Permission) (store.Scope, error) {
	if p.Org == "" {
		return store.Scope{}, ErrNoAccess
	}
	set := z.Apps(ctx, p, perm, p.Org)
	if !set.All && len(set.IDs) == 0 {
		return store.Scope{}, ErrNoAccess
	}
	return store.NewScope(p.Org, set), nil
}
