package settings

import (
	"context"
	"sync"
)

// Holder holds the current snapshot of each org for the running server.
// Server-scoped settings (the Ingress and Telemetry groups) have one value
// for the whole box: For always takes them from the default org.
//
// Publish a saved snapshot with Store.Save, which swaps it in under the
// org's save lock; a bare Set after a Commit can race another save.
type Holder struct {
	defaultOrg string
	load       func(ctx context.Context, org string) (*Snapshot, error)

	mu   sync.RWMutex
	own  map[string]*Snapshot // each org's snapshot as stored
	view map[string]*Snapshot // what For returns: own plus the default org's server scope
}

// NewHolder returns a Holder that loads an org's snapshot with load the
// first time it is asked for.
func NewHolder(defaultOrg string, load func(ctx context.Context, org string) (*Snapshot, error)) *Holder {
	return &Holder{defaultOrg: defaultOrg, load: load, own: map[string]*Snapshot{}, view: map[string]*Snapshot{}}
}

// DefaultOrg is the org whose server-scoped settings every org sees.
func (h *Holder) DefaultOrg() string { return h.defaultOrg }

// For returns org's current snapshot, with the server-scoped settings of the
// default org. The same pointer is returned until a Set changes it.
func (h *Holder) For(ctx context.Context, org string) (*Snapshot, error) {
	h.mu.RLock()
	v := h.view[org]
	h.mu.RUnlock()
	if v != nil {
		return v, nil
	}
	if err := h.ensure(ctx, h.defaultOrg); err != nil {
		return nil, err
	}
	if err := h.ensure(ctx, org); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if v := h.view[org]; v != nil {
		return v, nil
	}
	v = h.own[org]
	if org != h.defaultOrg {
		v = withServerScope(v, h.own[h.defaultOrg])
	}
	h.view[org] = v
	return v, nil
}

// ensure loads org's snapshot unless one is held. A snapshot Set while the
// load ran wins over the loaded one, which may be older.
func (h *Holder) ensure(ctx context.Context, org string) error {
	h.mu.RLock()
	_, ok := h.own[org]
	h.mu.RUnlock()
	if ok {
		return nil
	}
	s, err := h.load(ctx, org)
	if err != nil {
		return err
	}
	h.mu.Lock()
	if _, ok := h.own[org]; !ok {
		h.own[org] = s
	}
	h.mu.Unlock()
	return nil
}

// Held is org's own snapshot as last loaded or swapped in, nil when none
// is: it reads nothing, so it may be called inside a store transaction.
// Set swaps a save's snapshot in before the save's then runs.
func (h *Holder) Held(org string) *Snapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.own[org]
}

// Set swaps in org's snapshot (as built from its own stored settings). A
// swap of the default org reaches every org's server-scoped settings.
func (h *Holder) Set(org string, s *Snapshot) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.own[org] = s
	if org == h.defaultOrg {
		clear(h.view)
	} else {
		delete(h.view, org)
	}
}

// withServerScope returns a copy of s whose server-scoped parts come from
// def. The parts copied here must match the registry's ScopeServer keys
// (TestServerScopeIsIngressPublicTelemetryAndAutoPatch).
func withServerScope(s, def *Snapshot) *Snapshot {
	c := *s
	c.Ingress = def.Ingress
	c.Public = def.Public
	c.Tailnet = def.Tailnet
	c.Telemetry = def.Telemetry
	c.TelemetryEnabled = def.TelemetryEnabled
	c.AutoPatchUpdates = def.AutoPatchUpdates
	c.ListenPlainHTTP = def.ListenPlainHTTP
	c.NotifyAllowedPrivateHosts = def.NotifyAllowedPrivateHosts
	c.Cleanup = def.Cleanup
	return &c
}
