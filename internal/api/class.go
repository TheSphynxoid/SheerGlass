package api

import (
	"fmt"
	"net/http"
)

// Class says which listener may serve a route. Every route declares one;
// the zero value is invalid on purpose, so a route nobody classified
// cannot be served on the public listener by mistake.
type Class int

const (
	// ClassPublic routes are served on the public listener too: sign-in,
	// invites, the tenant UI and API, the docs.
	ClassPublic Class = iota + 1
	// ClassPrivate routes are served on the private listener only: the
	// platform, operator routes, upgrades and update requests, join tokens,
	// node registration, and the box's zones and DNS. (The settings routes
	// are public, and serve only an organisation's own settings there:
	// server settings stay on the private listener, see Service.Settings.)
	ClassPrivate
	// ClassNode routes are the agent's. They are always on the private
	// listener and are on the public one only while the surface's nodes func says so.
	ClassNode
)

// Valid reports whether c is one of the three classes.
func (c Class) Valid() bool { return c >= ClassPublic && c <= ClassNode }

func (c Class) String() string {
	switch c {
	case ClassPublic:
		return "public"
	case ClassPrivate:
		return "private"
	case ClassNode:
		return "node"
	}
	return fmt.Sprintf("Class(%d)", int(c))
}

// Surface is the listener a handler is built for. The zero value is
// invalid (NewServer and ui.New panic on it): a caller says Private or
// Public on purpose, so a forgotten choice cannot expose anything.
type Surface struct {
	kind  surfaceKind
	nodes func() bool
}

type surfaceKind int

const (
	surfacePrivate surfaceKind = iota + 1
	surfacePublic
)

// PrivateSurface is the private listener's: every route.
func PrivateSurface() Surface { return Surface{kind: surfacePrivate} }

// PublicSurface is the public listener's: the public routes, and the node
// routes while nodes (nil: never) reports true.
func PublicSurface(nodes func() bool) Surface { return Surface{kind: surfacePublic, nodes: nodes} }

// Valid reports whether s was made by PrivateSurface or PublicSurface.
func (s Surface) Valid() bool { return s.kind == surfacePrivate || s.kind == surfacePublic }

// IsPublic reports whether s is a public surface.
func (s Surface) IsPublic() bool { return s.kind == surfacePublic }

// Admits reports whether a route of class c is registered on s. A node
// route is registered on a public surface too, behind Nodes.
func (s Surface) Admits(c Class) bool {
	if !s.IsPublic() {
		return true
	}
	return c == ClassPublic || c == ClassNode
}

// NodesOn reports whether node routes answer on s.
func (s Surface) NodesOn() bool {
	return !s.IsPublic() || (s.nodes != nil && s.nodes())
}

// RouteClass is the class of the API route "METHOD /pattern".
func RouteClass(pattern string) (Class, bool) {
	for _, rt := range routeTable {
		if rt.pattern == pattern {
			return rt.class, true
		}
	}
	return 0, false
}

// checkClass panics on a route without a valid class.
func checkClass(pattern string, c Class) {
	if !c.Valid() {
		panic(fmt.Sprintf("api: route %s: no class", pattern))
	}
}

// guardNodes answers 404 while a node route is not on the public surface.
func guardNodes(s Surface, h http.HandlerFunc) http.HandlerFunc {
	if !s.IsPublic() {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.NodesOn() {
			unknownRoute(w)
			return
		}
		h(w, r)
	}
}
