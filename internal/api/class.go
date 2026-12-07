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
	// node registration, and the box's own settings, zones, DNS and status.
	ClassPrivate
	// ClassNode routes are the agent's. They are always on the private
	// listener and are on the public one only while Surface.Nodes says so.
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

// Surface is the listener a handler is built for. The zero value is the
// private listener: every route.
type Surface struct {
	// Public builds the public listener's handler: public routes, and node
	// routes behind Nodes.
	Public bool
	// Nodes says, per request, whether node routes answer on a public
	// surface; nil is false.
	Nodes func() bool
}

// PrivateSurface serves every route.
var PrivateSurface = Surface{}

// Admits reports whether a route of class c is registered on s. A node
// route is registered on a public surface too, behind Nodes.
func (s Surface) Admits(c Class) bool {
	if !s.Public {
		return true
	}
	return c == ClassPublic || c == ClassNode
}

// NodesOn reports whether node routes answer on s.
func (s Surface) NodesOn() bool {
	return !s.Public || (s.Nodes != nil && s.Nodes())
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
	if !s.Public {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.NodesOn() {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		h(w, r)
	}
}
