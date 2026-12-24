package resolve

import (
	"errors"
	"fmt"
	"sort"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// needs maps a placement need to the test a node must pass.
var needs = map[string]func(store.Node) bool{
	"gpu": func(n store.Node) bool { return len(n.GPUs) > 0 },
}

// Place picks the node a service runs on. Candidates are filtered by node
// name (or id), arch, location and needs, in that order; the error names the
// first requirement no machine meets. Among candidates the first by name wins,
// so placement is stable. A node whose key awaits the organisation's approval
// (KeyHold) is never chosen: when it is all that fits, the error says so and
// what approves it.
func Place(p spec.Placement, nodes []store.Node) (store.Node, error) {
	if len(nodes) == 0 {
		return store.Node{}, errors.New("no machines registered")
	}
	cands := append([]store.Node(nil), nodes...)
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].Name != cands[j].Name {
			return cands[i].Name < cands[j].Name
		}
		return cands[i].ID < cands[j].ID
	})
	filter := func(keep func(store.Node) bool, unmet string) error {
		var out []store.Node
		for _, n := range cands {
			if keep(n) {
				out = append(out, n)
			}
		}
		if len(out) == 0 {
			return errors.New(unmet)
		}
		cands = out
		return nil
	}
	if p.Node != "" {
		if err := filter(func(n store.Node) bool { return n.Name == p.Node || n.ID == p.Node },
			fmt.Sprintf("no machine named %q", p.Node)); err != nil {
			return store.Node{}, err
		}
	}
	if p.Arch != "" {
		if err := filter(func(n store.Node) bool { return n.Arch == p.Arch },
			"no machine has arch "+p.Arch); err != nil {
			return store.Node{}, err
		}
	}
	if p.Location != "" {
		if err := filter(func(n store.Node) bool { return n.Location == p.Location },
			"no machine is in location "+p.Location); err != nil {
			return store.Node{}, err
		}
	}
	for _, need := range p.Needs {
		test, ok := needs[need]
		if !ok {
			return store.Node{}, fmt.Errorf("unknown placement need %q", need)
		}
		if err := filter(test, "no machine has "+need); err != nil {
			return store.Node{}, err
		}
	}
	if err := filter(func(n store.Node) bool { return n.KeyHold == "" }, heldText(cands)); err != nil {
		return store.Node{}, &KeyHeldError{msg: err.Error()}
	}
	return cands[0], nil
}

// KeyHeldError is Place's refusal when every node that fits awaits the
// organisation's approval of its key: the state of the node, not a fault of
// the request, which a caller answers as a conflict.
type KeyHeldError struct{ msg string }

func (e *KeyHeldError) Error() string { return e.msg }

// heldText is the refusal of a placement whose every candidate, nodes, awaits
// the organisation's approval of its key: nothing of the organisation is
// placed on such a node, nor sealed or sent to it, until an owner approves.
func heldText(nodes []store.Node) string {
	n := nodes[0]
	what := "its key " + n.KeyHold
	if n.KeyHold == store.NoKeyHold {
		what = "it with no key"
	}
	more := ""
	if len(nodes) > 1 {
		more = fmt.Sprintf("; %d more nodes that would fit await it too", len(nodes)-1)
	}
	return fmt.Sprintf("node %s awaits this organisation's approval of %s: nothing of this organisation's is placed on it, "+
		"sealed to it or sent to it until an owner approves it with `sheerglass nodes approve-key %s %s` (or on the Nodes page)%s",
		n.Name, what, n.Name, n.KeyHold, more)
}
