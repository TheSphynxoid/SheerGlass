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
// so placement is stable.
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
	return cands[0], nil
}
