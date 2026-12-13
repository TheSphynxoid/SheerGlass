package api

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"slices"
	"strings"
	"sync"
)

// pending is one request handed to a node (a copy-out, a node's part of a
// log read) between the caller and the node's answer: req goes to the
// node with its next poll, the head of its answer (A) arrives on answer,
// and the node's handler writes the body into pw while the caller reads
// pr. The caller may stop reading with stop, which the handler watches
// (gone) to end the node's upload without waiting for its next byte.
type pending[R, A any] struct {
	org, node, id string
	req           R
	delivered     bool // handed to the node
	answered      bool // the node's answer arrived (once)
	answer        chan A
	pr            *io.PipeReader
	pw            *io.PipeWriter
	gone          chan struct{} // closed by stop
	stopOnce      sync.Once
}

// newPending returns a pending request of org's node with a fresh pipe
// and a buffered answer channel.
func newPending[R, A any](org, node, id string, req R) *pending[R, A] {
	pr, pw := io.Pipe()
	return &pending[R, A]{org: org, node: node, id: id, req: req, answer: make(chan A, 1), pr: pr, pw: pw, gone: make(chan struct{})}
}

// stop ends the caller's reading: the handler's next write into pw fails
// with err (the first err given stays), and gone is closed.
func (p *pending[R, A]) stop(err error) {
	p.pr.CloseWithError(err)
	p.stopOnce.Do(func() { close(p.gone) })
}

// pendingTable holds the pending requests of one kind, by org and id.
// Only the caller that adds requests removes them.
type pendingTable[R, A any] struct {
	mu sync.Mutex
	m  map[string]*pending[R, A]
}

func newPendingTable[R, A any]() *pendingTable[R, A] {
	return &pendingTable[R, A]{m: map[string]*pending[R, A]{}}
}

func pendingKey(org, id string) string { return org + "\x00" + id }

// newPendingID returns a random request id with prefix ("cp-", "lg-").
func newPendingID(prefix string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

// add puts ps in the table.
func (t *pendingTable[R, A]) add(ps ...*pending[R, A]) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range ps {
		t.m[pendingKey(p.org, p.id)] = p
	}
}

// take hands out the node's undelivered requests of the organisations
// orgs (those it is granted to) in id order, marking them delivered.
func (t *pendingTable[R, A]) take(orgs []string, node string) []R {
	t.mu.Lock()
	defer t.mu.Unlock()
	var ps []*pending[R, A]
	for _, p := range t.m {
		if slices.Contains(orgs, p.org) && p.node == node && !p.delivered {
			p.delivered = true
			ps = append(ps, p)
		}
	}
	slices.SortFunc(ps, func(a, b *pending[R, A]) int { return strings.Compare(a.id, b.id) })
	out := make([]R, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.req)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// count is how many of node's requests keep admits, of every organisation
// (a node is the box's, and may be shared), handed out or not, answered
// or not: a request counts until its caller drops it.
func (t *pendingTable[R, A]) count(node string, keep func(R) bool) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, p := range t.m {
		if p.node == node && keep(p.req) {
			n++
		}
	}
	return n
}

// claim takes the node's answer a to request id, of one of the
// organisations orgs (those it is granted to): only the node it was handed
// to, once. nil when there is no such request for this node.
func (t *pendingTable[R, A]) claim(orgs []string, node, id string, a A) *pending[R, A] {
	t.mu.Lock()
	defer t.mu.Unlock()
	var p *pending[R, A]
	for _, org := range orgs {
		if q, ok := t.m[pendingKey(org, id)]; ok && q.node == node {
			p = q
			break
		}
	}
	if p == nil || !p.delivered || p.answered {
		return nil
	}
	p.answered = true
	p.answer <- a // buffered: never blocks
	return p
}

// drop removes ps from the table and reports whether the last one was
// answered (an answer claimed just before is still taken).
func (t *pendingTable[R, A]) drop(ps ...*pending[R, A]) (answered bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range ps {
		delete(t.m, pendingKey(p.org, p.id))
		answered = p.answered
	}
	return answered
}
