package api

import "sync"

// notifier wakes long-polls when what they wait for changes: a node's
// assignment, or a run's output. Each key has a channel that is closed (and
// replaced) on notify.
type notifier struct {
	mu sync.Mutex
	ch map[string]*waiters
}

// waiters is a key's channel and how many hold it through hold.
type waiters struct {
	c chan struct{}
	n int
}

func newNotifier() *notifier { return &notifier{ch: map[string]*waiters{}} }

// nodeKey is the key of node nodeID's wake, follow, key challenge, seal
// check and sg-edge gateway: the node's, whichever organisations it serves.
func nodeKey(nodeID string) string { return "node\x00" + nodeID }

// wait returns a channel closed at the next notify of key. Take it before
// reading the stored generation so a change in between is not missed. The
// key's entry stays until the next notify.
func (n *notifier) wait(key string) <-chan struct{} {
	c, _ := n.hold(key)
	return c
}

// hold is wait for a key that may never be notified (a run's output): its
// release drops the key's entry once no one holds it, so a wait that ends
// without a notify leaves nothing behind. release may be called more than
// once.
func (n *notifier) hold(key string) (<-chan struct{}, func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	w, ok := n.ch[key]
	if !ok {
		w = &waiters{c: make(chan struct{})}
		n.ch[key] = w
	}
	w.n++
	var once sync.Once
	return w.c, func() {
		once.Do(func() {
			n.mu.Lock()
			defer n.mu.Unlock()
			w.n--
			if w.n == 0 && n.ch[key] == w {
				delete(n.ch, key)
			}
		})
	}
}

// notify wakes every waiter of key.
func (n *notifier) notify(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if w, ok := n.ch[key]; ok {
		close(w.c)
		delete(n.ch, key)
	}
}

// len is how many keys have an entry (for tests).
func (n *notifier) len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.ch)
}
