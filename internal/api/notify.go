package api

import "sync"

// notifier wakes assignment long-polls when a node's assignment changes.
// Each key has a channel that is closed (and replaced) on notify.
type notifier struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

func newNotifier() *notifier { return &notifier{ch: map[string]chan struct{}{}} }

func nodeKey(org, nodeID string) string { return org + "\x00" + nodeID }

// wait returns a channel closed at the next notify of key. Take it before
// reading the stored generation so a change in between is not missed.
func (n *notifier) wait(key string) <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, ok := n.ch[key]
	if !ok {
		c = make(chan struct{})
		n.ch[key] = c
	}
	return c
}

// notify wakes every waiter of key.
func (n *notifier) notify(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c, ok := n.ch[key]; ok {
		close(c)
		delete(n.ch, key)
	}
}
