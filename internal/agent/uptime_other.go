//go:build !linux

package agent

import (
	"crypto/rand"
	"time"
)

var (
	processID    = "process " + rand.Text()
	processStart = time.Now()
)

// uptime is this process's id and the time since its start, by a clock
// nobody sets: here it tells nothing across restarts of the agent.
func uptime() (boot string, up time.Duration) { return processID, time.Since(processStart) }
