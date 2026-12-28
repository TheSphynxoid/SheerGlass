//go:build !linux

package agent

import "net"

// peerUID is -1 here: the system does not tell who connected.
func peerUID(net.Conn) int { return -1 }
