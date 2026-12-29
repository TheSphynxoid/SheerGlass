//go:build !linux

// Package nodump keeps a process that holds keys from leaving them in a core
// dump. Only Linux runs the server and the agent; elsewhere it does nothing.
package nodump

// AllowEnv, set to 1, leaves dumps on (Linux).
const AllowEnv = "SHEERGLASS_ALLOW_CORE_DUMPS"

// Set does nothing off Linux.
func Set() (allowed bool, err error) { return false, nil }

// Chosen is false off Linux: Set gives no flag there.
func Chosen() (int, bool) { return 0, false }
