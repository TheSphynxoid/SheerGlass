//go:build !unix

package safefile

// noBlock is nothing off Unix (tests only).
const noBlock = 0
