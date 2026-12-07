//go:build !linux

package api

func chownLike(string, ...string) {}
