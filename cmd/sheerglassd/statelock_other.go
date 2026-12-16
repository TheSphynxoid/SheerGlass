//go:build !linux

package main

// lockState does nothing here: SheerGlass runs on Linux.
func lockState(string) (release func(), err error) { return func() {}, nil }

func ownState(string) error { return nil }
