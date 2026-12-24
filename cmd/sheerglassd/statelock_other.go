//go:build !linux

package main

import "os"

// lockState does nothing here: SheerGlass runs on Linux.
func lockState(string) (release func(), err error) { return func() {}, nil }

func ownState(string) error { return nil }

func owners(string) map[string]int { return nil }

func giveBack(string, map[string]int) error { return nil }

func ownLikeFolder(*os.File, string) error { return nil }

const syscallNoFollow = 0
