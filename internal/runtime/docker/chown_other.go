//go:build !linux

package docker

import "os"

func chown(*os.File, int, int) error { return nil }

func fileGroup(string) (int, bool) { return 0, false }
