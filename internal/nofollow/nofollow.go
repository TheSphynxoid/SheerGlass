// Package nofollow runs a host program on a volume's directory, as root,
// where no symbolic link inside that directory is followed: the program runs
// in a mount namespace of its own, in which the directory is mounted on
// itself, with every mount inside it (a disk, a tmpfs, a directory bound
// there, as the app's containers see them), and each of those mounts has
// nosymfollow (MS_NOSYMFOLLOW, Linux 5.10 or later), read-only unless it
// writes there. One that can't be given it fails the command before the
// program runs. Paths stay as they are, so restic's snapshots name
// the same paths, and links are still read and made as links; but a link that
// the app's container puts on the way to a file (by swapping a directory for
// it while the program walks the volume) leads nowhere, where it would lead
// root to read or write any file of the host.
//
// The namespace is made by the program's own binary run again
// (/proc/self/exe) under the name HelperName: a binary that links this
// package does that work from its init, before anything else of it runs,
// and then becomes the program asked for.
package nofollow

import (
	"bytes"
	"errors"
	"os/exec"
)

// HelperName is the name (argv[0]) the binary is run again under to set up
// the namespace.
const HelperName = "sheerglass-nofollow"

// ExitUnsupported is the helper's exit status when the kernel can't mount
// the directory without following links; ExitSetup when the namespace or
// the mount can't be made for another reason. Each comes with one line on
// standard error that begins with HelperName and a colon.
const (
	ExitUnsupported = 87
	ExitSetup       = 88
)

// ErrUnsupported is the guard missing on this node: its kernel (or its
// system) can't mount a directory without following links in it.
var ErrUnsupported = errors.New("this node can't mount a volume so that no link in it is followed (nosymfollow needs Linux 5.10 or later, and the agent must be able to make a mount namespace)")

// Unsupported reports whether err, from running a Command whose standard
// error was stderr, is the helper saying the guard can't be set up here
// (ExitUnsupported or ExitSetup): the program asked for never ran.
func Unsupported(err error, stderr []byte) bool {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return false
	}
	code := ee.ExitCode()
	return (code == ExitUnsupported || code == ExitSetup) && bytes.HasPrefix(stderr, []byte(HelperName+": "))
}
