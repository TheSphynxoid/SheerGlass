//go:build browser

package ui

import (
	"os/exec"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// runJob puts the test binary in a job that ends with it. What it starts is
// in the job too, and so are the browser's own children.
var runJob = sync.OnceValue(func() error {
	job, err := windows.CreateJobObject(nil, nil) // closed when the binary ends
	if err != nil {
		return err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	return windows.AssignProcessToJobObject(job, windows.CurrentProcess())
})

// endWithTheRun makes the system end a browser when the test binary ends,
// however that comes about: at its time limit nothing is cleaned up.
func endWithTheRun(t *testing.T, _ *exec.Cmd) {
	t.Helper()
	if err := runJob(); err != nil {
		t.Fatalf("a job for the browsers: %v", err)
	}
}
