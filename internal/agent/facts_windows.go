//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// memoryStatusEx is MEMORYSTATUSEX.
type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

var procGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

// memoryMB calls GlobalMemoryStatusEx.
func memoryMB() (int, error) {
	m := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	r, _, err := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	if r == 0 {
		return 0, err
	}
	return int(m.TotalPhys / (1 << 20)), nil
}

// disks reports the volume holding the state dir (the first path).
func disks(paths []string) ([]store.Disk, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	abs, err := filepath.Abs(paths[0])
	if err != nil {
		return nil, err
	}
	abs = existing(abs, func(s string) error { _, err := os.Stat(s); return err })
	p, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return nil, err
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree); err != nil {
		return nil, err
	}
	mount := filepath.VolumeName(abs)
	if !strings.HasSuffix(mount, `\`) {
		mount += `\`
	}
	return []store.Disk{{Mount: mount, SizeBytes: int64(total), FreeBytes: int64(free)}}, nil
}
