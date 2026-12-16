package main

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows reads the properties as its file dialog does.
func TestWindowsReadsTheProperties(t *testing.T) {
	exe := build(t, "v1.2.3+4.gabc1234")
	n, err := windows.GetFileVersionInfoSize(exe, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, n)
	if err := windows.GetFileVersionInfo(exe, 0, n, unsafe.Pointer(&b[0])); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"ProductName": "SheerGlass", "FileDescription": description,
		"ProductVersion": "1.2.3+4.gabc1234", "FileVersion": "1.2.3+4.gabc1234", "OriginalFilename": "sheerglass.exe"} {
		var p *uint16
		var l uint32
		if err := windows.VerQueryValue(unsafe.Pointer(&b[0]), `\StringFileInfo\040904b0\`+key, unsafe.Pointer(&p), &l); err != nil {
			t.Errorf("%s: %v", key, err)
			continue
		}
		if got := windows.UTF16PtrToString(p); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var l uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&b[0]), `\`, unsafe.Pointer(&fixed), &l); err != nil {
		t.Fatal(err)
	}
	if fixed.Signature != 0xfeef04bd || fixed.FileVersionMS != 1<<16|2 || fixed.FileVersionLS != 3<<16|4 {
		t.Errorf("%+v", fixed)
	}
}
