package ingress

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// sourcePath resolves rel against this package's source directory, so tests
// read testdata from any working directory. A binary cross-compiled on
// Windows and run under WSL sees the Windows path, so "C:/x" is also tried
// as "/mnt/c/x".
func sourcePath(t *testing.T, rel string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller information")
	}
	p := filepath.Join(filepath.Dir(file), filepath.FromSlash(rel))
	if _, err := os.Stat(p); err == nil {
		return p
	}
	slash := filepath.ToSlash(p)
	if len(slash) > 2 && slash[1] == ':' {
		wsl := "/mnt/" + strings.ToLower(slash[:1]) + slash[2:]
		if _, err := os.Stat(wsl); err == nil {
			return wsl
		}
	}
	return p
}
