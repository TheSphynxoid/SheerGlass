package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// A folder whose access list gives everyone rights on all that is made in it
// gives them neither on the working folder nor on the download.
func TestStageDropsTheAccessList(t *testing.T) {
	folder := t.TempDir()
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow write,append,add_file,file_inherit,directory_inherit", folder).CombinedOutput(); err != nil {
		t.Fatalf("chmod: %v %s", err, out)
	}
	list := func(path string) string {
		out, err := exec.Command("/bin/ls", "-lde", path).CombinedOutput()
		if err != nil {
			t.Fatalf("ls: %v %s", err, out)
		}
		return string(out)
	}
	plain := filepath.Join(folder, "plain")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(list(plain), "everyone") {
		t.Fatalf("the list isn't handed down: %s", list(plain))
	}
	st, err := openStage(t.Context(), clock.Real, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	file := filepath.Join(st.files, "new")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{st.dir, st.files, file} {
		if got := list(p); strings.Contains(got, "everyone") {
			t.Errorf("%s", got)
		}
	}
}
