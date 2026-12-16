// Package testshards tests scripts/test-shards.sh on a small module made for
// each case.
package testshards

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The module's package p: names that begin another's, subtests, a fuzz test,
// examples, a benchmark (go test runs none), a test that skips itself, and a
// name that p and p_test share. TestMain says in the file $RAN what ran.
var module = map[string]string{
	"go.mod":    "module example.test/m\n\ngo 1.26\n",
	"q/q.go":    "package q\n",
	"p/p.go":    "package p\n",
	"p/cwd.txt": "here\n",
	"p/a_test.go": `package p

import (
	"fmt"
	"os"
	"testing"
)

func ran(name string) {
	f, err := os.OpenFile(os.Getenv("RAN"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	fmt.Fprintln(f, name)
}

func TestA(t *testing.T) {
	ran("TestA")
	if _, err := os.Stat("cwd.txt"); err != nil {
		t.Error("not in the package's folder")
	}
}
func TestAB(t *testing.T)  { ran("TestAB"); fmt.Print("no newline at the end") }
func TestABC(t *testing.T) { ran("TestABC"); t.Skip("not today") }
func TestSub(t *testing.T) {
	for _, n := range []string{"TestA", "two words", "x/y"} {
		t.Run(n, func(t *testing.T) { ran("TestSub/" + n) })
	}
}
func TestShared(t *testing.T) { ran("p.TestShared") }
func Test_é(t *testing.T)     { ran("Test_é") }
func FuzzF(f *testing.F) {
	f.Add("one")
	f.Add("two")
	f.Fuzz(func(t *testing.T, s string) { ran("FuzzF/" + s) })
}
func BenchmarkB(b *testing.B) { ran("BenchmarkB") }
func Example() {
	ran("Example")
	fmt.Println("x")
	// Output: x
}
func Example_more() {
	ran("Example_more")
	// Output:
}
func Example_notRun() { ran("Example_notRun") }
`,
	"p/b_test.go": `package p_test

import (
	"os"
	"testing"
)

func TestShared(t *testing.T) {
	f, err := os.OpenFile(os.Getenv("RAN"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString("p_test.TestShared\n")
}
`,
}

func moduleDir(t *testing.T, more map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files := maps.Clone(module)
	maps.Copy(files, more)
	for name, text := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// run runs a command in dir and returns its output, the lines its tests
// wrote to $RAN (sorted) and whether it succeeded.
func run(t *testing.T, dir string, args ...string) (out string, ran []string, ok bool) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "ran")
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "RAN="+log, "GOFLAGS=", "GOWORK=off")
	b, err := cmd.CombinedOutput()
	if _, exit := err.(*exec.ExitError); err != nil && !exit {
		t.Fatal(err)
	}
	lines, _ := os.ReadFile(log)
	ran = strings.Split(strings.TrimSpace(string(lines)), "\n")
	slices.Sort(ran)
	return string(b), ran, err == nil
}

func shards(t *testing.T, dir string, args ...string) (out string, ran []string, ok bool) {
	t.Helper()
	script, err := filepath.Abs("../../scripts/test-shards.sh")
	if err != nil {
		t.Fatal(err)
	}
	return run(t, dir, append([]string{"sh", filepath.ToSlash(script)}, args...)...)
}

// notOnWindows skips a test on Windows: the script works in Git Bash too, but
// each case compiles a module, which takes minutes there.
func notOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("too slow on Windows")
	}
	t.Parallel()
}

// The parts, at once or one by one, run exactly what go test runs.
func TestShardsRunWhatGoTestRuns(t *testing.T) {
	notOnWindows(t)
	// A test added later, without a word to anyone.
	dir := moduleDir(t, map[string]string{"p/later_test.go": "package p\n\nimport \"testing\"\n\nfunc TestLater(t *testing.T) { ran(\"TestLater\") }\n"})
	out, want, ok := run(t, dir, "go", "test", "-count=1", "./p")
	if !ok || len(want) != 14 {
		t.Fatalf("go test ran %d: %q\n%s", len(want), want, out)
	}
	for _, n := range []string{"1", "3", "10"} {
		out, got, ok := shards(t, dir, "./p", n)
		if !ok || !slices.Equal(got, want) {
			t.Errorf("%s parts: ok %v, ran %q\nwant %q\n%s", n, ok, got, want, out)
		}
	}
	var got []string
	for _, part := range []string{"1/3", "2/3", "3/3"} {
		out, ran, ok := shards(t, dir, "./p", part)
		if !ok {
			t.Errorf("part %s failed:\n%s", part, out)
		}
		got = append(got, ran...)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("part by part: ran %q\nwant %q", got, want)
	}
}

// Whatever goes wrong in one part makes the whole run fail and is shown.
func TestShardsFail(t *testing.T) {
	notOnWindows(t)
	test := func(body string) map[string]string {
		return map[string]string{"p/z_test.go": "package p\n\nimport (\n\t\"os\"\n\t\"testing\"\n\t\"time\"\n)\n\nvar _, _ = os.Exit, time.Sleep\n\nvar _ testing.TB\n\n" + body}
	}
	for name, c := range map[string]struct {
		files map[string]string
		args  []string
		want  string // in the output
	}{
		"a failing test": {test(`func TestZ(t *testing.T) { t.Error("it broke") }`), []string{"./p", "3"}, "it broke"},
		"a failing subtest": {test(`func TestZ(t *testing.T) { t.Run("s", func(t *testing.T) { t.Error("it broke") }) }`),
			[]string{"./p", "3"}, "--- FAIL: TestZ/s"},
		"a failing example":                 {test("func ExampleZ() {\n\tprintln()\n\t// Output: z\n}\n\ntype Z int"), []string{"./p", "3"}, "--- FAIL: ExampleZ"},
		"a panic":                           {test(`func TestZ(t *testing.T) { panic("it broke") }`), []string{"./p", "3"}, "panic: it broke"},
		"a time limit":                      {test(`func TestZ(t *testing.T) { time.Sleep(time.Hour) }`), []string{"-timeout", "2s", "./p", "3"}, "test timed out after 2s"},
		"a test that ends the process well": {test(`func TestZ(t *testing.T) { os.Exit(0) }`), []string{"./p", "3"}, "FAIL"},
		"tests that did not run":            {test(`func TestMain(m *testing.M) { for _, a := range os.Args { if a == "-test.list" { m.Run() } } }`), []string{"./p", "3"}, "Did not pass"},
		"a list with something else in it":  {test(`func init() { os.Stdout.WriteString("hello you\n") }`), []string{"./p", "3"}, "are no tests"},
		"a list that cannot be had":         {test(`func init() { os.Exit(1) }`), []string{"./p", "3"}, "does not list its tests"},
		"an empty list":                     {test(`func TestMain(m *testing.M) {}`), []string{"./p", "3"}, "lists no tests"},
		"code that does not compile":        {test(`func TestZ(t *testing.T) { z }`), []string{"./p", "3"}, "undefined: z"},
		"a part without tests":              {nil, []string{"./p", "11"}, "part 10 of 11 has no tests"},
		"a part that is none":               {nil, []string{"./p", "4/3"}, "no part 4 of 3"},
		"part 0":                            {nil, []string{"./p", "0/3"}, "neither"},
		"no number":                         {nil, []string{"./p", "x"}, "neither"},
		"a package without tests":           {nil, []string{"./q", "3"}, "no tests"},
		"no such package":                   {nil, []string{"./none", "3"}, "go list failed"},
		"another package's failing test":    {test(`func TestZ(t *testing.T) { t.Error("it broke") }`), []string{"others", "./q"}, "it broke"},
		"others than no such package":       {nil, []string{"others", "./none"}, "go list failed"},
		"others, but there are none":        {nil, []string{"others", "./p", "./q"}, "no other package"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, _, ok := shards(t, moduleDir(t, c.files), c.args...)
			if ok || !strings.Contains(out, c.want) {
				t.Errorf("ok %v, want a failure that says %q:\n%s", ok, c.want, out)
			}
		})
	}
}

// The race detector still watches our code, in a part and in the others.
func TestShardsFindRaces(t *testing.T) {
	notOnWindows(t)
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("the race detector needs a C compiler")
	}
	dir := moduleDir(t, map[string]string{"p/z_test.go": `package p

import "testing"

func TestZ(t *testing.T) {
	n, done := 0, make(chan bool)
	go func() { n++; close(done) }()
	n++
	<-done
}
`})
	for _, args := range [][]string{{"-race", "./p", "3"}, {"-race", "others", "./q"}} {
		if out, _, ok := shards(t, dir, args...); ok || !strings.Contains(out, "DATA RACE") {
			t.Errorf("%q: ok %v, want a failure that shows the race:\n%s", args, ok, out)
		}
	}
	if out, _, ok := shards(t, dir, "./p", "3"); !ok {
		t.Errorf("without -race it must pass:\n%s", out)
	}
}

type job struct {
	Needs    []string
	If       any `yaml:"if"`
	MayFail  any `yaml:"continue-on-error"`
	Strategy struct {
		Matrix map[string][]any
	}
	Steps []struct {
		Run     string
		If      any `yaml:"if"`
		MayFail any `yaml:"continue-on-error"`
	}
}

// The workflows run every part of every package they split, and the packages
// they split are the ones left out of the others. The release is signed only
// after all of them.
func TestWorkflowsRunEveryPart(t *testing.T) {
	part := regexp.MustCompile(`^sh scripts/test-shards\.sh -race -timeout \d+m (\S+) (.+)$`)
	for _, file := range []string{"test.yml", "release.yml"} {
		b, err := os.ReadFile("../../.github/workflows/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var w struct{ Jobs map[string]job }
		if err := yaml.Unmarshal(b, &w); err != nil {
			t.Fatal(err)
		}
		var split, left []string
		for name, j := range w.Jobs {
			for _, s := range j.Steps {
				if !strings.Contains(s.Run, "test-shards.sh") {
					continue
				}
				if j.If != nil || j.MayFail != nil || s.If != nil || s.MayFail != nil {
					t.Errorf("%s: job %s may be left out, or fail", file, name)
				}
				if file == "release.yml" && !slices.Contains(w.Jobs["publish"].Needs, name) {
					t.Errorf("%s: publish does not wait for %s", file, name)
				}
				if _, names, ok := strings.Cut(s.Run, " others "); ok {
					left = append(left, strings.Fields(names)...)
					continue
				}
				m := part.FindStringSubmatch(strings.TrimSpace(s.Run))
				if m == nil {
					t.Errorf("%s: job %s: cannot read %q", file, name, s.Run)
					continue
				}
				split = append(split, m[1])
				if m[2] != "${{ matrix.part }}/${{ strategy.job-total }}" || len(j.Strategy.Matrix) != 1 {
					t.Errorf("%s: job %s runs part %s, want part matrix.part of strategy.job-total and no other matrix", file, name, m[2])
				}
				for i, p := range j.Strategy.Matrix["part"] {
					if p != i+1 {
						t.Errorf("%s: job %s: the parts are %v, want 1, 2, 3 ...", file, name, j.Strategy.Matrix["part"])
					}
				}
			}
		}
		slices.Sort(split)
		slices.Sort(left)
		if len(split) == 0 || !slices.Equal(split, left) {
			t.Errorf("%s: split are %q, and left out of the others %q", file, split, left)
		}
	}
}
