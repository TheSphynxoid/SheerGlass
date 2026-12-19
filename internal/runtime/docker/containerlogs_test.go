package docker

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// frame appends one frame of Docker's multiplexed stream to mux.
func frame(mux *bytes.Buffer, st stdcopy.StdType, s string) {
	mux.Write([]byte{byte(st), 0, 0, 0})
	binary.Write(mux, binary.BigEndian, uint32(len(s)))
	mux.WriteString(s)
}

func TestContainerLogsFramesLines(t *testing.T) {
	var mux bytes.Buffer
	// A line split across two frames, a stderr line, and a last line
	// without a newline.
	frame(&mux, stdcopy.Stdout, "2026-12-06T10:00:00.000000001Z one\n2026-12-06T10:00:01.5Z tw")
	frame(&mux, stdcopy.Stderr, "2026-12-06T10:00:02Z oops\n")
	frame(&mux, stdcopy.Stdout, "o\n2026-12-06T10:00:03.25Z last")

	var got bytes.Buffer
	if err := frameLogs(&got, &mux, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(got.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4: %q", len(lines), got.String())
	}
	for _, l := range lines {
		ts, _, ok := strings.Cut(l, " ")
		if _, err := time.Parse(time.RFC3339Nano, ts); !ok || err != nil {
			t.Errorf("line %q does not start with an RFC3339Nano time", l)
		}
	}
	if !strings.HasSuffix(got.String(), "last\n") || !strings.Contains(got.String(), "two\n") {
		t.Errorf("framing lost or split a line: %q", got.String())
	}
}

func TestContainerLogsCapsALine(t *testing.T) {
	var mux bytes.Buffer
	frame(&mux, stdcopy.Stdout, strings.Repeat("x", 3*maxLogLine))
	frame(&mux, stdcopy.Stdout, "\n2026-12-06T10:00:00Z next\n")
	var got bytes.Buffer
	if err := frameLogs(&got, &mux, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(got.String(), "\n"), "\n")
	if len(lines) != 2 || len(lines[0]) != maxLogLine || lines[1] != "2026-12-06T10:00:00Z next" {
		t.Errorf("lines = %d, first %d bytes; want 2 and %d", len(lines), len(lines[0]), maxLogLine)
	}
}

func TestContainerLogsRefusal(t *testing.T) {
	sel := map[string]string{"test.instance": "a"}
	for name, tc := range map[string]struct {
		labels   map[string]string
		selector map[string]string
		ok       bool
	}{
		"managed":              {map[string]string{resolve.LabelManaged: "true"}, nil, true},
		"an image's run label": {map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "c", resolve.LabelRun: "rn-1"}, nil, true},
		"unlabeled":            {nil, nil, false},
		"false":                {map[string]string{resolve.LabelManaged: "false"}, nil, false},
		"run":                  {map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "c", resolve.LabelRun: "rn-1"}, nil, false},
		"selector matches":     {map[string]string{resolve.LabelManaged: "true", "test.instance": "a"}, sel, true},
		"selector missing":     {map[string]string{resolve.LabelManaged: "true"}, sel, false},
		"selector other":       {map[string]string{resolve.LabelManaged: "true", "test.instance": "b"}, sel, false},
	} {
		d := &Driver{Selector: tc.selector}
		c := "c"
		if name == "run" {
			c = "sg-c_run_1"
		}
		err := d.checkLogsReadable(c, tc.labels)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
	}
}
