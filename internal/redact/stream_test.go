package redact

import (
	"io"
	"strings"
	"testing"
)

// chunks is a reader that hands out its parts one Read at a time.
type chunks struct{ parts []string }

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.parts[0])
	c.parts[0] = c.parts[0][n:]
	if c.parts[0] == "" {
		c.parts = c.parts[1:]
	}
	return n, nil
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestValuesMinSkipsShort(t *testing.T) {
	if got := ValuesMin("a 1234567 b 12345678 c", "1234567", "12345678"); got != "a 1234567 b "+Marker+" c" {
		t.Errorf("got %q", got)
	}
}

// A value split across two reads of the source is still redacted.
func TestReaderRedactsAcrossReads(t *testing.T) {
	src := &chunks{parts: []string{"abc s3cr3t-va", "lue-123 def\n", "tail s3cr3t-value-123"}}
	got := readAll(t, NewReader(src, []string{"s3cr3t-value-123"}, 64<<10))
	if want := "abc " + Marker + " def\ntail " + Marker; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A line longer than maxLine is redacted in windows: a value straddling a
// window's edge is still caught, and nothing is lost or repeated.
func TestReaderLongLineWindows(t *testing.T) {
	v := "s3cr3t-value-123"
	for at := 0; at < 80; at++ {
		line := strings.Repeat("x", at) + v + strings.Repeat("y", 100-at) + "\n"
		var parts []string
		for i := 0; i < len(line); i += 7 {
			parts = append(parts, line[i:min(i+7, len(line))])
		}
		got := readAll(t, NewReader(&chunks{parts: parts}, []string{v}, 40))
		want := strings.Repeat("x", at) + Marker + strings.Repeat("y", 100-at) + "\n"
		if got != want {
			t.Fatalf("value at %d: got %q, want %q", at, got, want)
		}
	}
}

func TestReaderNoValuesPassesThrough(t *testing.T) {
	in := "one\ntwo\nthree"
	if got := readAll(t, NewReader(strings.NewReader(in), nil, 16)); got != in {
		t.Errorf("got %q", got)
	}
}

// Window redacts s[from:] as it reads with s[:from] in front: a value that
// began before from leaves no byte after it.
func TestWindowRedactsAValueBegunBefore(t *testing.T) {
	v := "s3cr3t-value-123"
	s := "abc " + v + " def"
	for from := 0; from <= len(s); from++ {
		got := Window(s, from, v)
		if containsPart(got, v) {
			t.Fatalf("from %d: %q keeps part of the value", from, got)
		}
	}
	if got := Window(s, 8, v); got != Marker+" def" {
		t.Errorf("got %q", got)
	}
	if got := Window(s, 0, v); got != "abc "+Marker+" def" {
		t.Errorf("got %q", got)
	}
}

// containsPart reports whether s holds 4 or more bytes of v in a row.
func containsPart(s, v string) bool {
	for i := 0; i+4 <= len(v); i++ {
		if strings.Contains(s, v[i:i+4]) {
			return true
		}
	}
	return false
}

// A value that spans lines is redacted line by line.
func TestReaderMultiLineValue(t *testing.T) {
	key := "-----BEGIN KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END KEY-----"
	got := readAll(t, NewReader(strings.NewReader("loaded\n"+key+"\ndone\n"), Long(Lines([]string{key})), 1<<10))
	if strings.Contains(got, "MIIEvQIBADANBgkq") || !strings.HasPrefix(got, "loaded\n") || !strings.HasSuffix(got, "done\n") {
		t.Errorf("got %q", got)
	}
}
