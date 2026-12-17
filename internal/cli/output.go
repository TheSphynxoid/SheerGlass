package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
)

// table writes tab-separated rows as aligned columns; Flush it. Nothing it
// writes holds a character that a terminal acts on, whatever the rows hold.
type table struct{ *tabwriter.Writer }

// newTable is a table writing to w.
func newTable(w io.Writer) table {
	return table{tabwriter.NewWriter(controlFree{w}, 0, 0, 2, ' ', 0)}
}

// row writes one row of cells that hold text from outside: each is escaped to
// stay in its cell and on its line.
func (t table) row(cells ...string) {
	for i, s := range cells {
		cells[i] = termLine(s)
	}
	fmt.Fprintln(t, strings.Join(cells, "\t"))
}

// controlFree writes to w with every character that a terminal acts on
// escaped, line breaks and tabs excepted: the table's own.
type controlFree struct{ w io.Writer }

func (c controlFree) Write(p []byte) (int, error) {
	if _, err := io.WriteString(c.w, termSafe(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// printJSON writes v as indented JSON, for --json.
func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// when formats a time in UTC; zero is "never".
func when(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02T15:04Z")
}

// orDash shows an empty cell as "-".
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// marked prefixes s with "! " when bad, so problems stand out.
func marked(s string, bad bool) string {
	if bad {
		return "! " + s
	}
	return s
}

// humanBytes formats n in binary units.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
