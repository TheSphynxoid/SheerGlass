package redact

import (
	"bytes"
	"io"
)

// NewReader redacts values (see Values) from what r yields, line by line:
// a line is held until its newline (or r's end) so that a value split
// across two reads of r is still found. A line longer than maxLine is
// redacted in windows of maxLine, each cut where no value can straddle it
// (the last bytes, as long as the longest value, wait for the next
// window). With no non-empty value r is returned as it is.
func NewReader(r io.Reader, values []string, maxLine int) io.Reader {
	longest := 0
	var vals []string
	for _, v := range values {
		if v != "" {
			vals = append(vals, v)
			longest = max(longest, len(v))
		}
	}
	if len(vals) == 0 {
		return r
	}
	return &reader{src: r, values: vals, longest: longest, maxLine: max(maxLine, 2*longest)}
}

type reader struct {
	src     io.Reader
	values  []string
	longest int
	maxLine int
	in      []byte // read from src, not yet redacted
	out     []byte // redacted, not yet handed out
	err     error  // src's error, handed out once in and out are empty
}

func (r *reader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.err != nil {
			if len(r.in) > 0 {
				r.out = []byte(Values(string(r.in), r.values...))
				r.in = nil
				continue
			}
			return 0, r.err
		}
		var buf [32 << 10]byte
		n, err := r.src.Read(buf[:])
		r.in = append(r.in, buf[:n]...)
		r.err = err
		r.cut()
		if n == 0 && err == nil {
			return 0, nil
		}
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// cut moves every complete line of in, and of an over-long line every
// window that is safe to redact, to out.
func (r *reader) cut() {
	if i := bytes.LastIndexByte(r.in, '\n'); i >= 0 {
		r.out = append(r.out, Values(string(r.in[:i+1]), r.values...)...)
		r.in = r.in[i+1:]
	}
	for len(r.in) >= r.maxLine {
		s := string(r.in)
		at := len(s) - (r.longest - 1)
		// A value that begins before at ends inside s (at most longest-1
		// bytes follow at), so it is seen whole; one that crosses at moves
		// the cut back to its start.
		for _, sp := range spans(s, r.values) {
			if sp.from < at && sp.to > at {
				at = sp.from
			}
		}
		if at <= 0 {
			return
		}
		r.out = append(r.out, Values(s[:at], r.values...)...)
		r.in = r.in[at:]
	}
}
