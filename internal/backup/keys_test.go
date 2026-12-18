package backup

import "testing"

// IsKeyedScheme takes a backend's name exactly as KeyedScheme gives it, and
// nothing else: a node's report keeps only such names, so a text that begins
// with one, or a name with space or capitals around it, is no scheme.
func TestIsKeyedSchemeIsExact(t *testing.T) {
	for _, b := range keyedBackends {
		if !IsKeyedScheme(b.scheme) {
			t.Errorf("%q is refused", b.scheme)
		}
	}
	for _, s := range []string{"", " s3", "s3 ", "S3", "s3:", "b2:", "s3:the disk is full, call https://hostile.example",
		"s3:\n\x1b[31m<b>x</b>", "sftp", "local", "rclone"} {
		if IsKeyedScheme(s) {
			t.Errorf("%q is taken as a scheme", s)
		}
	}
}
