package cli

import "os"

// keepGroup has nothing to do on Windows: the new file, made in the same
// folder, takes the folder's inherited access entries as the old one had.
func keepGroup(*os.File, os.FileInfo) error { return nil }
