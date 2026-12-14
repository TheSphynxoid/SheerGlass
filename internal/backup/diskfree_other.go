//go:build !linux

package backup

// diskFree cannot tell the free space here: checks restore in batches of
// FullCheckBatchBytes without a free-space guard.
func diskFree(string) (int64, bool) { return 0, false }
