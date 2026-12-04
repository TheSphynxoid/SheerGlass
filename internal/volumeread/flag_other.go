//go:build !unix

package volumeread

import "os"

// readFlag opens files for reading.
const readFlag = os.O_RDONLY
