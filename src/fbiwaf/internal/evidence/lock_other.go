//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package evidence

import (
	"fmt"
	"os"
)

func lockFile(f *os.File) error {
	return fmt.Errorf("evidence: file locking unsupported on this platform")
}
