//go:build !linux

package probe

import (
	"errors"
	"os"
)

func openWatchRoot(string) (*os.File, error) {
	return nil, errors.New("secure watch requires Linux openat/O_NOFOLLOW")
}
func openWithin(watchRoot, string, bool) (*os.File, error) {
	return nil, errors.New("secure watch requires Linux")
}
