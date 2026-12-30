//go:build windows

package probe

import (
	"errors"
	"os"
	"syscall"
)

// Windows deployment must provision an ACL-private directory. CreateFile share
// mode zero gives process-crash-safe exclusion without stale PID lock removal.
func privateSpool(_ string, _ os.FileInfo) error { return nil }
func lockSpool(path string) (*os.File, error) {
	p, e := syscall.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	h, e := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return nil, errors.New("probe: cannot exclusively own spool")
	}
	return os.NewFile(uintptr(h), path), nil
}
func unlockSpool(f *os.File)    { f.Close() }
func syncSpoolDir(string) error { return nil }
