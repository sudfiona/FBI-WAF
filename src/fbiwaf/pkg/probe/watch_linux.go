//go:build linux

package probe

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Every component is opened relative to a held descriptor with O_NOFOLLOW.
// Replacement/rename races cannot redirect reads through a symbolic link.
func openAtPath(base int, path string, directory bool) (*os.File, error) {
	parts := strings.Split(filepath.ToSlash(path), "/")
	current := -1
	for i, part := range parts {
		if part == "" || part == ".." {
			if current >= 0 {
				syscall.Close(current)
			}
			return nil, errors.New("invalid path component")
		}
		flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
		if i < len(parts)-1 || directory {
			flags |= syscall.O_DIRECTORY
		}
		fd, e := syscall.Openat(base, part, flags, 0)
		if current >= 0 {
			syscall.Close(current)
		}
		if e != nil {
			return nil, e
		}
		current = fd
		base = fd
	}
	return os.NewFile(uintptr(current), "watched"), nil
}
func openWatchRoot(path string) (*os.File, error) {
	base, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY, 0)
	if e != nil {
		return nil, e
	}
	defer syscall.Close(base)
	return openAtPath(base, strings.TrimPrefix(path, "/"), false)
}
func openWithin(r watchRoot, rel string, directory bool) (*os.File, error) {
	if !r.directory {
		// File roots are reopened safely from their absolute allowlisted path so that
		// atomic replacement is observed as a content change rather than stale inode.
		return openWatchRoot(r.path)
	}
	return openAtPath(int(r.file.Fd()), rel, directory)
}
