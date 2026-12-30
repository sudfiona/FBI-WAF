package update

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var setFileInformationByHandle = syscall.NewLazyDLL("kernel32.dll").NewProc("SetFileInformationByHandle")

const (
	fileRenameInfoEx          = 22
	fileRenameReplaceIfExists = 0x1
	fileRenamePOSIXSemantics  = 0x2
	deleteAccess              = 0x00010000
)

// RootDirectory is pointer-sized; use Go's native alignment for Win32/Win64.
type windowsRenameInfo struct {
	Flags          uint32
	RootDirectory  syscall.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func init() {
	renameAtomic = renameAtomicWindows
}

// FileRenameInfoEx with POSIX semantics replaces the directory entry while
// preserving open destination handles that grant delete sharing. MoveFileExW
// can reject those open destinations; ReplaceFileW can expose a missing path.
// This requires Windows and filesystem support for FileRenameInfoEx/POSIX
// semantics. Unsupported systems return an error without a non-atomic fallback.
func renameAtomicWindows(oldpath, newpath string) error {
	oldp, err := syscall.UTF16PtrFromString(oldpath)
	if err != nil {
		return err
	}
	fullpath, err := filepath.Abs(newpath)
	if err != nil {
		return err
	}
	name, err := syscall.UTF16FromString(fullpath)
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(oldp, deleteAccess,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return &os.LinkError{Op: "replace", Old: oldpath, New: newpath, Err: err}
	}
	defer syscall.CloseHandle(h)
	var layout windowsRenameInfo
	name = name[:len(name)-1] // FileNameLength excludes the terminating NUL.
	// Keep at least sizeof(FILE_RENAME_INFO), including the native struct's
	// trailing padding, even for a short filename.
	size := int(unsafe.Sizeof(layout)) + len(name)*2
	buf := make([]byte, size)
	info := (*windowsRenameInfo)(unsafe.Pointer(&buf[0]))
	info.Flags = fileRenameReplaceIfExists | fileRenamePOSIXSemantics
	info.FileNameLength = uint32(len(name) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[unsafe.Offsetof(layout.FileName)])), len(name)), name)
	r, _, callErr := setFileInformationByHandle.Call(uintptr(h), fileRenameInfoEx,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r != 0 {
		return nil
	}
	return &os.LinkError{Op: "replace", Old: oldpath, New: newpath, Err: callErr}
}
