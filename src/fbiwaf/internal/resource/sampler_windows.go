package resource

import (
	"fmt"
	"syscall"
	"unsafe"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var systemTimes = kernel.NewProc("GetSystemTimes")
var memoryStatus = kernel.NewProc("GlobalMemoryStatusEx")

type fileTime struct{ low, high uint32 }

func (f fileTime) value() uint64 { return uint64(f.high)<<32 | uint64(f.low) }

type memoryInfo struct {
	length, load                                                                          uint32
	totalPhys, availPhys, totalPage, availPage, totalVirtual, availVirtual, availExtended uint64
}

func hostCounters() (uint64, uint64, float64, string, error) {
	const source = "windows:GetSystemTimes+GlobalMemoryStatusEx"
	var idle, kern, user fileTime
	r, _, e := systemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kern)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return 0, 0, 0, source, fmt.Errorf("GetSystemTimes: %w", e)
	}
	m := memoryInfo{}
	m.length = uint32(unsafe.Sizeof(m))
	r, _, e = memoryStatus.Call(uintptr(unsafe.Pointer(&m)))
	if r == 0 || m.totalPhys == 0 {
		return 0, 0, 0, source, fmt.Errorf("GlobalMemoryStatusEx: %w", e)
	}
	return kern.value() + user.value(), idle.value(), 100 * float64(m.totalPhys-m.availPhys) / float64(m.totalPhys), source, nil
}
