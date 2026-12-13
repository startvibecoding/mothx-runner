//go:build windows

package policy

// canonicalOS expands 8.3 short names to their long form. The design lists
// Windows short names as a path-normalisation fact: a path found through PATH
// can be spelled as ADMINI~1 while the writable root is spelled with the long
// user name, and every containment check would otherwise miss it.
//
// GetLongPathNameW returns the input unchanged for an already-long path and
// fails for a path that does not exist; in both cases the cleaned input is
// still the best answer.

import (
	"syscall"
	"unsafe"
)

var procGetLongPathNameW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetLongPathNameW")

func canonicalOS(path string) string {
	if path == "" {
		return path
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	size, _, _ := procGetLongPathNameW.Call(uintptr(unsafe.Pointer(name)), 0, 0)
	if size == 0 {
		return path
	}
	buf := make([]uint16, size+1)
	got, _, _ := procGetLongPathNameW.Call(
		uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if got == 0 {
		return path
	}
	return syscall.UTF16ToString(buf[:got])
}
