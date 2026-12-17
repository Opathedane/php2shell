//go:build windows

package audit

import "syscall"

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	procGetACP  = modKernel32.NewProc("GetACP")
)

func windowsANSICodePage() (uint32, bool) {
	r0, _, _ := procGetACP.Call()
	if r0 == 0 {
		return 0, false
	}
	return uint32(r0), true
}
