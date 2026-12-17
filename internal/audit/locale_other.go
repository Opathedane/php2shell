//go:build !windows

package audit

func windowsANSICodePage() (uint32, bool) { return 0, false }
