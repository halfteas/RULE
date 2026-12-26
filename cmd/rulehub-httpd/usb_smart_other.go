//go:build !linux

package main

func readATASMARTLinux(devPath string) usbSmartSnapshot {
	return usbSmartSnapshot{
		DevicePath: devPath,
		Status:     "UNAVAILABLE",
		Error:      "unsupported_os",
	}
}

func readFSUsage(path string) (totalGB, usedGB, usedPct float64, ok bool) {
	return 0, 0, 0, false
}

func syncFilesystem() {}
