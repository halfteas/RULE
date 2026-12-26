//go:build linux

package main

import (
	"testing"
	"unsafe"
)

func TestSgIOHdrLP64Size(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		got := unsafe.Sizeof(sgIOHdr{})
		if got != 88 {
			t.Fatalf("sgIOHdr size=%d, want 88 on LP64 Linux", got)
		}
	}
}
