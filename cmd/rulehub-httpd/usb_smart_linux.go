//go:build linux

package main

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	sgIOIoctl    = 0x2285
	sgDxferNone  = -1
	sgDxferFrom  = -3
	sgTimeoutMs  = 5000
	sgSenseBytes = 64
)

// sgIOHdr matches Linux LP64 <scsi/sg.h> struct sg_io_hdr (88 bytes).
type sgIOHdr struct {
	interfaceID    int32
	dxferDirection int32
	cmdLen         uint8
	mxSbLen        uint8
	iovecCount     uint16
	dxferLen       uint32
	dxferp         uintptr
	cmdp           uintptr
	sbp            uintptr
	timeout        uint32
	flags          uint32
	packID         int32
	_              int32 // LP64 alignment padding before usr_ptr
	usrPtr         uintptr
	status         uint8
	maskedStatus   uint8
	msgStatus      uint8
	sbLenWr        uint8
	hostStatus     uint16
	driverStatus   uint16
	resid          int32
	duration       uint32
	info           uint32
	_              int32 // tail alignment padding
}

func sgExec(fd int, cdb []byte, dataLen int, dir int32) ([]byte, []byte, uint8, uint16, uint16, error) {
	if len(cdb) == 0 {
		return nil, nil, 0, 0, 0, fmt.Errorf("empty CDB")
	}
	cdbBuf := make([]byte, len(cdb))
	copy(cdbBuf, cdb)
	senseBuf := make([]byte, sgSenseBytes)
	var dataBuf []byte
	var dataPtr uintptr
	if dataLen > 0 {
		dataBuf = make([]byte, dataLen)
		dataPtr = uintptr(unsafe.Pointer(&dataBuf[0]))
	} else {
		dir = sgDxferNone
	}

	hdr := sgIOHdr{
		interfaceID:    'S',
		dxferDirection: dir,
		cmdLen:         uint8(len(cdbBuf)),
		mxSbLen:        uint8(len(senseBuf)),
		dxferLen:       uint32(dataLen),
		dxferp:         dataPtr,
		cmdp:           uintptr(unsafe.Pointer(&cdbBuf[0])),
		sbp:            uintptr(unsafe.Pointer(&senseBuf[0])),
		timeout:        sgTimeoutMs,
	}

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		sgIOIoctl,
		uintptr(unsafe.Pointer(&hdr)),
	)
	runtime.KeepAlive(cdbBuf)
	runtime.KeepAlive(senseBuf)
	runtime.KeepAlive(dataBuf)
	if errno != 0 {
		return nil, nil, 0, 0, 0, errno
	}
	sbLen := int(hdr.sbLenWr)
	if sbLen > len(senseBuf) {
		sbLen = len(senseBuf)
	}
	return dataBuf, senseBuf[:sbLen], hdr.status, hdr.hostStatus, hdr.driverStatus, nil
}

func sat16CDB(proto, tDir, feat, count, lbaLo, lbaMid, lbaHi, cmd, ckCond uint8) []byte {
	tLen := uint8(0)
	if count > 0 {
		tLen = 2
	}
	b2 := (ckCond << 5) | (tDir << 3) | (1 << 2) | tLen
	return []byte{
		0x85,
		proto << 1,
		b2,
		0x00, feat,
		0x00, count,
		0x00, lbaLo,
		0x00, lbaMid,
		0x00, lbaHi,
		0x40,
		cmd,
		0x00,
	}
}

func readATASMARTLinux(devPath string) usbSmartSnapshot {
	snap := usbSmartSnapshot{
		DevicePath: devPath,
		Status:     "UNAVAILABLE",
	}
	if devPath == "" {
		snap.Error = "no_scsi_generic_device"
		return snap
	}
	fd, err := syscall.Open(devPath, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		snap.Error = err.Error()
		return snap
	}
	defer syscall.Close(fd)

	// 1. IDENTIFY DEVICE (0xEC) - omit serial to avoid exposing hardware IDs in API/logs
	idData, _, st, hst, dst, err := sgExec(fd, sat16CDB(4, 1, 0, 1, 0, 0, 0, 0xEC, 0), 512, sgDxferFrom)
	if err != nil {
		snap.Error = "identify_ioctl: " + err.Error()
		return snap
	}
	if st == 0 && hst == 0 && dst == 0 && len(idData) == 512 && hasNonZeroByte(idData) {
		snap.ATAModel = parseATAString(idData, 27, 20)
		snap.ATAFirmware = parseATAString(idData, 23, 4)
		w82 := uint16(idData[82*2]) | uint16(idData[82*2+1])<<8
		w85 := uint16(idData[85*2]) | uint16(idData[85*2+1])<<8
		w169 := uint16(idData[169*2]) | uint16(idData[169*2+1])<<8
		snap.Supported = (w82 & 1) != 0
		snap.Enabled = (w85 & 1) != 0
		snap.TRIMSupported = (w169 & 1) != 0
	}

	// 2. SMART RETURN STATUS (0xB0, feat=0xDA, lba_mid=0x4F, lba_hi=0xC2, ck_cond=1)
	_, sense, _, _, _, stErr := sgExec(fd, sat16CDB(3, 0, 0xDA, 0, 0, 0x4F, 0xC2, 0xB0, 1), 0, sgDxferNone)
	if stErr == nil {
		if health, ok := parseSMARTReturnStatusSense(sense); ok {
			snap.Status = health
			snap.Supported = true
		}
	}

	// 3. SMART READ DATA (0xB0, feat=0xD0)
	sData, _, st, hst, dst, dErr := sgExec(fd, sat16CDB(4, 1, 0xD0, 1, 0, 0x4F, 0xC2, 0xB0, 0), 512, sgDxferFrom)
	if dErr != nil {
		snap.Error = "smart_data_ioctl: " + dErr.Error()
		return snap
	}
	if st != 0 || hst != 0 || dst != 0 || len(sData) != 512 || !hasNonZeroByte(sData) {
		snap.Error = fmt.Sprintf("smart_data_status=%d host=%d drv=%d", st, hst, dst)
		return snap
	}

	// 4. SMART READ THRESHOLDS (0xB0, feat=0xD1) - optional
	tData, _, _, _, _, _ := sgExec(fd, sat16CDB(4, 1, 0xD1, 1, 0, 0x4F, 0xC2, 0xB0, 0), 512, sgDxferFrom)

	attrs := parseSMARTSector(sData, tData)
	populateSmartSnapshot(&snap, attrs)
	snap.Supported = true
	if snap.Status == "UNAVAILABLE" && len(attrs) > 0 {
		snap.Status = "UNKNOWN"
	}
	return snap
}

func readFSUsage(path string) (totalGB, usedGB, usedPct float64, ok bool) {
	if path == "" {
		return 0, 0, 0, false
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, false
	}
	if st.Blocks == 0 || st.Bsize <= 0 {
		return 0, 0, 0, false
	}
	totalBytes := float64(st.Blocks) * float64(st.Bsize)
	availBytes := float64(st.Bfree) * float64(st.Bsize)
	if availBytes > totalBytes {
		availBytes = totalBytes
	}
	usedBytes := totalBytes - availBytes
	const giB = 1024.0 * 1024.0 * 1024.0
	return round1(totalBytes / giB), round1(usedBytes / giB), round1((usedBytes / totalBytes) * 100.0), true
}

func syncFilesystem() {
	syscall.Sync()
}
