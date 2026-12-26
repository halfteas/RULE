package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultUSBHealthStatePath = "/koolshare/configs/rulehub_usb_health.json"
	usbHealthHistoryMax       = 24
	usbOverdueSeconds         = 31 * 86400
)

var (
	usbHealthMu sync.Mutex

	reUSBBlockDev  = regexp.MustCompile(`^/dev/(sd[a-z][0-9]*)$`)
	reUSBBlockBase = regexp.MustCompile(`^(sd[a-z])`)
	reSyslogIOErr  = regexp.MustCompile(`(?i)(EXT[234]-fs \([^)]+\): (?:error|remounting|journal|I/O error|critical)|Buffer I/O error|I/O error, dev sd[a-z]|remounting filesystem read-only|blk_update_request: I/O error|SCSI error|rejecting I/O to offline device|EXT[234]-fs error)`)
)

type smartAttr struct {
	ID     uint8
	Flags  uint16
	Cur    uint8
	Worst  uint8
	Thresh uint8
	RawU48 uint64
}

type usbSmartSnapshot struct {
	DevicePath          string  `json:"device_path,omitempty"`
	ATAModel            string  `json:"ata_model,omitempty"`
	ATAFirmware         string  `json:"ata_firmware,omitempty"`
	Supported           bool    `json:"supported"`
	Enabled             bool    `json:"enabled"`
	TRIMSupported       bool    `json:"trim_supported"`
	Status              string  `json:"status"` // PASSED, FAILED, UNKNOWN, UNAVAILABLE
	Error               string  `json:"error,omitempty"`
	ReadErrors          uint64  `json:"read_errors"`
	ReallocatedBlocks   uint64  `json:"reallocated_blocks"`
	PowerOnHours        uint64  `json:"power_on_hours"`
	PowerCycles         uint64  `json:"power_cycles"`
	UncorrectableErrors uint64  `json:"uncorrectable_errors"`
	RemainingSpare      uint64  `json:"remaining_spare"`
	HasSpare            bool    `json:"has_spare"`
	InitialBadBlocks    uint64  `json:"initial_bad_blocks"`
	TotalEraseCount     uint64  `json:"total_erase_count"`
	MaxEraseCount       uint64  `json:"max_erase_count"`
	MinEraseCount       uint64  `json:"min_erase_count"`
	AvgEraseCount       uint64  `json:"avg_erase_count"`
	RemainingLifePct    uint64  `json:"remaining_life_pct"`
	HasLife             bool    `json:"has_life"`
	RuntimeBadBlocks    uint64  `json:"runtime_bad_blocks"`
	UnsafeShutdowns     uint64  `json:"unsafe_shutdowns"`
	PendingSectors      uint64  `json:"pending_sectors"`
	HostWritesGB        float64 `json:"host_writes_gb"`
	HostReadsGB         float64 `json:"host_reads_gb"`
	TemperatureC        int     `json:"temperature_c,omitempty"`
	HasTemperature      bool    `json:"has_temperature"`
	ThresholdFailedIDs  []uint8 `json:"threshold_failed_ids,omitempty"`
}

type usbMountInfo struct {
	BlockDev        string   `json:"block_dev,omitempty"`
	BaseDev         string   `json:"base_dev,omitempty"`
	MountPoint      string   `json:"mount_point,omitempty"`
	Vendor          string   `json:"vendor,omitempty"`
	Model           string   `json:"model,omitempty"`
	CapacityGB      float64  `json:"capacity_gb,omitempty"`
	FSType          string   `json:"fs_type,omitempty"`
	ReadOnly        bool     `json:"read_only"`
	USB2JFFSActive  bool     `json:"usb2jffs_active"`
	TotalGB         float64  `json:"total_gb,omitempty"`
	UsedGB          float64  `json:"used_gb,omitempty"`
	UsedPct         float64  `json:"used_pct,omitempty"`
	FSState         string   `json:"fs_state,omitempty"`
	FSErrors        int      `json:"fs_errors"`
	LifetimeWrites  string   `json:"lifetime_writes,omitempty"`
	SyslogIOErrors   int      `json:"syslog_io_errors"`
	SyslogIOSamples  []string `json:"syslog_io_samples,omitempty"`
	RouterCPUTempC   float64  `json:"router_cpu_temp_c,omitempty"`
	USBLinkSpeedMbps int      `json:"usb_link_speed_mbps,omitempty"`
	USBQueueDepth    int      `json:"usb_queue_depth,omitempty"`
}

type usbBaselineDelta struct {
	RefCheckedAt      string `json:"ref_checked_at,omitempty"`
	Reallocated       int64  `json:"reallocated"`
	Pending           int64  `json:"pending"`
	RuntimeBad        int64  `json:"runtime_bad"`
	Spare             int64  `json:"spare"`
	PowerOnHours      int64  `json:"power_on_hours"`
	BaselineCheckedAt string `json:"baseline_checked_at,omitempty"`
	TotalReallocated  int64  `json:"total_reallocated"`
	TotalPending      int64  `json:"total_pending"`
	TotalRuntimeBad   int64  `json:"total_runtime_bad"`
	TotalSpare        int64  `json:"total_spare"`
}

type usbHealthRecord struct {
	CheckedAt    string            `json:"checked_at"`
	Unix         int64             `json:"unix"`
	Trigger      string            `json:"trigger"` // initial, monthly, overdue, manual
	Level        string            `json:"level"`   // PASS, WARN, FAIL
	Summary      string            `json:"summary"`
	Mount        usbMountInfo      `json:"mount"`
	Smart        usbSmartSnapshot  `json:"smart"`
	Delta        *usbBaselineDelta `json:"delta,omitempty"`
	Fails        []string          `json:"fails,omitempty"`
	Warns        []string          `json:"warns,omitempty"`
	Notified     bool              `json:"notified,omitempty"`
	NotifyError  string            `json:"notify_error,omitempty"`
	PendingSaved bool              `json:"pending_saved,omitempty"`
}

type usbHealthState struct {
	OK                 bool              `json:"ok"`
	StatePath          string            `json:"state_path,omitempty"`
	ScheduleDesc       string            `json:"schedule_desc"`
	LastDeepCheckUnix  int64             `json:"last_deep_check_unix"`
	LastDeepCheckMonth string            `json:"last_deep_check_month,omitempty"`
	NextScheduled      string            `json:"next_scheduled,omitempty"`
	SaveError          string            `json:"save_error,omitempty"`
	Baseline           *usbHealthRecord  `json:"baseline,omitempty"`
	Latest             *usbHealthRecord  `json:"latest,omitempty"`
	History            []usbHealthRecord `json:"history"`
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func hasNonZeroByte(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return true
		}
	}
	return false
}

func parseATAString(buf []byte, wordStart, wordCount int) string {
	start := wordStart * 2
	end := start + wordCount*2
	if start < 0 || end > len(buf) {
		return ""
	}
	out := make([]byte, 0, end-start)
	for i := start; i < end; i += 2 {
		out = append(out, buf[i+1], buf[i])
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, string(out)))
}

func parseSMARTReturnStatusSense(sense []byte) (string, bool) {
	if len(sense) < 22 {
		return "", false
	}
	if (sense[0] != 0x72 && sense[0] != 0x73) || sense[8] != 0x09 {
		return "", false
	}
	lbaMid := sense[17]
	lbaHi := sense[19]
	if lbaMid == 0x4f && lbaHi == 0xc2 {
		return "PASSED", true
	}
	if lbaMid == 0xf4 && lbaHi == 0x2c {
		return "FAILED", true
	}
	return "UNKNOWN", true
}

func parseSMARTSector(data, thresh []byte) map[uint8]smartAttr {
	threshMap := map[uint8]uint8{}
	if len(thresh) >= 362 && hasNonZeroByte(thresh) {
		for i := 0; i < 30; i++ {
			off := 2 + i*12
			id := thresh[off]
			if id != 0 {
				threshMap[id] = thresh[off+1]
			}
		}
	}
	out := map[uint8]smartAttr{}
	if len(data) < 362 {
		return out
	}
	for i := 0; i < 30; i++ {
		off := 2 + i*12
		id := data[off]
		if id == 0 {
			continue
		}
		flags := binary.LittleEndian.Uint16(data[off+1 : off+3])
		cur := data[off+3]
		worst := data[off+4]
		var rawBuf [8]byte
		copy(rawBuf[:6], data[off+5:off+11])
		raw := binary.LittleEndian.Uint64(rawBuf[:])
		out[id] = smartAttr{
			ID:     id,
			Flags:  flags,
			Cur:    cur,
			Worst:  worst,
			Thresh: threshMap[id],
			RawU48: raw,
		}
	}
	return out
}

func populateSmartSnapshot(snap *usbSmartSnapshot, attrs map[uint8]smartAttr) {
	if snap == nil {
		return
	}
	var thrFailed []uint8
	for _, a := range attrs {
		switch a.ID {
		case 1:
			snap.ReadErrors = a.RawU48
		case 5:
			snap.ReallocatedBlocks = a.RawU48
		case 9:
			snap.PowerOnHours = a.RawU48
		case 12:
			snap.PowerCycles = a.RawU48
		case 160:
			snap.UncorrectableErrors += a.RawU48
		case 161:
			snap.RemainingSpare = a.RawU48
			snap.HasSpare = true
		case 163:
			snap.InitialBadBlocks = a.RawU48
		case 164:
			snap.TotalEraseCount = a.RawU48
		case 165:
			snap.MaxEraseCount = a.RawU48
		case 166:
			snap.MinEraseCount = a.RawU48
		case 167:
			snap.AvgEraseCount = a.RawU48
		case 169:
			snap.RemainingLifePct = a.RawU48
			snap.HasLife = true
		case 178:
			snap.RuntimeBadBlocks = a.RawU48
		case 192:
			snap.UnsafeShutdowns = a.RawU48
		case 194:
			temp := int(a.RawU48 & 0xff)
			if temp >= 1 && temp <= 120 {
				snap.TemperatureC = temp
				snap.HasTemperature = true
			}
		case 190:
			if !snap.HasTemperature {
				temp := int(a.RawU48 & 0xff)
				if temp >= 1 && temp <= 120 {
					snap.TemperatureC = temp
					snap.HasTemperature = true
				}
			}
		case 197:
			snap.PendingSectors = a.RawU48
		case 198:
			snap.UncorrectableErrors += a.RawU48
		case 232:
			if !snap.HasSpare {
				snap.RemainingSpare = a.RawU48
				snap.HasSpare = true
			}
		case 241:
			// SMI/standard 32MiB host write units -> GiB
			snap.HostWritesGB = round1(float64(a.RawU48) * 32.0 / 1024.0)
		case 242:
			snap.HostReadsGB = round1(float64(a.RawU48) * 32.0 / 1024.0)
		}
		if a.Thresh > 0 && a.Cur > 0 && a.Cur <= a.Thresh {
			thrFailed = append(thrFailed, a.ID)
		}
	}
	if len(thrFailed) > 0 {
		// Deterministic ascending sort without extra imports
		for i := 0; i < len(thrFailed); i++ {
			for j := i + 1; j < len(thrFailed); j++ {
				if thrFailed[j] < thrFailed[i] {
					thrFailed[i], thrFailed[j] = thrFailed[j], thrFailed[i]
				}
			}
		}
		snap.ThresholdFailedIDs = thrFailed
	}
}

func parseProcMountsUSB(content string) usbMountInfo {
	var info usbMountInfo
	hasCifs2 := false
	hasJffsSD := false
	var fallback *usbMountInfo

	for _, rawLine := range strings.Split(content, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 4 {
			continue
		}
		dev, mp, fstype, opts := fields[0], fields[1], fields[2], fields[3]
		if mp == "/cifs2" {
			hasCifs2 = true
		}
		m := reUSBBlockDev.FindStringSubmatch(dev)
		if m == nil {
			continue
		}
		devName := m[1]
		baseName := devName
		if bm := reUSBBlockBase.FindStringSubmatch(devName); bm != nil {
			baseName = bm[1]
		}
		ro := false
		for _, opt := range strings.Split(opts, ",") {
			if opt == "ro" {
				ro = true
				break
			}
		}
		if mp == "/jffs" {
			hasJffsSD = true
		}
		cand := usbMountInfo{
			BlockDev:   devName,
			BaseDev:    baseName,
			MountPoint: mp,
			FSType:     fstype,
			ReadOnly:   ro,
		}
		if strings.HasPrefix(mp, "/tmp/mnt/sd") {
			info = cand
		} else if mp == "/jffs" && info.BlockDev == "" {
			info = cand
		} else if fallback == nil {
			c := cand
			fallback = &c
		}
	}
	if info.BlockDev == "" && fallback != nil {
		info = *fallback
	}
	info.USB2JFFSActive = hasCifs2 || hasJffsSD
	return info
}

func scanSyslogUSBIOErrors(content string, blockDev string) (int, []string) {
	if content == "" {
		return 0, nil
	}
	count := 0
	var samples []string
	for _, line := range strings.Split(content, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || !reSyslogIOErr.MatchString(s) {
			continue
		}
		// Ignore unrelated block devices if a specific USB block dev is known
		if blockDev != "" && strings.Contains(s, "EXT") && !strings.Contains(s, blockDev) {
			continue
		}
		count++
		if len(samples) < 5 {
			if len(s) > 180 {
				s = s[:180] + "..."
			}
			samples = append(samples, s)
		}
	}
	return count, samples
}

func parseTune2fsOutput(out string) (fsState string, fsErrors int, lifetimeWrites string) {
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			kl := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			switch kl {
			case "filesystem state":
				fsState = val
			case "fs error count":
				if n, err := strconv.Atoi(val); err == nil {
					fsErrors = n
				}
			case "lifetime writes":
				lifetimeWrites = val
			}
		}
	}
	return fsState, fsErrors, lifetimeWrites
}

func discoverUSBDevice(mount *usbMountInfo) string {
	if mount == nil || mount.BaseDev == "" {
		return ""
	}
	devDir := filepath.Join("/sys/block", mount.BaseDev, "device")
	if b, err := os.ReadFile(filepath.Join(devDir, "vendor")); err == nil {
		mount.Vendor = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(devDir, "model")); err == nil {
		mount.Model = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(devDir, "queue_depth")); err == nil {
		if qd, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && qd > 0 {
			mount.USBQueueDepth = qd
		}
	}
	if realDir, err := filepath.EvalSymlinks(devDir); err == nil {
		cur := realDir
		for i := 0; i < 8; i++ {
			spPath := filepath.Join(cur, "speed")
			vidPath := filepath.Join(cur, "idVendor")
			if fileExists(spPath) && fileExists(vidPath) {
				if sb, serr := os.ReadFile(spPath); serr == nil {
					if sp, perr := strconv.Atoi(strings.TrimSpace(string(sb))); perr == nil && sp > 0 {
						mount.USBLinkSpeedMbps = sp
					}
				}
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if b, err := os.ReadFile(filepath.Join("/sys/block", mount.BaseDev, "size")); err == nil {
		if sectors, perr := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); perr == nil && sectors > 0 {
			mount.CapacityGB = round1(float64(sectors) * 512.0 / (1024.0 * 1024.0 * 1024.0))
		}
	}
	sgDir := filepath.Join(devDir, "scsi_generic")
	if entries, err := os.ReadDir(sgDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "sg") {
				cand := filepath.Join("/dev", e.Name())
				if fileExists(cand) {
					return cand
				}
			}
		}
	}
	fallback := filepath.Join("/dev", mount.BaseDev)
	if fileExists(fallback) {
		return fallback
	}
	return ""
}

func collectTune2fsInfo(mount *usbMountInfo) {
	if mount == nil || mount.BlockDev == "" {
		return
	}
	if !strings.HasPrefix(mount.FSType, "ext") {
		return
	}
	bin := ""
	for _, cand := range []string{"/usr/sbin/tune2fs", "/sbin/tune2fs", "/opt/sbin/tune2fs"} {
		if fileExists(cand) {
			bin = cand
			break
		}
	}
	if bin == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-l", "/dev/"+mount.BlockDev).Output()
	if err != nil {
		return
	}
	mount.FSState, mount.FSErrors, mount.LifetimeWrites = parseTune2fsOutput(string(out))
}

func evaluateUSBHealth(
	mount usbMountInfo,
	smart usbSmartSnapshot,
	baseline *usbHealthRecord,
	prev *usbHealthRecord,
) (level string, summary string, fails []string, warns []string, delta *usbBaselineDelta) {
	if mount.BlockDev == "" && (mount.USB2JFFSActive || baseline != nil) {
		fails = append(fails, "未检测到已挂载的 U 盘（可能已掉盘或松动）")
	}
	if mount.ReadOnly {
		fails = append(fails, fmt.Sprintf("U 盘分区 %s 已变为只读挂载 (ro)", mount.MountPoint))
	}
	if mount.SyslogIOErrors > 0 {
		fails = append(fails, fmt.Sprintf("系统日志检测到 %d 条 U 盘 I/O 或文件系统错误", mount.SyslogIOErrors))
	}
	if mount.UsedPct >= 85.0 {
		warns = append(warns, fmt.Sprintf("U 盘空间使用率偏高 (%.1f%%)", mount.UsedPct))
	}
	if mount.FSState != "" && strings.ToLower(mount.FSState) != "clean" {
		warns = append(warns, fmt.Sprintf("文件系统状态异常: %s", mount.FSState))
	}
	if mount.FSErrors > 0 {
		warns = append(warns, fmt.Sprintf("tune2fs 记录历史文件系统错误: %d 次", mount.FSErrors))
	}

	if mount.BlockDev != "" {
		if !smart.Supported || smart.Status == "UNAVAILABLE" {
			msg := "无法读取 U 盘 SMART 硬件信息"
			if smart.Error != "" {
				msg += " (" + smart.Error + ")"
			}
			warns = append(warns, msg)
		} else {
			if smart.Status == "FAILED" {
				fails = append(fails, "SMART 硬件自检状态 FAILED（盘体可能即将失效）")
			}
			if len(smart.ThresholdFailedIDs) > 0 {
				fails = append(fails, fmt.Sprintf("SMART 属性跌破阈值: %v", smart.ThresholdFailedIDs))
			}
			if smart.UncorrectableErrors > 0 {
				fails = append(fails, fmt.Sprintf("存在不可纠正读写/ECC 错误: %d", smart.UncorrectableErrors))
			}
			if smart.HasLife && smart.RemainingLifePct < 20 {
				fails = append(fails, fmt.Sprintf("闪存剩余寿命过低: %d%%", smart.RemainingLifePct))
			}
			if smart.HasSpare && smart.RemainingSpare < 20 {
				fails = append(fails, fmt.Sprintf("剩余备用块过低: %d", smart.RemainingSpare))
			}
			if smart.HasTemperature && smart.TemperatureC >= 65 {
				warns = append(warns, fmt.Sprintf("U 盘温度偏高: %d℃", smart.TemperatureC))
			}

			ref := prev
			if ref == nil || !ref.Smart.Supported {
				ref = baseline
			}
			var baseRef *usbHealthRecord
			if baseline != nil && baseline.Smart.Supported {
				baseRef = baseline
			}
			if (ref != nil && ref.Smart.Supported) || baseRef != nil {
				d := &usbBaselineDelta{}
				if ref != nil && ref.Smart.Supported {
					d.RefCheckedAt = ref.CheckedAt
					d.Reallocated = int64(smart.ReallocatedBlocks) - int64(ref.Smart.ReallocatedBlocks)
					d.Pending = int64(smart.PendingSectors) - int64(ref.Smart.PendingSectors)
					d.RuntimeBad = int64(smart.RuntimeBadBlocks) - int64(ref.Smart.RuntimeBadBlocks)
					d.Spare = int64(smart.RemainingSpare) - int64(ref.Smart.RemainingSpare)
					d.PowerOnHours = int64(smart.PowerOnHours) - int64(ref.Smart.PowerOnHours)
				}
				if baseRef != nil {
					d.BaselineCheckedAt = baseRef.CheckedAt
					d.TotalReallocated = int64(smart.ReallocatedBlocks) - int64(baseRef.Smart.ReallocatedBlocks)
					d.TotalPending = int64(smart.PendingSectors) - int64(baseRef.Smart.PendingSectors)
					d.TotalRuntimeBad = int64(smart.RuntimeBadBlocks) - int64(baseRef.Smart.RuntimeBadBlocks)
					d.TotalSpare = int64(smart.RemainingSpare) - int64(baseRef.Smart.RemainingSpare)
				}
				delta = d

				// ID 5: Reallocated blocks (fail on >=4 jump vs prev or cumulative vs baseline; never clear WARN on re-check)
				if d.TotalReallocated >= 4 && baseRef != nil {
					fails = append(fails, fmt.Sprintf("重映射坏块较基线累计骤增 (ID 5: %d → %d)", baseRef.Smart.ReallocatedBlocks, smart.ReallocatedBlocks))
				} else if d.Reallocated >= 4 && ref != nil {
					fails = append(fails, fmt.Sprintf("重映射坏块骤增 (ID 5: %d → %d)", ref.Smart.ReallocatedBlocks, smart.ReallocatedBlocks))
				} else if d.Reallocated > 0 && ref != nil {
					warns = append(warns, fmt.Sprintf("重映射坏块增加 (ID 5: %d → %d)", ref.Smart.ReallocatedBlocks, smart.ReallocatedBlocks))
				} else if d.TotalReallocated > 0 && baseRef != nil {
					warns = append(warns, fmt.Sprintf("重映射坏块较基线累计增加 (ID 5: %d → %d)", baseRef.Smart.ReallocatedBlocks, smart.ReallocatedBlocks))
				}

				// ID 197: Pending sectors
				if d.TotalPending >= 4 && baseRef != nil {
					fails = append(fails, fmt.Sprintf("待定扇区较基线累计骤增 (ID 197: %d → %d)", baseRef.Smart.PendingSectors, smart.PendingSectors))
				} else if d.Pending >= 4 && ref != nil {
					fails = append(fails, fmt.Sprintf("待定扇区骤增 (ID 197: %d → %d)", ref.Smart.PendingSectors, smart.PendingSectors))
				} else if d.Pending > 0 && ref != nil {
					warns = append(warns, fmt.Sprintf("待定扇区增加 (ID 197: %d → %d)", ref.Smart.PendingSectors, smart.PendingSectors))
				} else if d.TotalPending > 0 && baseRef != nil {
					warns = append(warns, fmt.Sprintf("待定扇区较基线累计增加 (ID 197: %d → %d)", baseRef.Smart.PendingSectors, smart.PendingSectors))
				}

				// ID 178: Runtime bad blocks
				if d.RuntimeBad > 0 && ref != nil {
					warns = append(warns, fmt.Sprintf("运行期坏块增加 (ID 178: %d → %d)", ref.Smart.RuntimeBadBlocks, smart.RuntimeBadBlocks))
				} else if d.TotalRuntimeBad > 0 && baseRef != nil {
					warns = append(warns, fmt.Sprintf("运行期坏块较基线累计增加 (ID 178: %d → %d)", baseRef.Smart.RuntimeBadBlocks, smart.RuntimeBadBlocks))
				}

				// ID 161/232: Remaining spare blocks
				if smart.HasSpare {
					if baseRef != nil && baseRef.Smart.HasSpare && d.TotalSpare <= -4 {
						fails = append(fails, fmt.Sprintf("备用块较基线累计骤降 (ID 161: %d → %d)", baseRef.Smart.RemainingSpare, smart.RemainingSpare))
					} else if ref != nil && ref.Smart.HasSpare && d.Spare <= -4 {
						fails = append(fails, fmt.Sprintf("备用块骤降 (ID 161: %d → %d)", ref.Smart.RemainingSpare, smart.RemainingSpare))
					} else if ref != nil && ref.Smart.HasSpare && d.Spare < 0 {
						warns = append(warns, fmt.Sprintf("备用块下降 (ID 161: %d → %d)", ref.Smart.RemainingSpare, smart.RemainingSpare))
					} else if baseRef != nil && baseRef.Smart.HasSpare && d.TotalSpare < 0 {
						warns = append(warns, fmt.Sprintf("备用块较基线累计下降 (ID 161: %d → %d)", baseRef.Smart.RemainingSpare, smart.RemainingSpare))
					}
				}
			}
		}
	}

	switch {
	case len(fails) > 0:
		level = "FAIL"
		summary = fmt.Sprintf("FAIL (严重=%d, 预警=%d)", len(fails), len(warns))
	case len(warns) > 0:
		level = "WARN"
		summary = fmt.Sprintf("WARN (预警=%d)", len(warns))
	default:
		level = "PASS"
		parts := []string{"PASS"}
		if smart.Supported && smart.Status != "" {
			parts = append(parts, "SMART="+smart.Status)
		}
		if smart.HasLife {
			parts = append(parts, fmt.Sprintf("寿命=%d%%", smart.RemainingLifePct))
		}
		if smart.Supported {
			parts = append(parts, fmt.Sprintf("坏块=%d/%d", smart.ReallocatedBlocks, smart.PendingSectors))
		}
		summary = strings.Join(parts, " ")
	}
	return level, summary, fails, warns, delta
}

func runUSBQuickCheck(mountsPath, syslogPath string) (fails []string, warns []string, summary string) {
	if mountsPath == "" {
		mountsPath = "/proc/mounts"
	}
	if syslogPath == "" {
		syslogPath = "/tmp/syslog.log"
	}
	mb, err := os.ReadFile(mountsPath)
	if err != nil {
		return nil, nil, "SKIP"
	}
	mount := parseProcMountsUSB(string(mb))
	if mount.BlockDev == "" {
		if mount.USB2JFFSActive {
			fails = append(fails, "U 盘未挂载（USB2JFFS 处于启用状态，可能掉盘）")
			return fails, warns, "FAIL (掉盘)"
		}
		return nil, nil, "NO_USB"
	}
	if mount.ReadOnly {
		fails = append(fails, fmt.Sprintf("U 盘分区 %s 已变为只读 (ro)", mount.MountPoint))
	}
	if mount.MountPoint != "" {
		if tot, used, pct, ok := readFSUsage(mount.MountPoint); ok {
			mount.TotalGB, mount.UsedGB, mount.UsedPct = tot, used, pct
			if pct >= 85.0 {
				warns = append(warns, fmt.Sprintf("U 盘空间使用率偏高 (%.1f%%)", pct))
			}
		}
	}
	if sb, serr := os.ReadFile(syslogPath); serr == nil {
		cnt, _ := scanSyslogUSBIOErrors(string(sb), mount.BaseDev)
		if cnt > 0 {
			fails = append(fails, fmt.Sprintf("系统日志检测到 %d 条 U 盘 I/O 或文件系统错误", cnt))
		}
	}
	if len(fails) > 0 {
		return fails, warns, fmt.Sprintf("FAIL (严重=%d)", len(fails))
	}
	if len(warns) > 0 {
		return fails, warns, fmt.Sprintf("WARN (%.1f%%)", mount.UsedPct)
	}
	if mount.TotalGB > 0 {
		return nil, nil, fmt.Sprintf("PASS (%.1f%% rw)", mount.UsedPct)
	}
	return nil, nil, "PASS (rw)"
}

func loadUSBHealthState(path string) usbHealthState {
	st := usbHealthState{
		OK:           true,
		StatePath:    path,
		ScheduleDesc: "每月 1 日 09:30 自动深度 SMART 体检（超 31 天开机补检）+ 每日轻量急性兜底",
		History:      []usbHealthRecord{},
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	var loaded usbHealthState
	if err := json.Unmarshal(b, &loaded); err != nil {
		return st
	}
	loaded.OK = true
	loaded.StatePath = path
	loaded.ScheduleDesc = st.ScheduleDesc
	if loaded.History == nil {
		loaded.History = []usbHealthRecord{}
	}
	return loaded
}

func saveUSBHealthState(path string, st usbHealthState) error {
	if path == "" {
		path = defaultUSBHealthStatePath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	st.StatePath = path
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteBytes(path, append(b, '\n'))
}

func computeNextUSBCheck(state usbHealthState, now time.Time) string {
	loc := now.Location()
	if state.LastDeepCheckUnix == 0 {
		return "待首次自动体检"
	}
	thisMonth := time.Date(now.Year(), now.Month(), 1, 9, 30, 0, 0, loc)
	if state.LastDeepCheckMonth != now.Format("2006-01") && now.Before(thisMonth) {
		return thisMonth.Format("2006-01-02 15:04")
	}
	nextMonth := time.Date(now.Year(), now.Month()+1, 1, 9, 30, 0, 0, loc)
	return nextMonth.Format("2006-01-02 15:04")
}

func shouldRunMonthlyUSBCheck(state usbHealthState, now time.Time) (bool, string) {
	// Guard against un-synced router clock (e.g., 2018-05-05 before NTP completes)
	if now.Year() < 2024 {
		return false, ""
	}
	if state.LastDeepCheckUnix > 0 && now.Unix() < state.LastDeepCheckUnix {
		return false, ""
	}
	if state.LastDeepCheckUnix == 0 {
		return true, "initial"
	}
	curMonth := now.Format("2006-01")
	dueThisMonth := now.Day() > 1 || (now.Day() == 1 && (now.Hour() > 9 || (now.Hour() == 9 && now.Minute() >= 30)))
	if state.LastDeepCheckMonth != curMonth && dueThisMonth {
		return true, "monthly"
	}
	if now.Unix()-state.LastDeepCheckUnix >= usbOverdueSeconds {
		return true, "overdue"
	}
	return false, ""
}

func readRouterCPUTempC(path string) float64 {
	if path == "" {
		path = "/sys/class/thermal/thermal_zone0/temp"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	if err != nil || v <= 0 {
		return 0
	}
	if v > 1000 {
		return round1(v / 1000.0)
	}
	return round1(v)
}

func performUSBHealthCheck(statePath, trigger string, notify bool, barkURL, storageDir, proxyURL string) (usbHealthState, usbHealthRecord, error) {
	usbHealthMu.Lock()
	defer usbHealthMu.Unlock()

	loc := resolveLocalLocation("/etc/TZ")
	now := time.Now().In(loc)
	if statePath == "" {
		statePath = defaultUSBHealthStatePath
	}
	state := loadUSBHealthState(statePath)

	var mount usbMountInfo
	if mb, err := os.ReadFile("/proc/mounts"); err == nil {
		mount = parseProcMountsUSB(string(mb))
	}
	if mount.MountPoint != "" {
		if tot, used, pct, ok := readFSUsage(mount.MountPoint); ok {
			mount.TotalGB, mount.UsedGB, mount.UsedPct = tot, used, pct
		}
	}
	if sb, err := os.ReadFile("/tmp/syslog.log"); err == nil {
		mount.SyslogIOErrors, mount.SyslogIOSamples = scanSyslogUSBIOErrors(string(sb), mount.BaseDev)
	}
	sgPath := discoverUSBDevice(&mount)
	collectTune2fsInfo(&mount)
	mount.RouterCPUTempC = readRouterCPUTempC("")

	var smart usbSmartSnapshot
	if mount.BlockDev != "" {
		smart = readATASMARTLinux(sgPath)
	} else {
		smart = usbSmartSnapshot{Status: "UNAVAILABLE", Error: "no_usb_block_device"}
	}

	var prev *usbHealthRecord
	if len(state.History) > 0 {
		p := state.History[0]
		prev = &p
	}
	level, summary, fails, warns, delta := evaluateUSBHealth(mount, smart, state.Baseline, prev)

	rec := usbHealthRecord{
		CheckedAt: now.Format("2006-01-02 15:04:05"),
		Unix:      now.Unix(),
		Trigger:   trigger,
		Level:     level,
		Summary:   summary,
		Mount:     mount,
		Smart:     smart,
		Delta:     delta,
		Fails:     fails,
		Warns:     warns,
	}

	if notify && level != "PASS" && normalizeBarkURL(barkURL) != "" {
		var lines []string
		for _, f := range fails {
			lines = append(lines, "🔴 "+f)
		}
		for _, w := range warns {
			lines = append(lines, "🟡 "+w)
		}
		title := fmt.Sprintf("🚨 RuleHub U 盘健康告警 (%d严重/%d预警)", len(fails), len(warns))
		bLevel := "timeSensitive"
		if len(fails) == 0 {
			title = fmt.Sprintf("⚠️ RuleHub U 盘健康预警 (%d项)", len(warns))
			bLevel = "passive"
		}
		if smart.Supported {
			lines = append(lines, fmt.Sprintf("当前: 寿命 %d%% | 坏块 %d/%d | 备用 %d | 通电 %dh",
				smart.RemainingLifePct, smart.ReallocatedBlocks, smart.PendingSectors, smart.RemainingSpare, smart.PowerOnHours))
		}
		body := strings.Join(lines, "\n")
		if err := sendBark(barkURL, title, body, bLevel, proxyURL); err != nil {
			rec.NotifyError = err.Error()
			if storageDir != "" {
				if serr := savePendingAlert(storageDir, title, body, bLevel, now); serr == nil {
					rec.PendingSaved = true
				}
			}
		} else {
			rec.Notified = true
		}
	}

	if state.Baseline == nil && smart.Supported && now.Year() >= 2024 {
		bCopy := rec
		bCopy.Delta = nil
		state.Baseline = &bCopy
	}
	latestCopy := rec
	state.Latest = &latestCopy
	state.OK = true

	// Do not persist bogus pre-NTP timestamps (e.g. 2018-05-05 before clock sync)
	if now.Year() < 2024 {
		state.SaveError = "系统时钟尚未 NTP 对时，本次仅实时展示，未写入历史记录"
		return state, rec, nil
	}

	state.LastDeepCheckUnix = now.Unix()
	state.LastDeepCheckMonth = now.Format("2006-01")
	state.NextScheduled = computeNextUSBCheck(state, now)

	newHist := make([]usbHealthRecord, 0, usbHealthHistoryMax)
	newHist = append(newHist, rec)
	for _, h := range state.History {
		if len(newHist) >= usbHealthHistoryMax {
			break
		}
		newHist = append(newHist, h)
	}
	state.History = newHist

	saveErr := saveUSBHealthState(statePath, state)
	if saveErr != nil {
		state.SaveError = saveErr.Error()
	} else {
		state.SaveError = ""
	}
	return state, rec, saveErr
}

func startUSBHealthScheduler(ctx context.Context, envPath string) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(45 * time.Second):
		}
		var memLastUnix int64
		var memLastMonth string
		checkOnce := func() {
			now := time.Now().In(resolveLocalLocation("/etc/TZ"))
			if now.Year() < 2024 {
				return
			}
			curMonth := now.Format("2006-01")
			if memLastMonth == curMonth || (memLastUnix > 0 && now.Unix()-memLastUnix < 24*3600) {
				return
			}
			st := loadUSBHealthState(defaultUSBHealthStatePath)
			due, reason := shouldRunMonthlyUSBCheck(st, now)
			if !due {
				return
			}
			// Mark attempt in memory first so read-only FS save errors never spam Bark every 10 minutes
			memLastUnix = now.Unix()
			memLastMonth = curMonth
			env := loadRuntimeEnv(envPath)
			stDir := strings.TrimSpace(env["RH_STORAGE"])
			if stDir == "" {
				stDir = "/opt/rulehub"
			}
			_, rec, err := performUSBHealthCheck(
				defaultUSBHealthStatePath,
				reason,
				true,
				resolveBarkURL("", env),
				stDir,
				"http://127.0.0.1:23456",
			)
			if err != nil {
				log.Printf("usb-health(%s): save error=%v", reason, err)
			}
			log.Printf("usb-health(%s): %s notified=%v", reason, rec.Summary, rec.Notified)
		}
		checkOnce()
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				checkOnce()
			}
		}
	}()
}

func handleUSBHealth(w http.ResponseWriter, r *http.Request, tokenFile, statePath string) {
	if applyCORS(w, r) {
		return
	}
	if !verifyAuth(w, r, tokenFile) {
		return
	}
	if statePath == "" {
		statePath = defaultUSBHealthStatePath
	}
	shouldRun := r.Method == http.MethodPost || r.URL.Query().Get("run") == "1"
	if shouldRun {
		notify := r.URL.Query().Get("notify") == "1"
		env := loadRuntimeEnv("/tmp/rulehub_env.conf")
		stDir := strings.TrimSpace(env["RH_STORAGE"])
		if stDir == "" {
			stDir = "/opt/rulehub"
		}
		st, _, err := performUSBHealthCheck(
			statePath,
			"manual",
			notify,
			resolveBarkURL("", env),
			stDir,
			"http://127.0.0.1:23456",
		)
		if err != nil {
			log.Printf("usb-health(manual): save error=%v", err)
			st.SaveError = err.Error()
		}
		writeJSON(w, http.StatusOK, st)
		return
	}
	now := time.Now().In(resolveLocalLocation("/etc/TZ"))
	st := loadUSBHealthState(statePath)
	st.NextScheduled = computeNextUSBCheck(st, now)
	writeJSON(w, http.StatusOK, st)
}

func runUSBHealthCLI(args []string) int {
	fs := flag.NewFlagSet("usb-health", flag.ContinueOnError)
	doRun := fs.Bool("run", false, "Run a fresh deep SMART/FS check and persist result")
	notify := fs.Bool("notify", false, "Send Bark alert if check level is WARN or FAIL")
	trigger := fs.String("trigger", "manual", "Trigger label recorded in history")
	statePath := fs.String("state", defaultUSBHealthStatePath, "State JSON file path")
	storageDir := fs.String("storage", "", "RuleHub storage dir for pending alerts")
	proxyURL := fs.String("proxy", "http://127.0.0.1:23456", "Fallback HTTP proxy URL for Bark")
	barkURL := fs.String("bark", "", "Optional Bark URL override")
	if err := fs.Parse(args); err != nil {
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	if !*doRun {
		now := time.Now().In(resolveLocalLocation("/etc/TZ"))
		st := loadUSBHealthState(*statePath)
		st.NextScheduled = computeNextUSBCheck(st, now)
		emitMigrateJSON(os.Stdout, st)
		return 0
	}
	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	stDir := strings.TrimSpace(*storageDir)
	if stDir == "" {
		stDir = strings.TrimSpace(env["RH_STORAGE"])
	}
	if stDir == "" {
		stDir = "/opt/rulehub"
	}
	st, rec, err := performUSBHealthCheck(
		*statePath,
		strings.TrimSpace(*trigger),
		*notify,
		resolveBarkURL(*barkURL, env),
		stDir,
		strings.TrimSpace(*proxyURL),
	)
	if err != nil {
		st.SaveError = err.Error()
	}
	emitMigrateJSON(os.Stdout, st)
	if rec.Level == "FAIL" {
		return 1
	}
	return 0
}

var (
	routerHaltMu     sync.Mutex
	routerHaltArmed  bool
	routerHaltBin    = "/sbin/halt"
	routerSwapoffBin = "/sbin/swapoff"
	routerHaltDelay  = 3 * time.Second
	routerHaltExecFn = defaultExecRouterHalt
)

func defaultExecRouterHalt(haltBin string) error {
	syncFilesystem()
	return exec.Command(haltBin).Run()
}

func handleRouterHalt(w http.ResponseWriter, r *http.Request, tokenFile string) {
	if applyCORS(w, r) {
		return
	}
	if !verifyAuth(w, r, tokenFile) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	if r.URL.Query().Get("confirm") != "1" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "confirm_required"})
		return
	}
	if r.URL.Query().Get("dry_run") == "1" {
		syncFilesystem()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"dry_run":         true,
			"synced":          true,
			"halt_bin":        routerHaltBin,
			"halt_bin_exists": fileExists(routerHaltBin),
		})
		return
	}
	if !fileExists(routerHaltBin) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "halt_binary_not_found"})
		return
	}
	routerHaltMu.Lock()
	if routerHaltArmed {
		routerHaltMu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "halt_in_progress"})
		return
	}
	routerHaltArmed = true
	routerHaltMu.Unlock()

	if fileExists(routerSwapoffBin) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctx, routerSwapoffBin, "-a").Run()
		cancel()
	}
	syncFilesystem()
	syncFilesystem()

	delay := routerHaltDelay
	bin := routerHaltBin
	execFn := routerHaltExecFn
	go func() {
		time.Sleep(delay)
		if err := execFn(bin); err != nil {
			log.Printf("router-halt: exec %s failed: %v", bin, err)
			routerHaltMu.Lock()
			routerHaltArmed = false
			routerHaltMu.Unlock()
		}
	}()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"armed":     true,
		"delay_sec": int(delay.Seconds()),
		"message":   "已关闭 swap 并完成 sync 落盘，路由器将在 3 秒后执行原生安全关机 (halt)，请等待 20–30 秒停稳后再拔电源。",
	})
}

func parseMemInfoMB(content string) (memTotalMB, memAvailMB, swapTotalMB, swapUsedMB float64) {
	var swapFreeKB float64
	var swapTotalKB float64
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalMB = round1(v / 1024.0)
		case "MemAvailable:":
			memAvailMB = round1(v / 1024.0)
		case "SwapTotal:":
			swapTotalKB = v
		case "SwapFree:":
			swapFreeKB = v
		}
	}
	swapTotalMB = round1(swapTotalKB / 1024.0)
	usedKB := swapTotalKB - swapFreeKB
	if usedKB < 0 {
		usedKB = 0
	}
	swapUsedMB = round1(usedKB / 1024.0)
	return memTotalMB, memAvailMB, swapTotalMB, swapUsedMB
}

func handleSysInfo(w http.ResponseWriter, r *http.Request, tokenFile string) {
	if applyCORS(w, r) {
		return
	}
	if !verifyAuth(w, r, tokenFile) {
		return
	}
	now := time.Now().In(resolveLocalLocation("/etc/TZ"))
	upSec, _ := readSystemUptimeSec()
	var memTotalMB, memAvailMB, swapTotalMB, swapUsedMB float64
	if mb, err := os.ReadFile("/proc/meminfo"); err == nil {
		memTotalMB, memAvailMB, swapTotalMB, swapUsedMB = parseMemInfoMB(string(mb))
	}
	var mount usbMountInfo
	if mb, err := os.ReadFile("/proc/mounts"); err == nil {
		mount = parseProcMountsUSB(string(mb))
	}
	if mount.MountPoint != "" {
		if tot, used, pct, ok := readFSUsage(mount.MountPoint); ok {
			mount.TotalGB, mount.UsedGB, mount.UsedPct = tot, used, pct
		}
	}
	_ = discoverUSBDevice(&mount)
	mihomoBin, _, _ := detectLiveMihomoProcess()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"version":       runtimeVersion(),
		"local_time":    now.Format("2006-01-02 15:04:05"),
		"ntp_synced":    now.Year() >= 2024,
		"uptime_sec":    round1(upSec),
		"cpu_temp_c":    readRouterCPUTempC(""),
		"mem_total_mb":  memTotalMB,
		"mem_avail_mb":  memAvailMB,
		"swap_total_mb": swapTotalMB,
		"swap_used_mb":  swapUsedMB,
		"usb": map[string]any{
			"block_dev":       mount.BlockDev,
			"mount_point":     mount.MountPoint,
			"vendor":          mount.Vendor,
			"model":           mount.Model,
			"read_only":       mount.ReadOnly,
			"usb2jffs_active": mount.USB2JFFSActive,
			"speed_mbps":      mount.USBLinkSpeedMbps,
			"queue_depth":     mount.USBQueueDepth,
			"total_gb":        mount.TotalGB,
			"used_gb":         mount.UsedGB,
			"used_pct":        mount.UsedPct,
		},
		"services": map[string]any{
			"rulehub":   true,
			"mihomo":    mihomoBin != "",
			"tailscale": isTailscaleInterfaceUp(),
		},
		"endpoints": []string{
			"/healthz",
			"/api/sys_info",
			"/api/usb_health",
			"/api/router_halt",
			"/api/local_rules",
			"/api/update_sub",
			"/mc/*",
			"/cgi-bin/api.sh",
		},
	})
}
