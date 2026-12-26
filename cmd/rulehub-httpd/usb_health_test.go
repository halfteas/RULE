package main

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSMARTSectorAndPopulate(t *testing.T) {
	var data [512]byte
	var thresh [512]byte
	setAttr := func(slot int, id uint8, cur, worst, thr uint8, raw uint64) {
		off := 2 + slot*12
		data[off] = id
		binary.LittleEndian.PutUint16(data[off+1:off+3], 0x0032)
		data[off+3] = cur
		data[off+4] = worst
		var r [8]byte
		binary.LittleEndian.PutUint64(r[:], raw)
		copy(data[off+5:off+11], r[:6])
		thresh[off] = id
		thresh[off+1] = thr
	}
	setAttr(0, 5, 100, 100, 50, 4)
	setAttr(1, 9, 100, 100, 50, 26409)
	setAttr(2, 161, 100, 100, 50, 88)
	setAttr(3, 167, 100, 100, 50, 49)
	setAttr(4, 169, 100, 100, 50, 100)
	setAttr(5, 192, 100, 100, 50, 188)
	setAttr(6, 197, 100, 100, 50, 4)
	setAttr(7, 241, 100, 100, 50, 83302)
	setAttr(8, 242, 100, 100, 50, 55728)
	setAttr(9, 194, 100, 100, 50, 0)

	attrs := parseSMARTSector(data[:], thresh[:])
	var snap usbSmartSnapshot
	populateSmartSnapshot(&snap, attrs)
	if snap.HasTemperature {
		t.Fatalf("expected HasTemperature=false when raw=0, got %+v", snap)
	}
	setAttr(9, 194, 100, 100, 50, 48)
	attrs2 := parseSMARTSector(data[:], thresh[:])
	var snap2 usbSmartSnapshot
	populateSmartSnapshot(&snap2, attrs2)
	if !snap2.HasTemperature || snap2.TemperatureC != 48 {
		t.Fatalf("expected TemperatureC=48, got has=%v val=%d", snap2.HasTemperature, snap2.TemperatureC)
	}
	if snap.ReallocatedBlocks != 4 || snap.PendingSectors != 4 || snap.RemainingSpare != 88 {
		t.Fatalf("unexpected bad block metrics: %+v", snap)
	}
	if snap.PowerOnHours != 26409 || snap.AvgEraseCount != 49 || snap.RemainingLifePct != 100 {
		t.Fatalf("unexpected wear metrics: %+v", snap)
	}
	if snap.HostWritesGB < 2600 || snap.HostWritesGB > 2610 {
		t.Fatalf("unexpected HostWritesGB: %.1f", snap.HostWritesGB)
	}
	if len(snap.ThresholdFailedIDs) != 0 {
		t.Fatalf("expected no threshold failures, got %v", snap.ThresholdFailedIDs)
	}
}

func TestParseSMARTReturnStatusSense(t *testing.T) {
	okSense := make([]byte, 22)
	okSense[0] = 0x72
	okSense[8] = 0x09
	okSense[17] = 0x4f
	okSense[19] = 0xc2
	if st, ok := parseSMARTReturnStatusSense(okSense); !ok || st != "PASSED" {
		t.Fatalf("expected PASSED, got %q ok=%v", st, ok)
	}
	failSense := append([]byte(nil), okSense...)
	failSense[17] = 0xf4
	failSense[19] = 0x2c
	if st, ok := parseSMARTReturnStatusSense(failSense); !ok || st != "FAILED" {
		t.Fatalf("expected FAILED, got %q ok=%v", st, ok)
	}
}

func TestParseProcMountsUSBAndSyslogScan(t *testing.T) {
	mounts := strings.Join([]string{
		"ubi:jffs2 /cifs2 ubifs rw,relatime 0 0",
		"/dev/sda /tmp/mnt/sda ext3 ro,nodev,relatime 0 0",
		"/dev/sda /jffs ext3 ro,nodev,relatime 0 0",
	}, "\n")
	m := parseProcMountsUSB(mounts)
	if m.BlockDev != "sda" || m.BaseDev != "sda" || !m.ReadOnly || !m.USB2JFFSActive {
		t.Fatalf("unexpected mount info: %+v", m)
	}

	syslog := strings.Join([]string{
		"Dec 26 10:00:00 router: normal log",
		"Dec 26 10:01:00 kernel: EXT4-fs (sda): error count since last fsck: 3",
		"Dec 26 10:02:00 kernel: Buffer I/O error on dev sda, logical block 12",
		"Dec 26 10:03:00 kernel: EXT4-fs (sdb): error unrelated",
	}, "\n")
	cnt, samples := scanSyslogUSBIOErrors(syslog, "sda")
	if cnt != 2 || len(samples) != 2 {
		t.Fatalf("expected 2 errors for sda, got cnt=%d samples=%v", cnt, samples)
	}
}

func TestEvaluateUSBHealthMatrix(t *testing.T) {
	baseMount := usbMountInfo{
		BlockDev: "sda", BaseDev: "sda", MountPoint: "/tmp/mnt/sda",
		FSType: "ext3", USB2JFFSActive: true, UsedPct: 1.0, FSState: "clean",
	}
	baseSmart := usbSmartSnapshot{
		Supported: true, Enabled: true, Status: "PASSED",
		ReallocatedBlocks: 4, PendingSectors: 4, RuntimeBadBlocks: 4,
		RemainingSpare: 88, HasSpare: true, RemainingLifePct: 100, HasLife: true,
		PowerOnHours: 26409,
	}
	baseRec := &usbHealthRecord{CheckedAt: "2026-12-26 15:00:00", Smart: baseSmart}

	// 1. Clean PASS
	lvl, _, fails, warns, delta := evaluateUSBHealth(baseMount, baseSmart, baseRec, baseRec)
	if lvl != "PASS" || len(fails) != 0 || len(warns) != 0 || delta == nil || delta.Reallocated != 0 {
		t.Fatalf("expected PASS, got lvl=%s fails=%v warns=%v delta=%+v", lvl, fails, warns, delta)
	}

	// 2. Small bad-block increase -> WARN
	sWarn := baseSmart
	sWarn.ReallocatedBlocks = 5
	sWarn.RemainingSpare = 87
	lvl, _, fails, warns, _ = evaluateUSBHealth(baseMount, sWarn, baseRec, baseRec)
	if lvl != "WARN" || len(fails) != 0 || len(warns) < 2 {
		t.Fatalf("expected WARN with >=2 warns, got lvl=%s fails=%v warns=%v", lvl, fails, warns)
	}

	// 3. Sharp bad-block jump -> FAIL
	sFail := baseSmart
	sFail.ReallocatedBlocks = 8
	lvl, _, fails, _, _ = evaluateUSBHealth(baseMount, sFail, baseRec, baseRec)
	if lvl != "FAIL" || len(fails) == 0 {
		t.Fatalf("expected FAIL on sharp bad-block jump, got lvl=%s fails=%v", lvl, fails)
	}

	// 4. Read-only mount + I/O error -> FAIL
	mRO := baseMount
	mRO.ReadOnly = true
	mRO.SyslogIOErrors = 1
	lvl, _, fails, _, _ = evaluateUSBHealth(mRO, baseSmart, baseRec, baseRec)
	if lvl != "FAIL" || len(fails) < 2 {
		t.Fatalf("expected FAIL on RO+IO, got lvl=%s fails=%v", lvl, fails)
	}

	// 5. High disk usage -> WARN
	mFull := baseMount
	mFull.UsedPct = 88.5
	lvl, _, _, warns, _ = evaluateUSBHealth(mFull, baseSmart, baseRec, baseRec)
	if lvl != "WARN" || len(warns) != 1 {
		t.Fatalf("expected WARN on high usage, got lvl=%s warns=%v", lvl, warns)
	}

	// 6. SMART FAILED -> FAIL
	sDead := baseSmart
	sDead.Status = "FAILED"
	lvl, _, fails, _, _ = evaluateUSBHealth(baseMount, sDead, baseRec, baseRec)
	if lvl != "FAIL" || len(fails) == 0 {
		t.Fatalf("expected FAIL on SMART FAILED, got lvl=%s fails=%v", lvl, fails)
	}

	// 7. High temperature -> WARN
	sHot := baseSmart
	sHot.HasTemperature = true
	sHot.TemperatureC = 68
	lvl, _, fails, warns, _ = evaluateUSBHealth(baseMount, sHot, baseRec, baseRec)
	if lvl != "WARN" || len(fails) != 0 || len(warns) != 1 {
		t.Fatalf("expected WARN on high temp, got lvl=%s fails=%v warns=%v", lvl, fails, warns)
	}

	// 8. Gradual degradation (+2 twice = +4 cumulative vs baseline) -> FAIL
	prevSmart := baseSmart
	prevSmart.ReallocatedBlocks = 6
	prevSmart.RemainingSpare = 86
	prevRec := &usbHealthRecord{CheckedAt: "2027-01-01 09:30:00", Smart: prevSmart}
	curSmart := baseSmart
	curSmart.ReallocatedBlocks = 8
	curSmart.RemainingSpare = 84
	lvl, _, fails, _, delta = evaluateUSBHealth(baseMount, curSmart, baseRec, prevRec)
	if lvl != "FAIL" || len(fails) < 2 || delta == nil || delta.TotalReallocated != 4 || delta.TotalSpare != -4 {
		t.Fatalf("expected FAIL on cumulative degradation, got lvl=%s fails=%v delta=%+v", lvl, fails, delta)
	}

	// 9. Re-check after +1 bad block does not clear WARN back to PASS
	p1 := baseSmart
	p1.ReallocatedBlocks = 5
	p1Rec := &usbHealthRecord{CheckedAt: "2027-01-01 09:30:00", Smart: p1}
	lvl, _, fails, warns, delta = evaluateUSBHealth(baseMount, p1, baseRec, p1Rec)
	if lvl != "WARN" || len(fails) != 0 || len(warns) == 0 || delta == nil || delta.TotalReallocated != 1 {
		t.Fatalf("expected WARN to persist on re-check, got lvl=%s fails=%v warns=%v delta=%+v", lvl, fails, warns, delta)
	}
}

func TestShouldRunMonthlyUSBCheck(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	if due, r := shouldRunMonthlyUSBCheck(usbHealthState{}, time.Date(2026, 12, 26, 15, 0, 0, 0, loc)); !due || r != "initial" {
		t.Fatalf("expected initial, got %v %q", due, r)
	}
	st := usbHealthState{
		LastDeepCheckUnix:  time.Date(2026, 12, 26, 15, 0, 0, 0, loc).Unix(),
		LastDeepCheckMonth: "2026-12",
	}
	if due, _ := shouldRunMonthlyUSBCheck(st, time.Date(2027, 1, 1, 9, 0, 0, 0, loc)); due {
		t.Fatalf("should wait until 09:30 on the 1st")
	}
	if due, r := shouldRunMonthlyUSBCheck(st, time.Date(2027, 1, 1, 9, 30, 0, 0, loc)); !due || r != "monthly" {
		t.Fatalf("expected monthly at 09:30 on the 1st, got %v %q", due, r)
	}
	stOverdue := usbHealthState{
		LastDeepCheckUnix:  time.Date(2026, 11, 20, 9, 30, 0, 0, loc).Unix(),
		LastDeepCheckMonth: "2027-01",
	}
	if due, r := shouldRunMonthlyUSBCheck(stOverdue, time.Date(2027, 1, 1, 8, 0, 0, 0, loc)); !due || r != "overdue" {
		t.Fatalf("expected overdue after 31 days, got %v %q", due, r)
	}
	// Pre-NTP clock (2018-05-05) must never trigger a bogus check
	if due, r := shouldRunMonthlyUSBCheck(usbHealthState{}, time.Date(2018, 5, 5, 13, 5, 0, 0, loc)); due || r != "" {
		t.Fatalf("expected false for pre-NTP clock, got %v %q", due, r)
	}
	// Clock behind last recorded check must be skipped
	if due, r := shouldRunMonthlyUSBCheck(st, time.Date(2026, 12, 1, 10, 0, 0, 0, loc)); due || r != "" {
		t.Fatalf("expected false when clock < LastDeepCheckUnix, got %v %q", due, r)
	}
}

func TestParseTune2fsOutputAndQuickCheck(t *testing.T) {
	out := "Filesystem state:         clean\nFS Error count:           2\nLifetime writes:          2204 MB\n"
	state, errs, lw := parseTune2fsOutput(out)
	if state != "clean" || errs != 2 || lw != "2204 MB" {
		t.Fatalf("unexpected tune2fs parse: %q %d %q", state, errs, lw)
	}

	tmp := t.TempDir()
	mountsFile := filepath.Join(tmp, "mounts")
	syslogFile := filepath.Join(tmp, "syslog")
	_ = os.WriteFile(mountsFile, []byte("/dev/sda /tmp/mnt/sda ext3 rw 0 0\n"), 0o600)
	_ = os.WriteFile(syslogFile, []byte("normal\n"), 0o600)
	fails, warns, sum := runUSBQuickCheck(mountsFile, syslogFile)
	if len(fails) != 0 || len(warns) != 0 || !strings.HasPrefix(sum, "PASS") {
		t.Fatalf("expected PASS quick check, got fails=%v warns=%v sum=%q", fails, warns, sum)
	}

	_ = os.WriteFile(mountsFile, []byte("/dev/sda /tmp/mnt/sda ext3 ro 0 0\n"), 0o600)
	_ = os.WriteFile(syslogFile, []byte("kernel: Buffer I/O error on dev sda\n"), 0o600)
	fails, _, sum = runUSBQuickCheck(mountsFile, syslogFile)
	if len(fails) < 2 || !strings.HasPrefix(sum, "FAIL") {
		t.Fatalf("expected FAIL quick check, got fails=%v sum=%q", fails, sum)
	}

	tempFile := filepath.Join(tmp, "temp")
	_ = os.WriteFile(tempFile, []byte("52668\n"), 0o600)
	if got := readRouterCPUTempC(tempFile); got != 52.7 {
		t.Fatalf("expected readRouterCPUTempC=52.7, got %.1f", got)
	}
}

func TestHandleUSBHealthAuthAndState(t *testing.T) {
	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "token")
	stateFile := filepath.Join(tmp, "usb.json")
	_ = os.WriteFile(tokFile, []byte("test-secret-token\n"), 0o600)

	seed := usbHealthState{
		OK:                 true,
		LastDeepCheckUnix:  1798268400,
		LastDeepCheckMonth: "2026-12",
		History: []usbHealthRecord{
			{CheckedAt: "2026-12-26 15:00:00", Level: "PASS", Summary: "PASS"},
		},
	}
	if err := saveUSBHealthState(stateFile, seed); err != nil {
		t.Fatalf("saveUSBHealthState: %v", err)
	}

	// Unauthorized request rejected
	req := httptest.NewRequest(http.MethodGet, "/api/usb_health", nil)
	rec := httptest.NewRecorder()
	handleUSBHealth(rec, req, tokFile, stateFile)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	// Authorized GET returns state JSON
	req2 := httptest.NewRequest(http.MethodGet, "/api/usb_health", nil)
	req2.Header.Set("X-RuleHub-Key", "test-secret-token")
	rec2 := httptest.NewRecorder()
	handleUSBHealth(rec2, req2, tokFile, stateFile)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec2.Code, rec2.Body.String())
	}
	var got usbHealthState
	if err := json.Unmarshal(rec2.Body.Bytes(), &got); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
	if !got.OK || len(got.History) != 1 || got.History[0].Level != "PASS" {
		t.Fatalf("unexpected response state: %+v", got)
	}

	// Unwritable state path (parent is a regular file) must still return HTTP 200 with report + save_error
	blocker := filepath.Join(tmp, "not_a_dir")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	badStatePath := filepath.Join(blocker, "usb.json")
	req3 := httptest.NewRequest(http.MethodPost, "/api/usb_health?run=1&notify=0", nil)
	req3.Header.Set("X-RuleHub-Key", "test-secret-token")
	rec3 := httptest.NewRecorder()
	handleUSBHealth(rec3, req3, tokFile, badStatePath)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 on save failure, got %d body=%s", rec3.Code, rec3.Body.String())
	}
	var gotBad usbHealthState
	if err := json.Unmarshal(rec3.Body.Bytes(), &gotBad); err != nil {
		t.Fatalf("json unmarshal bad state: %v", err)
	}
	if gotBad.SaveError == "" || gotBad.Latest == nil {
		t.Fatalf("expected save_error and non-nil latest, got %+v", gotBad)
	}
}

func TestHandleRouterHaltGuardsAndMockExec(t *testing.T) {
	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "token")
	fakeHalt := filepath.Join(tmp, "halt")
	_ = os.WriteFile(tokFile, []byte("halt-test-token\n"), 0o600)
	_ = os.WriteFile(fakeHalt, []byte("#!/bin/sh\n"), 0o755)

	origBin, origSwap, origDelay, origExec := routerHaltBin, routerSwapoffBin, routerHaltDelay, routerHaltExecFn
	defer func() {
		routerHaltMu.Lock()
		routerHaltArmed = false
		routerHaltMu.Unlock()
		routerHaltBin = origBin
		routerSwapoffBin = origSwap
		routerHaltDelay = origDelay
		routerHaltExecFn = origExec
	}()

	called := make(chan string, 2)
	routerHaltMu.Lock()
	routerHaltArmed = false
	routerHaltMu.Unlock()
	routerHaltBin = fakeHalt
	routerSwapoffBin = filepath.Join(tmp, "no_such_swapoff")
	routerHaltDelay = 10 * time.Millisecond
	routerHaltExecFn = func(bin string) error {
		called <- bin
		return nil
	}

	// 1. Unauthorized -> 403
	r1 := httptest.NewRecorder()
	handleRouterHalt(r1, httptest.NewRequest(http.MethodPost, "/api/router_halt?confirm=1", nil), tokFile)
	if r1.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", r1.Code)
	}

	// 2. Wrong method -> 405
	req2 := httptest.NewRequest(http.MethodGet, "/api/router_halt?confirm=1", nil)
	req2.Header.Set("X-RuleHub-Key", "halt-test-token")
	r2 := httptest.NewRecorder()
	handleRouterHalt(r2, req2, tokFile)
	if r2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", r2.Code)
	}

	// 3. Missing confirm=1 -> 400
	req3 := httptest.NewRequest(http.MethodPost, "/api/router_halt", nil)
	req3.Header.Set("X-RuleHub-Key", "halt-test-token")
	r3 := httptest.NewRecorder()
	handleRouterHalt(r3, req3, tokFile)
	if r3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", r3.Code)
	}

	// 4. dry_run=1 -> 200 without invoking halt
	req4 := httptest.NewRequest(http.MethodPost, "/api/router_halt?confirm=1&dry_run=1", nil)
	req4.Header.Set("X-RuleHub-Key", "halt-test-token")
	r4 := httptest.NewRecorder()
	handleRouterHalt(r4, req4, tokFile)
	if r4.Code != http.StatusOK || !strings.Contains(r4.Body.String(), `"dry_run":true`) {
		t.Fatalf("expected 200 dry_run, got %d body=%s", r4.Code, r4.Body.String())
	}
	select {
	case b := <-called:
		t.Fatalf("dry_run must not invoke halt, got %s", b)
	default:
	}

	// 5. Armed real path with mocked exec -> 200, duplicate -> 409, mock called once
	req5 := httptest.NewRequest(http.MethodPost, "/api/router_halt?confirm=1", nil)
	req5.Header.Set("X-RuleHub-Key", "halt-test-token")
	r5 := httptest.NewRecorder()
	handleRouterHalt(r5, req5, tokFile)
	if r5.Code != http.StatusOK || !strings.Contains(r5.Body.String(), `"armed":true`) {
		t.Fatalf("expected 200 armed, got %d body=%s", r5.Code, r5.Body.String())
	}

	req6 := httptest.NewRequest(http.MethodPost, "/api/router_halt?confirm=1", nil)
	req6.Header.Set("X-RuleHub-Key", "halt-test-token")
	r6 := httptest.NewRecorder()
	handleRouterHalt(r6, req6, tokFile)
	if r6.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate halt, got %d", r6.Code)
	}

	select {
	case b := <-called:
		if b != fakeHalt {
			t.Fatalf("expected halt bin %s, got %s", fakeHalt, b)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for mocked halt execution")
	}
}

func TestParseMemInfoMBAndHandleSysInfo(t *testing.T) {
	sample := "MemTotal:        1018788 kB\nMemAvailable:     303324 kB\nSwapTotal:       1048572 kB\nSwapFree:        1040380 kB\n"
	mt, ma, st, su := parseMemInfoMB(sample)
	if mt != 994.9 || ma != 296.2 || st != 1024.0 || su != 8.0 {
		t.Fatalf("unexpected meminfo parse: mt=%.1f ma=%.1f st=%.1f su=%.1f", mt, ma, st, su)
	}

	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "token")
	_ = os.WriteFile(tokFile, []byte("sysinfo-token\n"), 0o600)

	// Unauthorized -> 403
	r1 := httptest.NewRecorder()
	handleSysInfo(r1, httptest.NewRequest(http.MethodGet, "/api/sys_info", nil), tokFile)
	if r1.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", r1.Code)
	}

	// Authorized -> 200 with endpoints, services, usb and ntp_synced
	req := httptest.NewRequest(http.MethodGet, "/api/sys_info", nil)
	req.Header.Set("X-RuleHub-Key", "sysinfo-token")
	r2 := httptest.NewRecorder()
	handleSysInfo(r2, req, tokFile)
	if r2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", r2.Code, r2.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(r2.Body.Bytes(), &payload); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
	for _, key := range []string{"ok", "version", "ntp_synced", "usb", "services", "endpoints"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("missing key %q in /api/sys_info response: %+v", key, payload)
		}
	}
}
