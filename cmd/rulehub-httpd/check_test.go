package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeBarkURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://api.day.app/ABC123/title/body?group=example&ttl=600", "https://api.day.app/ABC123"},
		{"https://api.day.app/ABC123/", "https://api.day.app/ABC123"},
		{"  https://bark.example.com/KEY999  ", "https://bark.example.com/KEY999"},
		{"not-a-url", ""},
		{"https://api.day.app/", ""},
	}
	for _, tc := range cases {
		if got := normalizeBarkURL(tc.in); got != tc.want {
			t.Errorf("normalizeBarkURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSendBarkDirectSuccess(t *testing.T) {
	var gotTitle, gotLevel, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotTitle = body["title"]
		gotLevel = body["level"]
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":200}`))
	}))
	defer srv.Close()

	if err := sendBark(srv.URL+"/KEY/title/body?group=test", "Alert", "Body text", "timeSensitive", ""); err != nil {
		t.Fatalf("sendBark failed: %v", err)
	}
	if gotPath != "/KEY" || gotTitle != "Alert" || gotLevel != "timeSensitive" {
		t.Fatalf("unexpected bark payload: path=%q title=%q level=%q", gotPath, gotTitle, gotLevel)
	}
}

func TestCheckStatusFileStates(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)

	write := func(s statusSnapshot) {
		b, _ := json.Marshal(s)
		if err := os.WriteFile(filepath.Join(dir, "status.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(statusSnapshot{BuiltAt: now.Add(-6 * time.Hour).Format(time.RFC3339), Total: 44, OK: 44})
	_, fails, warns := checkStatusFile(dir, now)
	if len(fails) != 0 || len(warns) != 0 {
		t.Fatalf("expected healthy, got fails=%v warns=%v", fails, warns)
	}

	write(statusSnapshot{BuiltAt: now.Add(-30 * time.Hour).Format(time.RFC3339), Total: 44, OK: 44})
	_, fails, _ = checkStatusFile(dir, now)
	if len(fails) != 1 || !strings.Contains(fails[0], "28") {
		t.Fatalf("expected >28h stale fail, got %v", fails)
	}

	write(statusSnapshot{
		BuiltAt:  now.Add(-2 * time.Hour).Format(time.RFC3339),
		Total:    44,
		OK:       43,
		Failed:   1,
		Fallback: 1,
		Rules: []statusRuleEntry{
			{Name: "Meta", Status: "FAIL"},
			{Name: "Google", Status: "OK", FallbackIndex: 1},
		},
	})
	_, fails, warns = checkStatusFile(dir, now)
	if len(fails) != 1 || !strings.Contains(fails[0], "Meta") {
		t.Fatalf("expected Meta fail, got %v", fails)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "Google") {
		t.Fatalf("expected Google fallback warn, got %v", warns)
	}
}

func TestCheckSubscriptionInfo(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	gb := int64(1024 * 1024 * 1024)

	rem, exp, warns := checkSubscriptionInfo(&subscriptionInfo{
		Upload:   10 * gb,
		Download: 30 * gb,
		Total:    200 * gb,
		Expire:   now.Add(100 * 24 * time.Hour).Unix(),
	}, now)
	if rem != 160 || exp == nil || *exp != 100 || len(warns) != 0 {
		t.Fatalf("healthy sub unexpected: rem=%.1f exp=%v warns=%v", rem, exp, warns)
	}

	_, _, warns = checkSubscriptionInfo(&subscriptionInfo{
		Upload:   100 * gb,
		Download: 95 * gb,
		Total:    200 * gb,
		Expire:   now.Add(3 * 24 * time.Hour).Unix(),
	}, now)
	if len(warns) != 2 {
		t.Fatalf("expected 2 warnings (low GB + low expire), got %v", warns)
	}
}

func TestPendingAlertSaveAndFlush(t *testing.T) {
	dir := t.TempDir()
	var hits atomic.Int32
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		gotBody = b["body"]
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 25, 8, 0, 5, 0, time.UTC)
	if err := savePendingAlert(dir, "Test", "detail line", "timeSensitive", now); err != nil {
		t.Fatalf("savePendingAlert failed: %v", err)
	}
	if !flushPendingAlert(dir, srv.URL+"/KEY", "") {
		t.Fatal("expected flushPendingAlert true")
	}
	if hits.Load() != 1 || !strings.Contains(gotBody, "补发") || !strings.Contains(gotBody, "detail line") {
		t.Fatalf("unexpected resent body: hits=%d body=%q", hits.Load(), gotBody)
	}
	if fileExists(pendingAlertPath(dir)) {
		t.Fatal("pending_alert.json should be deleted after successful flush")
	}
}

func TestDecodeBase64Flexible(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"std padded", "aHR0cHM6Ly9hcGkuZGF5LmFwcC9BQkMxMjM=", "https://api.day.app/ABC123", true},
		{"std unpadded", "aHR0cHM6Ly9hcGkuZGF5LmFwcC9BQkMxMjM", "https://api.day.app/ABC123", true},
		{"url safe unpadded", "aHR0cHM6Ly9leGFtcGxlLmNvbS8-Pz8", "https://example.com/>??", true},
		{"whitespace wrapped", "aHR0cHM6Ly9hcGku\nZGF5LmFwcC9BQkMxMjM=", "https://api.day.app/ABC123", true},
		{"empty", "   ", "", false},
		{"invalid", "%%%not-base64%%%", "", false},
	}
	for _, tc := range cases {
		got, err := decodeBase64Flexible(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("%s: decodeBase64Flexible(%q) = (%q, %v), want (%q, nil)", tc.name, tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: expected error for %q, got %q", tc.name, tc.in, got)
		}
	}
}

func TestProbeGroupNodeDelay(t *testing.T) {
	var gotPath, gotURL, gotTimeout string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotURL = r.URL.Query().Get("url")
		gotTimeout = r.URL.Query().Get("timeout")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"🇯🇵 Japan 24": 58, "🇯🇵 Japan 01": 0}`))
	}))
	defer srv.Close()

	client := newControllerClient(srv.URL, "sec")
	delay, err := probeGroupNodeDelay(client, "JP", "🇯🇵 Japan 24")
	if err != nil {
		t.Fatalf("probeGroupNodeDelay failed: %v", err)
	}
	if delay != 58 {
		t.Fatalf("delay = %d, want 58", delay)
	}
	if gotPath != "/group/JP/delay" || gotURL != "https://www.gstatic.com/generate_204" || gotTimeout != "5000" {
		t.Fatalf("unexpected request: path=%q url=%q timeout=%q", gotPath, gotURL, gotTimeout)
	}
	if _, err := probeGroupNodeDelay(client, "JP", "🇯🇵 Japan 01"); err == nil {
		t.Fatal("expected error for delay=0 node")
	}
	if _, err := probeGroupNodeDelay(client, "JP", "Missing Node"); err == nil {
		t.Fatal("expected error for missing node")
	}
}

func TestResolveBarkConfigFileFallback(t *testing.T) {
	dir := t.TempDir()
	urlFile := filepath.Join(dir, "rulehub_bark.url")
	wkFile := filepath.Join(dir, "rulehub_bark.weekly")
	origURL, origWK := defaultBarkURLFile, defaultBarkWeeklyFile
	defaultBarkURLFile, defaultBarkWeeklyFile = urlFile, wkFile
	t.Cleanup(func() {
		defaultBarkURLFile, defaultBarkWeeklyFile = origURL, origWK
	})

	if err := os.WriteFile(urlFile, []byte("https://api.day.app/FILEKEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wkFile, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := resolveBarkURL("", map[string]string{}); got != "https://api.day.app/FILEKEY" {
		t.Fatalf("file fallback URL = %q", got)
	}
	if got := resolveBarkURL("", map[string]string{"RH_BARK_URL": "https://api.day.app/ENVKEY"}); got != "https://api.day.app/ENVKEY" {
		t.Fatalf("env override URL = %q", got)
	}
	if got := resolveBarkURL("https://api.day.app/ARGKEY", map[string]string{"RH_BARK_URL": "https://api.day.app/ENVKEY"}); got != "https://api.day.app/ARGKEY" {
		t.Fatalf("explicit override URL = %q", got)
	}
	if resolveBarkWeekly(true, map[string]string{}) {
		t.Fatal("expected weekly=false from flash file")
	}
	if !resolveBarkWeekly(true, map[string]string{"RH_BARK_WEEKLY": "1"}) {
		t.Fatal("expected env RH_BARK_WEEKLY=1 to override file")
	}
	if resolveBarkWeekly(false, map[string]string{"RH_BARK_WEEKLY": "1"}) {
		t.Fatal("expected explicit flag=false to win")
	}
}

func TestCheckDiskYAMLHealthDetectsDuplicatesAndHeadCollision(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "yaml_use", "test.yaml")
	startup := filepath.Join(dir, "yaml_bak", "test.yaml")
	head := filepath.Join(dir, "yaml_basic", "head.yaml")

	_ = atomicWriteText(head, "profile:\n  store-fake-ip: true\n")
	_ = atomicWriteText(active, "port: 7890\nprofile:\n  store-fake-ip: true\nrules:\n  - MATCH,DIRECT\n")
	_ = atomicWriteText(startup, "port: 7890\nrules:\n  - MATCH,DIRECT\n")

	fails, warns := checkDiskYAMLHealth(active, startup, head)
	if len(fails) != 0 || len(warns) != 0 {
		t.Fatalf("expected clean disk YAML, got fails=%v warns=%v", fails, warns)
	}

	_ = atomicWriteText(active, "profile:\n  store-fake-ip: false\nrules:\n  - MATCH,DIRECT\nprofile:\n  store-fake-ip: true\n")
	fails, _ = checkDiskYAMLHealth(active, startup, head)
	if len(fails) != 1 || !strings.Contains(fails[0], "active YAML") {
		t.Fatalf("expected duplicate active YAML fail, got %v", fails)
	}

	_ = atomicWriteText(active, "port: 7890\nprofile:\n  store-fake-ip: true\nrules:\n  - MATCH,DIRECT\n")
	_ = atomicWriteText(startup, "profile:\n  store-fake-ip: false\nrules:\n  - MATCH,DIRECT\n")
	fails, _ = checkDiskYAMLHealth(active, startup, head)
	if len(fails) != 1 || !strings.Contains(fails[0], "head.yaml") {
		t.Fatalf("expected head.yaml collision fail, got %v", fails)
	}
}

func TestRunBootSelfCheckAllStates(t *testing.T) {
	dir := t.TempDir()
	doneFile := filepath.Join(dir, "ks_usb_wan_done")
	if err := os.WriteFile(doneFile, []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var barkHits atomic.Int32
	var gotLevel string
	barkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		barkHits.Add(1)
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		gotLevel = b["level"]
		w.WriteHeader(http.StatusOK)
	}))
	defer barkSrv.Close()

	mcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"v1.19.34"}`))
	}))
	defer mcSrv.Close()

	// 1. Healthy: silent PASS
	repOK := runBootSelfCheck(bootCheckConfig{
		storageDir:         dir,
		controller:         mcSrv.URL,
		barkURL:            barkSrv.URL + "/KEY",
		notify:             true,
		usb2jffsActive:     true,
		usbWanDoneFile:     doneFile,
		tailscaleInstalled: true,
		tailscaleUpFn:      func() bool { return true },
	})
	if !repOK.OK || repOK.Level != "PASS" || repOK.Notified || barkHits.Load() != 0 {
		t.Fatalf("expected silent PASS, got %+v hits=%d", repOK, barkHits.Load())
	}

	// 2. Degraded: 3 fails + 1 timeSensitive Bark alert
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	repFail := runBootSelfCheck(bootCheckConfig{
		storageDir:         dir,
		controller:         deadURL,
		barkURL:            barkSrv.URL + "/KEY",
		notify:             true,
		usb2jffsActive:     true,
		usbWanDoneFile:     filepath.Join(dir, "missing_done"),
		tailscaleInstalled: true,
		tailscaleUpFn:      func() bool { return false },
	})
	if repFail.OK || repFail.Level != "FAIL" || len(repFail.Fails) != 3 || !repFail.Notified || barkHits.Load() != 1 || gotLevel != "timeSensitive" {
		t.Fatalf("expected 3 fails + 1 timeSensitive Bark, got %+v hits=%d level=%q", repFail, barkHits.Load(), gotLevel)
	}

	// 3. Non-USB2JFFS & no Tailscale: no false positives
	repMin := runBootSelfCheck(bootCheckConfig{
		storageDir:         dir,
		controller:         mcSrv.URL,
		notify:             true,
		usb2jffsActive:     false,
		tailscaleInstalled: false,
	})
	if !repMin.OK || repMin.Level != "PASS" || len(repMin.Fails) != 0 {
		t.Fatalf("expected minimal env PASS, got %+v", repMin)
	}

	// 4. Bark unreachable: saves pending_alert.json
	deadBarkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadBarkURL := deadBarkSrv.URL
	deadBarkSrv.Close()
	repPend := runBootSelfCheck(bootCheckConfig{
		storageDir:         dir,
		controller:         deadURL,
		barkURL:            deadBarkURL + "/KEY",
		notify:             true,
		usb2jffsActive:     false,
		tailscaleInstalled: false,
	})
	if !repPend.PendingSaved || !fileExists(pendingAlertPath(dir)) {
		t.Fatalf("expected pending_alert.json saved on Bark failure, got %+v", repPend)
	}
}

func TestComputeBootCheckWait(t *testing.T) {
	cases := []struct {
		name      string
		uptimeSec float64
		wantWait  time.Duration
		wantRun   bool
	}{
		{"early_boot_58s", 58, 92 * time.Second, true},
		{"mid_boot_120s", 120, 60 * time.Second, true},
		{"late_boot_200s", 200, 60 * time.Second, true},
		{"not_cold_boot_601s", 601, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotWait, gotRun := computeBootCheckWait(tc.uptimeSec)
			if gotRun != tc.wantRun || gotWait != tc.wantWait {
				t.Fatalf("computeBootCheckWait(%v) = (%v, %v), want (%v, %v)", tc.uptimeSec, gotWait, gotRun, tc.wantWait, tc.wantRun)
			}
		})
	}
}

func TestValidateRouteHit(t *testing.T) {
	if err := validateRouteHit("Google", "US", "RuleSet", "Google", []string{"LA 05", "US", "Google"}); err != nil {
		t.Fatalf("expected valid hit, got %v", err)
	}
	if err := validateRouteHit("OpenAI", "JP", "Match", "", []string{"US", "Final"}); err == nil {
		t.Fatal("expected Match/Final error")
	}
	if err := validateRouteHit("Meta", "US", "GeoIP", "cn", []string{"DIRECT"}); err == nil {
		t.Fatal("expected missing group error")
	}
	if err := validateRouteHit("X", "US", "RuleSet", "X", []string{"JP 24", "JP", "X"}); err == nil {
		t.Fatal("expected wrong region error")
	}
}

func TestProbeMihomoRouteHit(t *testing.T) {
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer clientConn.Close()
				br := bufio.NewReader(clientConn)
				_, err := br.ReadString('\n')
				if err != nil {
					return
				}
				for {
					ln, err := br.ReadString('\n')
					if err != nil || ln == "\r\n" || ln == "\n" {
						break
					}
				}
				up, err := net.DialTimeout("tcp", targetURL.Host, 3*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(clientConn, up)
			}(c)
		}
	}()

	mcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"connections":[{"metadata":{"host":"www.google.com"},"rule":"RuleSet","rulePayload":"Google","chains":["LA","US","Google"]}]}`))
	}))
	defer mcSrv.Close()

	rule, payload, chains, err := probeMihomoRouteHitWithTLS(
		"http://"+proxyLn.Addr().String(),
		newControllerClient(mcSrv.URL, ""),
		"www.google.com",
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		t.Fatalf("probeMihomoRouteHitWithTLS failed: %v", err)
	}
	if err := validateRouteHit("Google", "US", rule, payload, chains); err != nil {
		t.Fatalf("validateRouteHit failed: %v", err)
	}
}

func TestRecordExitIPObservationAndChurn(t *testing.T) {
	now := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	h := &exitIPHistory{Groups: map[string]*exitIPGroupState{}}

	changed, prev, ch7d, dirty := recordExitIPObservation(h, "OpenAI", "1.1.1.1", "JP", now)
	if changed || prev != "" || ch7d != 0 || !dirty {
		t.Fatalf("baseline got (%v, %q, %d, %v), want (false, \"\", 0, true)", changed, prev, ch7d, dirty)
	}

	changed, prev, ch7d, dirty = recordExitIPObservation(h, "OpenAI", "1.1.1.1", "JP", now.Add(time.Hour))
	if changed || prev != "" || ch7d != 0 || dirty {
		t.Fatalf("same IP got (%v, %q, %d, %v), want (false, \"\", 0, false)", changed, prev, ch7d, dirty)
	}

	// Seed one expired change older than 7 days to verify pruning.
	h.Groups["OpenAI"].Changes = append([]exitIPChange{{
		From: "0.0.0.1",
		To:   "1.1.1.1",
		At:   now.Add(-8 * 24 * time.Hour).Format(time.RFC3339),
	}}, h.Groups["OpenAI"].Changes...)

	ips := []string{"2.2.2.2", "3.3.3.3", "4.4.4.4"}
	for i, ip := range ips {
		changed, _, ch7d, dirty = recordExitIPObservation(h, "OpenAI", ip, "JP", now.Add(time.Duration(i+2)*time.Hour))
		if !changed || !dirty {
			t.Fatalf("step %d expected changed+dirty, got (%v, %v)", i, changed, dirty)
		}
		if ch7d != i+1 {
			t.Fatalf("step %d ch7d = %d, want %d", i, ch7d, i+1)
		}
	}
	if ch7d < exitIPChurnWarnThreshold {
		t.Fatalf("expected ch7d >= %d, got %d", exitIPChurnWarnThreshold, ch7d)
	}
}

func TestEvaluatePurityResponse(t *testing.T) {
	clean := []struct {
		kind   string
		status int
		url    string
	}{
		{"openai", http.StatusUnauthorized, "https://api.openai.com/v1/models"},
		{"anthropic", http.StatusMethodNotAllowed, "https://api.anthropic.com/v1/messages"},
		{"okx", http.StatusOK, "https://www.okx.com/api/v5/public/time"},
		{"google", http.StatusOK, "https://www.google.com/search?q=test"},
	}
	for _, tc := range clean {
		st, warn := evaluatePurityResponse(tc.kind, tc.status, "", tc.url, "")
		if !strings.HasPrefix(st, "OK") || warn != "" {
			t.Errorf("clean %s(%d) got (%q, %q), want OK and empty warn", tc.kind, tc.status, st, warn)
		}
	}

	dirty := []struct {
		kind   string
		status int
		cfMit  string
		url    string
		body   string
	}{
		{"openai", http.StatusForbidden, "challenge", "https://api.openai.com/v1/models", ""},
		{"openai", http.StatusForbidden, "", "https://api.openai.com/v1/models", `{"error":"unsupported_country_region_territory"}`},
		{"anthropic", http.StatusForbidden, "", "https://api.anthropic.com/v1/messages", ""},
		{"okx", http.StatusTooManyRequests, "", "https://www.okx.com/api/v5/public/time", ""},
		{"google", http.StatusOK, "", "https://www.google.com/sorry/index?continue=x", ""},
		{"google", http.StatusTooManyRequests, "", "https://www.google.com/search?q=test", ""},
	}
	for _, tc := range dirty {
		_, warn := evaluatePurityResponse(tc.kind, tc.status, tc.cfMit, tc.url, tc.body)
		if warn == "" {
			t.Errorf("dirty %s(%d, cf=%q, url=%q) expected non-empty warn", tc.kind, tc.status, tc.cfMit, tc.url)
		}
	}
}

func TestProbeIPIntelAndHistoryPersistence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","countryCode":"JP","isp":"Example ISP","org":"","as":"AS64500 Example ISP","hosting":false,"proxy":true,"query":"198.51.100.10"}`))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	intel, err := probeIPIntel(srv.Client(), srv.URL, "198.51.100.10", now)
	if err != nil {
		t.Fatalf("probeIPIntel failed: %v", err)
	}
	if intel.ASN != "AS64500 Example ISP" || !intel.Proxy {
		t.Fatalf("unexpected intel: %+v", intel)
	}

	dir := t.TempDir()
	h := &exitIPHistory{
		Groups: map[string]*exitIPGroupState{
			"OpenAI": {CurrentIP: "198.51.100.10", CurrentLoc: "JP", Intel: intel},
		},
	}
	if err := saveExitIPHistory(dir, h); err != nil {
		t.Fatalf("saveExitIPHistory failed: %v", err)
	}
	loaded, existed := loadExitIPHistory(dir)
	if !existed || loaded.Groups["OpenAI"] == nil || loaded.Groups["OpenAI"].Intel == nil {
		t.Fatalf("loadExitIPHistory failed: existed=%v groups=%+v", existed, loaded.Groups)
	}
	if shouldRefreshIPIntel(loaded.Groups["OpenAI"], false, now.Add(24*time.Hour)) {
		t.Fatal("expected fresh intel not to refresh within TTL")
	}
	if !shouldRefreshIPIntel(loaded.Groups["OpenAI"], true, now.Add(time.Hour)) {
		t.Fatal("expected changed IP to refresh intel")
	}
	if !shouldRefreshIPIntel(loaded.Groups["OpenAI"], false, now.Add(8*24*time.Hour)) {
		t.Fatal("expected expired intel to refresh after TTL")
	}
}

func TestIsCloudflareWarpIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"104.28.211.105", true},
		{"104.28.243.105", true},
		{" 104.28.1.2 ", true},
		{"198.51.100.10", false},
		{"", false},
		{"not-an-ip", false},
	}
	for _, tc := range cases {
		if got := isCloudflareWarpIP(tc.ip); got != tc.want {
			t.Errorf("isCloudflareWarpIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestEvaluateChatGPTPoW(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		cfMit    string
		required bool
		diff     string
		wantPfx  string
		wantWarn bool
	}{
		{"clean_061a80", http.StatusOK, "", true, "061a80", "OK (pow=061a80)", false},
		{"clean_065e85", http.StatusOK, "", true, "065e85", "OK (pow=065e85)", false},
		{"clean_0fffff", http.StatusOK, "", true, "0fffff", "OK (pow=0fffff)", false},
		{"not_required", http.StatusOK, "", false, "", "OK (pow=none)", false},
		{"mid_00ffff", http.StatusOK, "", true, "00ffff", "WARN: pow=00ffff", true},
		{"high_000032", http.StatusOK, "", true, "000032", "WARN: pow=000032", true},
		{"high_000000", http.StatusOK, "", true, "000000", "WARN: pow=000000", true},
		{"cf_challenge", http.StatusForbidden, "challenge", false, "", "WARN: cf-challenge", true},
		{"rate_limited", http.StatusTooManyRequests, "", false, "", "WARN: HTTP 429", true},
		{"bad_gateway", http.StatusBadGateway, "", false, "", "HTTP 502", false},
		{"invalid_hex", http.StatusOK, "", true, "xyz", "HTTP 200 (pow=unknown)", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, warn := evaluateChatGPTPoW(tc.status, tc.cfMit, tc.required, tc.diff)
			if !strings.HasPrefix(st, tc.wantPfx) {
				t.Errorf("status text = %q, want prefix %q", st, tc.wantPfx)
			}
			if tc.wantWarn && warn == "" {
				t.Errorf("expected non-empty warn, got empty")
			}
			if !tc.wantWarn && warn != "" {
				t.Errorf("expected empty warn, got %q", warn)
			}
		})
	}
}

func TestProbeChatGPTPoW(t *testing.T) {
	pad := strings.Repeat("a", 60*1024)
	makeSrv := func(diff string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("expected POST, got %s", r.Method)
			}
			if strings.TrimSpace(r.Header.Get("oai-device-id")) == "" {
				t.Errorf("missing oai-device-id header")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"proofofwork":{"required":true,"difficulty":"` + diff + `"},"so":{"required":true,"collector_dx":"` + pad + `"}}`))
		}))
	}

	cleanSrv := makeSrv("061a80")
	defer cleanSrv.Close()
	st, warn, err := probeChatGPTPoW(cleanSrv.Client(), cleanSrv.URL)
	if err != nil {
		t.Fatalf("clean probe error: %v", err)
	}
	if st != "OK (pow=061a80)" || warn != "" {
		t.Fatalf("clean probe got (%q, %q), want (OK (pow=061a80), empty)", st, warn)
	}

	degradedSrv := makeSrv("000032")
	defer degradedSrv.Close()
	st, warn, err = probeChatGPTPoW(degradedSrv.Client(), degradedSrv.URL)
	if err != nil {
		t.Fatalf("degraded probe error: %v", err)
	}
	if !strings.HasPrefix(st, "WARN: pow=000032") || warn == "" {
		t.Fatalf("degraded probe got (%q, %q), want WARN", st, warn)
	}
}

func TestEvaluateQuicGuard(t *testing.T) {
	cases := []struct {
		name     string
		mcfg     map[string]any
		rules    string
		err      error
		wantSt   string
		wantWarn bool
	}{
		{
			name:     "redir_tcp_rule_present",
			mcfg:     map[string]any{"tproxy-port": float64(0), "tun": map[string]any{"enable": false}},
			rules:    "-P FORWARD ACCEPT\n-A FORWARD -i br0 -o eth0 -p udp -m udp --dport 443 -m comment --comment rulehub_quic_guard -j DROP\n",
			wantSt:   "OK",
			wantWarn: false,
		},
		{
			name:     "redir_tcp_rule_missing",
			mcfg:     map[string]any{"tproxy-port": float64(0), "tun": map[string]any{"enable": false}},
			rules:    "-P FORWARD ACCEPT\n-A FORWARD -i br0 -o br0 -j ACCEPT\n",
			wantSt:   "MISSING",
			wantWarn: true,
		},
		{
			name:     "tproxy_enabled_skip",
			mcfg:     map[string]any{"tproxy-port": float64(23458)},
			rules:    "-P FORWARD ACCEPT\n",
			wantSt:   "SKIP (udp_proxied)",
			wantWarn: false,
		},
		{
			name:     "tun_enabled_skip",
			mcfg:     map[string]any{"tproxy-port": 0, "tun": map[string]any{"enable": true}},
			rules:    "-P FORWARD ACCEPT\n",
			wantSt:   "SKIP (udp_proxied)",
			wantWarn: false,
		},
		{
			name:     "redir_tcp_rule_before_established",
			mcfg:     map[string]any{"tproxy-port": float64(0), "tun": map[string]any{"enable": false}},
			rules:    "-P FORWARD ACCEPT\n-A FORWARD -i br0 -o eth0 -p udp -m udp --dport 443 -m comment --comment rulehub_quic_guard -j DROP\n-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT\n",
			wantSt:   "OK",
			wantWarn: false,
		},
		{
			name:     "redir_tcp_rule_after_established",
			mcfg:     map[string]any{"tproxy-port": float64(0), "tun": map[string]any{"enable": false}},
			rules:    "-P FORWARD ACCEPT\n-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A FORWARD -i br0 -o eth0 -p udp -m udp --dport 443 -m comment --comment rulehub_quic_guard -j DROP\n",
			wantSt:   "MISORDERED",
			wantWarn: true,
		},
		{
			name:     "iptables_unavailable_skip",
			mcfg:     map[string]any{"tproxy-port": float64(0)},
			err:      os.ErrNotExist,
			wantSt:   "SKIP (no_iptables)",
			wantWarn: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, warn := evaluateQuicGuard(tc.mcfg, tc.rules, tc.err)
			if st != tc.wantSt {
				t.Errorf("status = %q, want %q", st, tc.wantSt)
			}
			if tc.wantWarn && warn == "" {
				t.Errorf("expected non-empty warn, got empty")
			}
			if !tc.wantWarn && warn != "" {
				t.Errorf("expected empty warn, got %q", warn)
			}
		})
	}
}

func TestRunBootSelfCheckQuicGuard(t *testing.T) {
	dir := t.TempDir()
	mcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/configs" {
			_, _ = w.Write([]byte(`{"mode":"rule","tproxy-port":0,"tun":{"enable":false}}`))
			return
		}
		_, _ = w.Write([]byte(`{"version":"v1.19.34"}`))
	}))
	defer mcSrv.Close()

	// 1. OK: rule before RELATED,ESTABLISHED
	repOK := runBootSelfCheck(bootCheckConfig{
		storageDir: dir,
		controller: mcSrv.URL,
		readForwardFn: func() (string, error) {
			return "-P FORWARD ACCEPT\n-A FORWARD -i br0 -o eth0 -p udp --dport 443 -m comment --comment rulehub_quic_guard -j DROP\n-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT\n", nil
		},
	})
	if !repOK.OK || repOK.QuicGuard != "OK" || len(repOK.Fails) != 0 {
		t.Fatalf("expected OK, got %+v", repOK)
	}

	// 2. MISSING: rule absent -> FAIL
	repMiss := runBootSelfCheck(bootCheckConfig{
		storageDir: dir,
		controller: mcSrv.URL,
		readForwardFn: func() (string, error) {
			return "-P FORWARD ACCEPT\n-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT\n", nil
		},
	})
	if repMiss.OK || repMiss.Level != "FAIL" || repMiss.QuicGuard != "MISSING" || len(repMiss.Fails) != 1 {
		t.Fatalf("expected MISSING FAIL, got %+v", repMiss)
	}

	// 3. MISORDERED: rule after RELATED,ESTABLISHED -> FAIL
	repOrd := runBootSelfCheck(bootCheckConfig{
		storageDir: dir,
		controller: mcSrv.URL,
		readForwardFn: func() (string, error) {
			return "-P FORWARD ACCEPT\n-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A FORWARD -i br0 -o eth0 -p udp --dport 443 -m comment --comment rulehub_quic_guard -j DROP\n", nil
		},
	})
	if repOrd.OK || repOrd.Level != "FAIL" || repOrd.QuicGuard != "MISORDERED" || len(repOrd.Fails) != 1 {
		t.Fatalf("expected MISORDERED FAIL, got %+v", repOrd)
	}
}
