package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	barkMaxStaleHours        = 28.0
	barkLowRemainGB          = 10.0
	barkLowRemainPct         = 0.10
	barkLowExpireDays        = 5
	minHealthyNodes          = 10
	exitIPHistoryWindow      = 7 * 24 * time.Hour
	exitIPChurnWarnThreshold = 3
	exitIPHistoryMaxChanges  = 20
	exitIPIntelTTL           = 7 * 24 * time.Hour
	defaultIPIntelBaseURL    = "http://ip-api.com"
	defaultChatGPTPoWURL     = "https://chatgpt.com/backend-anon/sentinel/chat-requirements"
)

var dirtyNodeRE = regexp.MustCompile(`(?i)(Premium|\d+\s*GB?\b|Expire|Traffic|剩余|到期|套餐|重置|Russia|俄罗斯|俄羅斯|Turkey|土耳其|🇷🇺|🇹🇷)`)

var regionList = []string{"HK", "JP", "SG", "TW", "US", "KR"}

var (
	defaultBarkURLFile    = "/koolshare/configs/rulehub_bark.url"
	defaultBarkWeeklyFile = "/koolshare/configs/rulehub_bark.weekly"
)

func readTrimmedFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func resolveBarkURL(override string, env map[string]string) string {
	if s := strings.TrimSpace(override); s != "" {
		return s
	}
	if s := strings.TrimSpace(env["RH_BARK_URL"]); s != "" {
		return s
	}
	return readTrimmedFile(defaultBarkURLFile)
}

func resolveBarkWeekly(flagVal bool, env map[string]string) bool {
	if !flagVal {
		return false
	}
	envVal := strings.TrimSpace(env["RH_BARK_WEEKLY"])
	if envVal == "0" {
		return false
	}
	if envVal == "" && readTrimmedFile(defaultBarkWeeklyFile) == "0" {
		return false
	}
	return true
}

type checkConfig struct {
	distDir         string
	storageDir      string
	controller      string
	secret          string
	proxyURL        string
	barkURL         string
	weeklyHeartbeat bool
	notify          bool
	syncError       string
	retryDelay      time.Duration
	activeYAML       string
	startupYAML      string
	headYAML         string
	ipIntelBaseURL   string
	skipPurityChecks bool
	readForwardFn    func() (string, error)
}

type exitIPChange struct {
	From string `json:"from"`
	To   string `json:"to"`
	At   string `json:"at"`
}

type exitIPIntel struct {
	ASN       string `json:"asn,omitempty"`
	ISP       string `json:"isp,omitempty"`
	Org       string `json:"org,omitempty"`
	Hosting   bool   `json:"hosting,omitempty"`
	Proxy     bool   `json:"proxy,omitempty"`
	CheckedAt string `json:"checked_at,omitempty"`
}

type exitIPGroupState struct {
	CurrentIP  string         `json:"current_ip"`
	CurrentLoc string         `json:"current_loc,omitempty"`
	UpdatedAt  string         `json:"updated_at,omitempty"`
	Intel      *exitIPIntel   `json:"intel,omitempty"`
	Changes    []exitIPChange `json:"changes,omitempty"`
}

type exitIPHistory struct {
	Groups map[string]*exitIPGroupState `json:"groups"`
}

type statusRuleEntry struct {
	Name          string   `json:"name"`
	Status        string   `json:"status"`
	FallbackIndex int      `json:"fallback_index"`
	Source        string   `json:"source"`
	Errors        []string `json:"errors"`
}

type statusSnapshot struct {
	BuiltAt      string            `json:"built_at"`
	Total        int               `json:"total"`
	OK           int               `json:"ok"`
	Fallback     int               `json:"fallback"`
	LKGPreserved int               `json:"lkg_preserved"`
	Failed       int               `json:"failed"`
	Rules        []statusRuleEntry `json:"rules"`
}

type subscriptionInfo struct {
	Upload   int64 `json:"Upload"`
	Download int64 `json:"Download"`
	Total    int64 `json:"Total"`
	Expire   int64 `json:"Expire"`
}

type pendingAlert struct {
	Title     string `json:"title"`
	Body      string `json:"body"`
	Level     string `json:"level"`
	CreatedAt string `json:"created_at"`
}

type checkReport struct {
	OK           bool              `json:"ok"`
	Level        string            `json:"level"` // PASS, WARN, FAIL
	CheckedAt    string            `json:"checked_at"`
	Fails        []string          `json:"fails"`
	Warns        []string          `json:"warns"`
	Summary      string            `json:"summary"`
	BuiltAt      string            `json:"built_at,omitempty"`
	RegionDelays map[string]int    `json:"region_delays,omitempty"`
	ExitLocs     map[string]string `json:"exit_locs,omitempty"`
	ExitIPs      map[string]string `json:"exit_ips,omitempty"`
	ExitChurn7d  map[string]int    `json:"exit_churn_7d,omitempty"`
	IPPurity     map[string]string `json:"ip_purity,omitempty"`
	RouteHits    map[string]string `json:"route_hits,omitempty"`
	USBQuick     string            `json:"usb_quick,omitempty"`
	QuicGuard    string            `json:"quic_guard,omitempty"`
	RemainGB     float64           `json:"remain_gb,omitempty"`
	ExpireDays   *int              `json:"expire_days,omitempty"`
	Notified     bool              `json:"notified"`
	NotifyError  string            `json:"notify_error,omitempty"`
	Heartbeat    bool              `json:"heartbeat,omitempty"`
	PendingSaved bool              `json:"pending_saved,omitempty"`
}

// normalizeBarkURL strips example path/query segments such as /title/body?group=...
// so JSON POST requests always hit <scheme>://<host>/<key>.
func normalizeBarkURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/" + parts[0]
}

// decodeBase64Flexible strips whitespace and decodes standard, URL-safe, or unpadded raw base64.
func decodeBase64Flexible(s string) (string, error) {
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, s)
	if cleaned == "" {
		return "", fmt.Errorf("empty base64 input")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(cleaned); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("invalid base64 input")
}

func makeHTTPClient(proxyURL string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	if proxyURL != "" {
		if pu, err := url.Parse(proxyURL); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func postBarkOnce(client *http.Client, endpoint string, payload []byte) error {
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// sendBark delivers a push via direct connection first, falling back to proxyURL if direct fails.
func sendBark(barkURL, title, body, level, proxyURL string) error {
	endpoint := normalizeBarkURL(barkURL)
	if endpoint == "" {
		return fmt.Errorf("invalid bark url")
	}
	if level == "" {
		level = "active"
	}
	payload, err := json.Marshal(map[string]string{
		"title": title,
		"body":  body,
		"group": "RuleHub",
		"level": level,
	})
	if err != nil {
		return err
	}
	directErr := postBarkOnce(makeHTTPClient("", 10*time.Second), endpoint, payload)
	if directErr == nil {
		return nil
	}
	if proxyURL != "" {
		if pxErr := postBarkOnce(makeHTTPClient(proxyURL, 12*time.Second), endpoint, payload); pxErr == nil {
			return nil
		} else {
			return fmt.Errorf("direct failed (%v); proxy failed (%v)", directErr, pxErr)
		}
	}
	return directErr
}

func pendingAlertPath(storageDir string) string {
	return filepath.Join(storageDir, "pending_alert.json")
}

func heartbeatDatePath(storageDir string) string {
	return filepath.Join(storageDir, "last_heartbeat_date")
}

func savePendingAlert(storageDir, title, body, level string, now time.Time) error {
	if storageDir == "" {
		return fmt.Errorf("empty storage dir")
	}
	pa := pendingAlert{
		Title:     title,
		Body:      body,
		Level:     level,
		CreatedAt: now.Format("2006-01-02 15:04:05"),
	}
	data, err := json.MarshalIndent(pa, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteBytes(pendingAlertPath(storageDir), append(data, '\n'))
}

func flushPendingAlert(storageDir, barkURL, proxyURL string) bool {
	if storageDir == "" || normalizeBarkURL(barkURL) == "" {
		return false
	}
	p := pendingAlertPath(storageDir)
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	var pa pendingAlert
	if err := json.Unmarshal(raw, &pa); err != nil || pa.Title == "" {
		_ = os.Remove(p)
		return false
	}
	body := fmt.Sprintf("[补发 原时间 %s]\n%s", pa.CreatedAt, pa.Body)
	if err := sendBark(barkURL, pa.Title, body, pa.Level, proxyURL); err != nil {
		return false
	}
	_ = os.Remove(p)
	return true
}

func startPendingAlertFlusher(ctx context.Context, envPath string) {
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				env := loadRuntimeEnv(envPath)
				storageDir := strings.TrimSpace(env["RH_STORAGE"])
				if storageDir == "" {
					storageDir = "/opt/rulehub"
				}
				if !fileExists(pendingAlertPath(storageDir)) {
					continue
				}
				barkURL := resolveBarkURL("", env)
				if barkURL == "" {
					continue
				}
				proxyURL := "http://127.0.0.1:23456"
				if flushPendingAlert(storageDir, barkURL, proxyURL) {
					log.Printf("bark-flusher: resent pending alert successfully")
				}
			}
		}
	}()
}

func checkStatusFile(distDir string, now time.Time) (builtAt string, fails []string, warns []string) {
	stPath := filepath.Join(distDir, "status.json")
	raw, err := os.ReadFile(stPath)
	if err != nil {
		return "", []string{"无法读取 status.json: " + err.Error()}, nil
	}
	var snap statusSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return "", []string{"status.json 解析失败: " + err.Error()}, nil
	}
	builtAt = snap.BuiltAt
	if snap.Failed > 0 {
		var bad []string
		for _, r := range snap.Rules {
			if r.Status != "OK" {
				bad = append(bad, r.Name)
			}
		}
		sort.Strings(bad)
		fails = append(fails, fmt.Sprintf("GitHub 规则构建失败 %d 项: %s", snap.Failed, strings.Join(bad, ", ")))
	}
	if snap.BuiltAt == "" {
		warns = append(warns, "status.json 缺少 built_at 时间戳")
	} else {
		bt, perr := time.Parse(time.RFC3339, snap.BuiltAt)
		if perr != nil {
			bt, perr = time.Parse(time.RFC3339Nano, snap.BuiltAt)
		}
		if perr != nil {
			warns = append(warns, fmt.Sprintf("status.json built_at 无法解析: %s", snap.BuiltAt))
		} else {
			ageH := now.Sub(bt).Hours()
			if ageH > barkMaxStaleHours {
				fails = append(fails, fmt.Sprintf("GitHub 规则超过 %.0f 小时未更新（当前 %.1fh，可能昨晚 CI 构建失败）", barkMaxStaleHours, ageH))
			}
		}
	}
	if snap.Fallback > 0 || snap.LKGPreserved > 0 {
		var fb, lkg []string
		for _, r := range snap.Rules {
			if r.FallbackIndex > 0 {
				fb = append(fb, r.Name)
			}
			if strings.Contains(strings.ToUpper(r.Status), "LKG") || strings.Contains(strings.ToUpper(r.Status), "PRESERVED") {
				lkg = append(lkg, r.Name)
			}
		}
		if snap.Fallback > 0 {
			warns = append(warns, fmt.Sprintf("上游主源失效已切备源 (%d): %s", snap.Fallback, strings.Join(fb, ", ")))
		}
		if snap.LKGPreserved > 0 {
			warns = append(warns, fmt.Sprintf("上游暴跌触发熔断保留旧版 (%d): %s", snap.LKGPreserved, strings.Join(lkg, ", ")))
		}
	}
	return builtAt, fails, warns
}

func checkSubscriptionInfo(info *subscriptionInfo, now time.Time) (remGB float64, expDays *int, warns []string) {
	if info == nil {
		return 0, nil, nil
	}
	if info.Total > 0 {
		rem := info.Total - info.Upload - info.Download
		if rem < 0 {
			rem = 0
		}
		remGB = float64(rem) / (1024 * 1024 * 1024)
		totalGB := float64(info.Total) / (1024 * 1024 * 1024)
		if remGB < barkLowRemainGB || (totalGB > 0 && remGB/totalGB < barkLowRemainPct) {
			warns = append(warns, fmt.Sprintf("机场剩余流量不足: %.1f / %.0f GB", remGB, totalGB))
		}
	}
	if info.Expire > 0 {
		d := int(time.Unix(info.Expire, 0).Sub(now).Hours() / 24)
		expDays = &d
		if d < barkLowExpireDays {
			warns = append(warns, fmt.Sprintf("机场订阅即将到期: 剩 %d 天", d))
		}
	}
	return remGB, expDays, warns
}

func parseTemplateGroupMembers(distDir string) (map[string][]string, error) {
	tplPath := filepath.Join(distDir, "mihomo", "router_template.yaml")
	raw, err := os.ReadFile(tplPath)
	if err != nil {
		return nil, err
	}
	_, sections := splitTopLevelSections(string(raw))
	var pgLines []string
	for _, sec := range sections {
		if sec.key == "proxy-groups" {
			pgLines = sec.lines
			break
		}
	}
	if len(pgLines) < 2 {
		return nil, fmt.Errorf("missing proxy-groups in template")
	}
	out := map[string][]string{}
	cur := ""
	inProxies := false
	for _, ln := range pgLines[1:] {
		if strings.HasPrefix(ln, "  - ") {
			inProxies = false
			rest := strings.TrimSpace(strings.TrimPrefix(ln, "  - "))
			if strings.HasPrefix(rest, "name:") {
				cur = unquoteYAMLSingle(strings.TrimPrefix(rest, "name:"))
			}
			continue
		}
		if inProxies {
			if strings.HasPrefix(ln, "      - ") {
				out[cur] = append(out[cur], unquoteYAMLSingle(strings.TrimPrefix(ln, "      - ")))
				continue
			}
			inProxies = false
		}
		if cur != "" && strings.HasPrefix(ln, "    proxies:") {
			rest := strings.TrimSpace(strings.TrimPrefix(ln, "    proxies:"))
			if rest == "" {
				inProxies = true
			} else if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
				inner := strings.TrimSpace(rest[1 : len(rest)-1])
				if inner != "" {
					for _, part := range strings.Split(inner, ",") {
						out[cur] = append(out[cur], unquoteYAMLSingle(part))
					}
				}
			}
		}
	}
	return out, nil
}

func strSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func retryOnce(delay time.Duration, fn func() error) error {
	err := fn()
	if err == nil {
		return nil
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	return fn()
}

func probeTraceLoc(client *http.Client, targetURL string) (string, string, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	loc, ip := "", ""
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(ln, "loc=") {
			loc = strings.TrimSpace(strings.TrimPrefix(ln, "loc="))
		} else if strings.HasPrefix(ln, "ip=") {
			ip = strings.TrimSpace(strings.TrimPrefix(ln, "ip="))
		}
	}
	if loc == "" {
		return "", "", fmt.Errorf("missing loc in trace response")
	}
	return loc, ip, nil
}

func isCloudflareWarpIP(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	_, warpNet, err := net.ParseCIDR("104.28.0.0/16")
	return err == nil && warpNet.Contains(parsed)
}

func exitIPHistoryPath(storageDir string) string {
	return filepath.Join(storageDir, "exit_ip_history.json")
}

func loadExitIPHistory(storageDir string) (*exitIPHistory, bool) {
	h := &exitIPHistory{Groups: map[string]*exitIPGroupState{}}
	if strings.TrimSpace(storageDir) == "" {
		return h, false
	}
	data, err := os.ReadFile(exitIPHistoryPath(storageDir))
	if err != nil {
		return h, false
	}
	var parsed exitIPHistory
	if err := json.Unmarshal(data, &parsed); err != nil {
		return h, true
	}
	if parsed.Groups == nil {
		parsed.Groups = map[string]*exitIPGroupState{}
	}
	return &parsed, true
}

func saveExitIPHistory(storageDir string, h *exitIPHistory) error {
	if strings.TrimSpace(storageDir) == "" || h == nil {
		return nil
	}
	if err := os.MkdirAll(storageDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteBytes(exitIPHistoryPath(storageDir), append(data, '\n'))
}

func recordExitIPObservation(h *exitIPHistory, group, ip, loc string, now time.Time) (changed bool, prevIP string, changes7d int, stateDirty bool) {
	if h.Groups == nil {
		h.Groups = map[string]*exitIPGroupState{}
	}
	st, ok := h.Groups[group]
	if !ok || st == nil {
		st = &exitIPGroupState{}
		h.Groups[group] = st
	}
	cutoff := now.Add(-exitIPHistoryWindow)
	if len(st.Changes) > 0 {
		kept := make([]exitIPChange, 0, len(st.Changes))
		for _, ch := range st.Changes {
			t, err := time.Parse(time.RFC3339, ch.At)
			if err != nil || !t.Before(cutoff) {
				kept = append(kept, ch)
			} else {
				stateDirty = true
			}
		}
		st.Changes = kept
	}
	if st.CurrentIP != "" && ip != "" && st.CurrentIP != ip {
		prevIP = st.CurrentIP
		st.Changes = append(st.Changes, exitIPChange{
			From: prevIP,
			To:   ip,
			At:   now.Format(time.RFC3339),
		})
		if len(st.Changes) > exitIPHistoryMaxChanges {
			st.Changes = st.Changes[len(st.Changes)-exitIPHistoryMaxChanges:]
		}
		st.CurrentIP = ip
		st.CurrentLoc = loc
		st.UpdatedAt = now.Format(time.RFC3339)
		changed = true
		stateDirty = true
	} else {
		if st.CurrentIP == "" && ip != "" {
			st.CurrentIP = ip
			st.UpdatedAt = now.Format(time.RFC3339)
			stateDirty = true
		}
		if loc != "" && st.CurrentLoc != loc {
			st.CurrentLoc = loc
			st.UpdatedAt = now.Format(time.RFC3339)
			stateDirty = true
		}
	}
	changes7d = len(st.Changes)
	return changed, prevIP, changes7d, stateDirty
}

func shouldRefreshIPIntel(st *exitIPGroupState, changed bool, now time.Time) bool {
	if st == nil {
		return false
	}
	if changed || st.Intel == nil || strings.TrimSpace(st.Intel.CheckedAt) == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, st.Intel.CheckedAt)
	if err != nil {
		return true
	}
	return now.Sub(t) > exitIPIntelTTL
}

func probeIPIntel(client *http.Client, baseURL, ip string, now time.Time) (*exitIPIntel, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = defaultIPIntelBaseURL
	}
	target := fmt.Sprintf("%s/json/%s?fields=status,countryCode,isp,org,as,hosting,proxy,query", base, url.PathEscape(ip))
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "curl/8.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ip-api HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Status  string `json:"status"`
		ISP     string `json:"isp"`
		Org     string `json:"org"`
		AS      string `json:"as"`
		Hosting bool   `json:"hosting"`
		Proxy   bool   `json:"proxy"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Status != "success" {
		return nil, fmt.Errorf("ip-api status=%q", payload.Status)
	}
	return &exitIPIntel{
		ASN:       strings.TrimSpace(payload.AS),
		ISP:       strings.TrimSpace(payload.ISP),
		Org:       strings.TrimSpace(payload.Org),
		Hosting:   payload.Hosting,
		Proxy:     payload.Proxy,
		CheckedAt: now.Format(time.RFC3339),
	}, nil
}

func evaluatePurityResponse(kind string, status int, cfMitigated, finalURL, bodySnippet string) (string, string) {
	if strings.Contains(strings.ToLower(cfMitigated), "challenge") {
		return fmt.Sprintf("WARN: cf-challenge (HTTP %d)", status), fmt.Sprintf("触发 Cloudflare 人机盾 (HTTP %d)", status)
	}
	lowerBody := strings.ToLower(bodySnippet)
	lowerURL := strings.ToLower(finalURL)
	switch kind {
	case "openai":
		if status == http.StatusUnauthorized || (status >= 200 && status < 300) {
			return fmt.Sprintf("OK (%d)", status), ""
		}
		if status == http.StatusForbidden || status == http.StatusTooManyRequests || strings.Contains(lowerBody, "unsupported_country_region_territory") {
			return fmt.Sprintf("WARN: HTTP %d", status), fmt.Sprintf("OpenAI 返回风控/地区受限 (HTTP %d)", status)
		}
		return fmt.Sprintf("HTTP %d", status), ""
	case "anthropic":
		if status == http.StatusMethodNotAllowed || status == http.StatusBadRequest || status == http.StatusUnauthorized || (status >= 200 && status < 300) {
			return fmt.Sprintf("OK (%d)", status), ""
		}
		if status == http.StatusForbidden || status == http.StatusTooManyRequests {
			return fmt.Sprintf("WARN: HTTP %d", status), fmt.Sprintf("Anthropic 返回风控拦截 (HTTP %d)", status)
		}
		return fmt.Sprintf("HTTP %d", status), ""
	case "okx":
		if status >= 200 && status < 300 {
			return fmt.Sprintf("OK (%d)", status), ""
		}
		if status == http.StatusForbidden || status == http.StatusTooManyRequests {
			return fmt.Sprintf("WARN: HTTP %d", status), fmt.Sprintf("OKX 返回风控拦截 (HTTP %d)", status)
		}
		return fmt.Sprintf("HTTP %d", status), ""
	case "google":
		if status == http.StatusTooManyRequests || strings.Contains(lowerURL, "/sorry/") {
			return "WARN: google-sorry/429", "触发 Google 人机验证 (/sorry/ 或 429)"
		}
		if status == http.StatusForbidden {
			return fmt.Sprintf("WARN: HTTP %d", status), fmt.Sprintf("Google 返回拦截 (HTTP %d)", status)
		}
		if status >= 200 && status < 400 {
			return fmt.Sprintf("OK (%d)", status), ""
		}
		return fmt.Sprintf("HTTP %d", status), ""
	default:
		return fmt.Sprintf("HTTP %d", status), ""
	}
}

func probeEndpointPurity(client *http.Client, kind, targetURL string) (string, string, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if loc := resp.Header.Get("Location"); loc != "" && !strings.Contains(strings.ToLower(finalURL), "/sorry/") {
		finalURL = loc
	}
	stTxt, warnReason := evaluatePurityResponse(kind, resp.StatusCode, resp.Header.Get("cf-mitigated"), finalURL, string(body))
	return stTxt, warnReason, nil
}

func randomUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		ts := uint64(time.Now().UnixNano())
		for i := 0; i < 8; i++ {
			b[i] = byte(ts >> (8 * i))
			b[i+8] = byte((ts ^ 0x9e3779b97f4a7c15) >> (8 * i))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func evaluateChatGPTPoW(status int, cfMitigated string, required bool, difficulty string) (string, string) {
	if strings.Contains(strings.ToLower(cfMitigated), "challenge") {
		return fmt.Sprintf("WARN: cf-challenge (HTTP %d)", status), fmt.Sprintf("ChatGPT 触发 Cloudflare 人机盾 (HTTP %d)", status)
	}
	if status == http.StatusForbidden || status == http.StatusTooManyRequests {
		return fmt.Sprintf("WARN: HTTP %d", status), fmt.Sprintf("ChatGPT 返回风控拦截 (HTTP %d)", status)
	}
	if status < 200 || status >= 300 {
		return fmt.Sprintf("HTTP %d", status), ""
	}
	if !required {
		return "OK (pow=none)", ""
	}
	raw := strings.ToLower(strings.TrimSpace(difficulty))
	if !isLowerHex(raw) {
		return "HTTP 200 (pow=unknown)", ""
	}
	trimmed := strings.TrimLeft(raw, "0")
	if len(trimmed) >= 5 {
		return fmt.Sprintf("OK (pow=%s)", raw), ""
	}
	if len(trimmed) == 4 {
		return fmt.Sprintf("WARN: pow=%s (中风控)", raw), fmt.Sprintf("ChatGPT PoW 难度偏高/疑似轻度降智 (difficulty=%s)", raw)
	}
	return fmt.Sprintf("WARN: pow=%s (疑似降智)", raw), fmt.Sprintf("ChatGPT 出口 IP 疑似被降智/高风控 (difficulty=%s)", raw)
}

func probeChatGPTPoW(client *http.Client, targetURL string) (string, string, error) {
	u := strings.TrimSpace(targetURL)
	if u == "" {
		u = defaultChatGPTPoWURL
	}
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader([]byte("{}")))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://chatgpt.com")
	req.Header.Set("Referer", "https://chatgpt.com/")
	req.Header.Set("oai-device-id", randomUUIDv4())
	req.Header.Set("oai-language", "en-US")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	cfMit := resp.Header.Get("cf-mitigated")
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		stTxt, warnReason := evaluateChatGPTPoW(resp.StatusCode, cfMit, false, "")
		return stTxt, warnReason, nil
	}
	var payload struct {
		ProofOfWork struct {
			Required   bool   `json:"required"`
			Difficulty string `json:"difficulty"`
		} `json:"proofofwork"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "HTTP 200 (parse-err)", "", nil
	}
	stTxt, warnReason := evaluateChatGPTPoW(resp.StatusCode, cfMit, payload.ProofOfWork.Required, payload.ProofOfWork.Difficulty)
	return stTxt, warnReason, nil
}

func validateRouteHit(group, wantRegion, rule, payload string, chains []string) error {
	if strings.EqualFold(rule, "Match") {
		return fmt.Errorf("落入 Final/Match (rule=%s)", rule)
	}
	hasGroup := false
	hasRegion := false
	for _, c := range chains {
		if c == "Final" {
			return fmt.Errorf("落入 Final/Match (chains=%v)", chains)
		}
		if c == group {
			hasGroup = true
		}
		if len(wantRegion) == 2 && c == wantRegion {
			hasRegion = true
		}
	}
	if !hasGroup {
		return fmt.Errorf("未命中策略组 %s (rule=%s/%s chains=%v)", group, rule, payload, chains)
	}
	if len(wantRegion) == 2 && !hasRegion {
		return fmt.Errorf("未走预期地区 %s (rule=%s/%s chains=%v)", wantRegion, rule, payload, chains)
	}
	return nil
}

func probeMihomoRouteHit(proxyURL string, mc *controllerClient, host string) (string, string, []string, error) {
	return probeMihomoRouteHitWithTLS(proxyURL, mc, host, nil)
}

func probeMihomoRouteHitWithTLS(proxyURL string, mc *controllerClient, host string, tlsCfg *tls.Config) (string, string, []string, error) {
	pu, err := url.Parse(proxyURL)
	if err != nil || pu.Host == "" {
		return "", "", nil, fmt.Errorf("invalid proxy url: %s", proxyURL)
	}
	rawConn, err := net.DialTimeout("tcp", pu.Host, 8*time.Second)
	if err != nil {
		return "", "", nil, err
	}
	_ = rawConn.SetDeadline(time.Now().Add(8 * time.Second))
	reqStr := fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
	if _, err := io.WriteString(rawConn, reqStr); err != nil {
		_ = rawConn.Close()
		return "", "", nil, err
	}
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = rawConn.Close()
		return "", "", nil, err
	}
	if !strings.Contains(statusLine, " 200 ") {
		_ = rawConn.Close()
		return "", "", nil, fmt.Errorf("CONNECT failed: %s", strings.TrimSpace(statusLine))
	}
	for {
		ln, err := br.ReadString('\n')
		if err != nil {
			_ = rawConn.Close()
			return "", "", nil, err
		}
		if ln == "\r\n" || ln == "\n" {
			break
		}
	}
	cfg := &tls.Config{ServerName: host}
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
		cfg.ServerName = host
	}
	tlsConn := tls.Client(rawConn, cfg)
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		return "", "", nil, err
	}
	var connsWrap struct {
		Connections []struct {
			Metadata struct {
				Host string `json:"host"`
			} `json:"metadata"`
			Rule        string   `json:"rule"`
			RulePayload string   `json:"rulePayload"`
			Chains      []string `json:"chains"`
		} `json:"connections"`
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := mc.requestJSON("GET", "/connections", nil, &connsWrap); err == nil {
			for _, c := range connsWrap.Connections {
				if strings.EqualFold(c.Metadata.Host, host) {
					return c.Rule, c.RulePayload, c.Chains, nil
				}
			}
		}
		if attempt < 2 {
			time.Sleep(80 * time.Millisecond)
		}
	}
	return "", "", nil, fmt.Errorf("connection for %s not found in /connections", host)
}

func probeHTTPStatus(client *http.Client, targetURL string, allowRedirect bool) (int, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, nil
	}
	if allowRedirect && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
}

func probeGroupNodeDelay(client *controllerClient, group, node string) (int, error) {
	path := "/group/" + url.PathEscape(group) + "/delay?url=" + url.QueryEscape("https://www.gstatic.com/generate_204") + "&timeout=5000"
	var delays map[string]int
	if _, err := client.requestJSON(http.MethodGet, path, nil, &delays); err != nil {
		return 0, err
	}
	d, ok := delays[node]
	if !ok || d <= 0 {
		return 0, fmt.Errorf("node %q missing or delay=%d in group %s", node, d, group)
	}
	return d, nil
}

func checkDiskYAMLHealth(activeYAML, startupYAML, headYAML string) (fails []string, warns []string) {
	if activeYAML != "" && isRegularNonSymlink(activeYAML) {
		if aBytes, err := os.ReadFile(activeYAML); err == nil {
			if dups := checkDuplicateTopLevelKeys(string(aBytes)); len(dups) > 0 {
				fails = append(fails, "磁盘 active YAML 存在重复顶层键: "+strings.Join(dups, ", "))
			}
		}
	}
	if startupYAML != "" && isRegularNonSymlink(startupYAML) {
		stBytes, err := os.ReadFile(startupYAML)
		if err == nil {
			stText := string(stBytes)
			if dups := checkDuplicateTopLevelKeys(stText); len(dups) > 0 {
				fails = append(fails, "磁盘 yaml_bak 存在重复顶层键: "+strings.Join(dups, ", "))
			}
			hPath := headYAML
			if hPath == "" {
				hPath = resolveMagicCatlingHeadYAML(startupYAML)
			}
			if hPath != "" && isRegularNonSymlink(hPath) {
				if hb, herr := os.ReadFile(hPath); herr == nil {
					if overlaps := findTopLevelKeyOverlaps(stText, string(hb)); len(overlaps) > 0 {
						fails = append(fails, "yaml_bak 与 Magic Catling head.yaml 存在顶层键冲突（重启将导致 Mihomo 崩溃）: "+strings.Join(overlaps, ", "))
					}
				}
			} else {
				_, stSecs := splitTopLevelSections(stText)
				for _, sec := range stSecs {
					if sec.key == "profile" {
						warns = append(warns, "yaml_bak 包含顶层 profile: 段，若 Magic Catling head.yaml 同时定义 profile: 可能导致重启失败")
						break
					}
				}
			}
		}
	}
	return fails, warns
}

func defaultReadForwardRules() (string, error) {
	if runtime.GOOS != "linux" {
		return "", os.ErrNotExist
	}
	ipt, err := exec.LookPath("iptables")
	if err != nil {
		return "", err
	}
	out, err := exec.Command(ipt, "-S", "FORWARD").Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func evaluateQuicGuard(mcfg map[string]any, forwardRules string, readErr error) (string, string) {
	if mcfg != nil {
		switch v := mcfg["tproxy-port"].(type) {
		case float64:
			if v > 0 {
				return "SKIP (udp_proxied)", ""
			}
		case int:
			if v > 0 {
				return "SKIP (udp_proxied)", ""
			}
		}
		if tun, ok := mcfg["tun"].(map[string]any); ok {
			if en, ok := tun["enable"].(bool); ok && en {
				return "SKIP (udp_proxied)", ""
			}
		}
	}
	if readErr != nil {
		return "SKIP (no_iptables)", ""
	}
	guardIdx, estIdx := -1, -1
	ruleIdx := 0
	for _, ln := range strings.Split(forwardRules, "\n") {
		if !strings.HasPrefix(ln, "-A FORWARD ") {
			continue
		}
		if guardIdx < 0 && strings.Contains(ln, "rulehub_quic_guard") {
			guardIdx = ruleIdx
		}
		if estIdx < 0 && strings.Contains(ln, "RELATED,ESTABLISHED") {
			estIdx = ruleIdx
		}
		ruleIdx++
	}
	if guardIdx < 0 {
		return "MISSING", "Redir TCP 模式下未检测到海外 UDP 443 (QUIC) 阻断规则 (rulehub_quic_guard)，OpenAI/iOS 客户端可能绕过代理直连"
	}
	if estIdx >= 0 && guardIdx > estIdx {
		return "MISORDERED", "海外 UDP 443 (QUIC) 阻断规则 (rulehub_quic_guard) 排在 RELATED,ESTABLISHED 之后，已建立的 UDP 流可能绕过代理"
	}
	return "OK", ""
}

func runHealthCheck(cfg checkConfig) checkReport {
	now := time.Now().In(resolveLocalLocation("/etc/TZ"))
	rep := checkReport{
		CheckedAt:    now.Format("2006-01-02 15:04:05"),
		RegionDelays: map[string]int{},
		ExitLocs:     map[string]string{},
		ExitIPs:      map[string]string{},
		ExitChurn7d:  map[string]int{},
		IPPurity:     map[string]string{},
		RouteHits:    map[string]string{},
	}
	var fails, warns []string
	totalRouteChecks := 0

	// 1. Sync error passed from rulehub_sync.sh
	if strings.TrimSpace(cfg.syncError) != "" {
		fails = append(fails, "规则同步失败: "+strings.TrimSpace(cfg.syncError))
	}

	// 2. GitHub dist/status.json health & staleness (> 28h)
	builtAt, stFails, stWarns := checkStatusFile(cfg.distDir, now)
	rep.BuiltAt = builtAt
	fails = append(fails, stFails...)
	warns = append(warns, stWarns...)

	// 2b. Disk reboot safety (duplicate top-level keys & yaml_bak vs head.yaml collision)
	diskFails, diskWarns := checkDiskYAMLHealth(cfg.activeYAML, cfg.startupYAML, cfg.headYAML)
	fails = append(fails, diskFails...)
	warns = append(warns, diskWarns...)

	// 3. Mihomo API inspection
	client := newControllerClient(cfg.controller, cfg.secret)
	var ver struct {
		Version string `json:"version"`
	}
	var mcfg map[string]any
	var pxWrap struct {
		Proxies map[string]proxyInfo `json:"proxies"`
	}
	var rpWrap struct {
		Providers map[string]ruleProviderInfo `json:"providers"`
	}
	var rlWrap struct {
		Rules []any `json:"rules"`
	}
	var ppWrap struct {
		Providers map[string]struct {
			Proxies []struct {
				Name string `json:"name"`
			} `json:"proxies"`
			SubscriptionInfo *subscriptionInfo `json:"subscriptionInfo"`
		} `json:"providers"`
	}

	mcOK := true
	if _, err := client.requestJSON("GET", "/version", nil, &ver); err != nil {
		fails = append(fails, "Mihomo 控制接口不可达: "+err.Error())
		mcOK = false
	} else if _, err := client.requestJSON("GET", "/configs", nil, &mcfg); err != nil {
		fails = append(fails, "读取 Mihomo /configs 失败: "+err.Error())
		mcOK = false
	} else {
		if mode, _ := mcfg["mode"].(string); mode != "rule" {
			fails = append(fails, fmt.Sprintf("Mihomo 运行模式异常: %q (应为 rule)", mode))
		}
		if _, err := client.requestJSON("GET", "/proxies", nil, &pxWrap); err != nil {
			fails = append(fails, "读取 /proxies 失败: "+err.Error())
			mcOK = false
		}
		if _, err := client.requestJSON("GET", "/providers/rules", nil, &rpWrap); err != nil {
			fails = append(fails, "读取 /providers/rules 失败: "+err.Error())
			mcOK = false
		}
		if _, err := client.requestJSON("GET", "/rules", nil, &rlWrap); err != nil {
			fails = append(fails, "读取 /rules 失败: "+err.Error())
			mcOK = false
		}
		_, _ = client.requestJSON("GET", "/providers/proxies", nil, &ppWrap)
	}

	// 4. Layout, providers, rule count, proxy groups, airport subscription
	if mcOK {
		expectedProviders := expectedTemplateProviders(cfg.distDir)
		expectedGroups := expectedTemplateGroups(cfg.distDir)
		layout := detectLayout(rpWrap.Providers, expectedProviders, pxWrap.Proxies, expectedGroups)
		if layout == "RULEHUB_OUTDATED" {
			warns = append(warns, "检测到模板新增规则集或策略组，请到维护中心执行 Plan A 迁移")
		} else if layout != "RULEHUB_FILE" {
			fails = append(fails, "Mihomo 布局异常: "+layout)
		}

		if len(expectedProviders) > 0 && len(rpWrap.Providers) != len(expectedProviders) {
			fails = append(fails, fmt.Sprintf("rule-providers 数量异常: %d/%d", len(rpWrap.Providers), len(expectedProviders)))
		}
		var nonFile, zeroRP []string
		for nm, info := range rpWrap.Providers {
			if info.VehicleType != "File" || info.Format != "TextRule" {
				nonFile = append(nonFile, nm)
			}
			if !strings.HasPrefix(nm, "Local_") && info.RuleCount <= 0 {
				zeroRP = append(zeroRP, nm)
			}
		}
		sort.Strings(nonFile)
		sort.Strings(zeroRP)
		if len(nonFile) > 0 {
			fails = append(fails, "存在非 File 规则源: "+strings.Join(nonFile, ", "))
		}
		if len(zeroRP) > 0 {
			fails = append(fails, "存在 0 行空规则集: "+strings.Join(zeroRP, ", "))
		}

		if ruleLines, _, _, err := parseTemplateRulesAndProviders(cfg.distDir); err == nil {
			if len(rlWrap.Rules) != len(ruleLines)+1 { // template rules + MATCH,Final
				if len(rlWrap.Rules) != len(ruleLines) {
					fails = append(fails, fmt.Sprintf("主规则数与模板不符: 运行=%d 模板=%d", len(rlWrap.Rules), len(ruleLines)))
				}
			}
		}

		if expMembers, err := parseTemplateGroupMembers(cfg.distDir); err == nil {
			var missingG, diffG []string
			for gid, want := range expMembers {
				live, ok := pxWrap.Proxies[gid]
				if !ok {
					missingG = append(missingG, gid)
				} else if !strSlicesEqual(live.All, want) {
					diffG = append(diffG, gid)
				}
			}
			sort.Strings(missingG)
			sort.Strings(diffG)
			if len(missingG) > 0 {
				fails = append(fails, "缺失策略组: "+strings.Join(missingG, ", "))
			}
			if len(diffG) > 0 {
				fails = append(fails, "策略组可选项与模板不一致: "+strings.Join(diffG, ", "))
			}
		}

		if px, ok := pxWrap.Proxies["Proxies"]; ok {
			if len(px.All) < minHealthyNodes {
				fails = append(fails, fmt.Sprintf("Proxies 可用节点过少: %d", len(px.All)))
			}
			var dirty []string
			for _, n := range px.All {
				if dirtyNodeRE.MatchString(n) {
					dirty = append(dirty, n)
				}
			}
			if len(dirty) > 0 {
				fails = append(fails, fmt.Sprintf("Proxies 混入脏节点 (%d): %s", len(dirty), dirty[0]))
			}
		}

		if fullProv, ok := ppWrap.Providers["Full"]; ok {
			remGB, expDays, subWarns := checkSubscriptionInfo(fullProv.SubscriptionInfo, now)
			rep.RemainGB = remGB
			rep.ExpireDays = expDays
			warns = append(warns, subWarns...)
		}

		// 6. 6 region nodes delay liveness (retry once after delay)
		liveSel := selectorMap(pxWrap.Proxies)
		var deadRegions []string
		for _, rg := range regionList {
			node := liveSel[rg]
			if node == "" {
				deadRegions = append(deadRegions, rg+"(未选)")
				continue
			}
			var delay int
			err := retryOnce(cfg.retryDelay, func() error {
				d, e := probeGroupNodeDelay(client, rg, node)
				if e != nil {
					return e
				}
				delay = d
				return nil
			})
			if err != nil {
				deadRegions = append(deadRegions, rg)
			} else {
				rep.RegionDelays[rg] = delay
			}
		}
		if len(deadRegions) > 0 {
			fails = append(fails, "主力地区节点超时: "+strings.Join(deadRegions, ", "))
		}

		// Exit-country loc checks & connectivity via router proxy
		if cfg.proxyURL != "" {
			pxClient := makeHTTPClient(cfg.proxyURL, 10*time.Second)
			traceChecks := []struct {
				group      string
				url        string
				trackChurn bool
			}{
				{"X", "https://grok.com/cdn-cgi/trace", true},
				{"OpenAI", "https://chatgpt.com/cdn-cgi/trace", true},
				{"OKX", "https://www.okx.com/cdn-cgi/trace", true},
				{"Anthropic", "https://claude.ai/cdn-cgi/trace", true},
				{"Perplexity", "https://www.perplexity.ai/cdn-cgi/trace", false},
			}
			hist, histExisted := loadExitIPHistory(cfg.storageDir)
			histDirty := false
			intelBase := strings.TrimRight(strings.TrimSpace(cfg.ipIntelBaseURL), "/")
			if intelBase == "" {
				intelBase = defaultIPIntelBaseURL
			}
			intelCache := map[string]*exitIPIntel{}
			intelFailed := map[string]bool{}
			for _, tc := range traceChecks {
				want := liveSel[tc.group]
				if len(want) != 2 {
					continue
				}
				var gotLoc, gotIP string
				err := retryOnce(cfg.retryDelay, func() error {
					l, ip, e := probeTraceLoc(pxClient, tc.url)
					if e != nil {
						return e
					}
					gotLoc, gotIP = l, ip
					return nil
				})
				if err != nil {
					warns = append(warns, fmt.Sprintf("%s 出口校验超时: %v", tc.group, err))
					continue
				}
				rep.ExitLocs[tc.group] = gotLoc
				if !strings.EqualFold(gotLoc, want) {
					fails = append(fails, fmt.Sprintf("%s 出口国家漂移! 预期=%s 实测=%s (IP=%s)", tc.group, want, gotLoc, gotIP))
				}
				if !tc.trackChurn || isCloudflareWarpIP(gotIP) {
					if _, exists := hist.Groups[tc.group]; exists {
						delete(hist.Groups, tc.group)
						histDirty = true
					}
					if gotIP != "" {
						if isCloudflareWarpIP(gotIP) {
							rep.ExitIPs[tc.group] = gotIP + " (WARP)"
						} else {
							rep.ExitIPs[tc.group] = gotIP
						}
					}
					continue
				}
				changed, _, ch7d, sd := recordExitIPObservation(hist, tc.group, gotIP, gotLoc, now)
				if sd {
					histDirty = true
				}
				rep.ExitChurn7d[tc.group] = ch7d
				if ch7d >= exitIPChurnWarnThreshold {
					warns = append(warns, fmt.Sprintf("%s 出口 IP 近 7 天高频变动 (%d次, 当前=%s)", tc.group, ch7d, gotIP))
				}
				st := hist.Groups[tc.group]
				if gotIP != "" && st != nil && shouldRefreshIPIntel(st, changed, now) {
					if intel, ok := intelCache[gotIP]; ok {
						st.Intel = intel
						histDirty = true
					} else if !intelFailed[gotIP] {
						if intel, ierr := probeIPIntel(pxClient, intelBase, gotIP, now); ierr == nil && intel != nil {
							intelCache[gotIP] = intel
							st.Intel = intel
							histDirty = true
						} else {
							intelFailed[gotIP] = true
						}
					}
				}
				if gotIP != "" {
					if st != nil && st.Intel != nil && st.Intel.ASN != "" {
						rep.ExitIPs[tc.group] = fmt.Sprintf("%s (%s)", gotIP, st.Intel.ASN)
					} else {
						rep.ExitIPs[tc.group] = gotIP
					}
				}
			}
			if cfg.storageDir != "" && len(hist.Groups) > 0 && (histDirty || !histExisted) {
				_ = saveExitIPHistory(cfg.storageDir, hist)
			}

			if !cfg.skipPurityChecks {
				purityClient := makeHTTPClient(cfg.proxyURL, 8*time.Second)
				purityChecks := []struct {
					group string
					kind  string
					url   string
				}{
					{"OpenAI", "openai", "https://api.openai.com/v1/models"},
					{"Anthropic", "anthropic", "https://api.anthropic.com/v1/messages"},
					{"OKX", "okx", "https://www.okx.com/api/v5/public/time"},
					{"Google", "google", "https://www.google.com/search?q=test"},
				}
				for _, pc := range purityChecks {
					if pc.group != "Google" && len(liveSel[pc.group]) != 2 {
						continue
					}
					stTxt, warnReason, err := probeEndpointPurity(purityClient, pc.kind, pc.url)
					if err != nil {
						rep.IPPurity[pc.group] = "TIMEOUT"
						continue
					}
					rep.IPPurity[pc.group] = stTxt
					if warnReason != "" {
						warns = append(warns, fmt.Sprintf("%s 出口 IP 疑似风控异常: %s", pc.group, warnReason))
					}
				}
				if len(liveSel["OpenAI"]) == 2 {
					stTxt, warnReason, err := probeChatGPTPoW(purityClient, "")
					if err != nil {
						rep.IPPurity["ChatGPT-PoW"] = "TIMEOUT"
					} else {
						rep.IPPurity["ChatGPT-PoW"] = stTxt
						if warnReason != "" {
							warns = append(warns, warnReason)
						}
					}
				}
			}

			routeChecks := []struct {
				group string
				host  string
			}{
				{"OpenAI", "chatgpt.com"},
				{"X", "x.com"},
				{"Meta", "www.instagram.com"},
				{"Google", "www.google.com"},
				{"Anthropic", "claude.ai"},
				{"OKX", "www.okx.com"},
				{"RedotPay", "www.redotpay.com"},
			}
			totalRouteChecks = len(routeChecks)
			for _, rc := range routeChecks {
				want := liveSel[rc.group]
				var rRule, rPayload string
				var rChains []string
				err := retryOnce(cfg.retryDelay, func() error {
					ru, pl, ch, e := probeMihomoRouteHit(cfg.proxyURL, client, rc.host)
					if e != nil {
						return e
					}
					rRule, rPayload, rChains = ru, pl, ch
					return nil
				})
				if err != nil {
					warns = append(warns, fmt.Sprintf("%s 分流命中探测超时 (%s): %v", rc.group, rc.host, err))
					continue
				}
				if verr := validateRouteHit(rc.group, want, rRule, rPayload, rChains); verr != nil {
					fails = append(fails, fmt.Sprintf("%s 分流异常 (%s): %v", rc.group, rc.host, verr))
				} else {
					rep.RouteHits[rc.group] = fmt.Sprintf("%s/%s -> %s", rRule, rPayload, want)
				}
			}

			if err := retryOnce(cfg.retryDelay, func() error {
				_, e := probeHTTPStatus(pxClient, "https://www.gstatic.com/generate_204", false)
				return e
			}); err != nil {
				fails = append(fails, "代理联网失败 (gstatic 204): "+err.Error())
			}
			if err := retryOnce(cfg.retryDelay, func() error {
				_, e := probeHTTPStatus(pxClient, "https://www.baidu.com", true)
				return e
			}); err != nil {
				fails = append(fails, "直连联网失败 (baidu.com): "+err.Error())
			}
		}
	}

	if uFails, uWarns, uSum := runUSBQuickCheck("/proc/mounts", "/tmp/syslog.log"); uSum != "SKIP" && uSum != "NO_USB" {
		rep.USBQuick = uSum
		fails = append(fails, uFails...)
		warns = append(warns, uWarns...)
	}

	if mcOK {
		readFn := cfg.readForwardFn
		if readFn == nil {
			readFn = defaultReadForwardRules
		}
		fwdRules, fwdErr := readFn()
		qSt, qWarn := evaluateQuicGuard(mcfg, fwdRules, fwdErr)
		if qSt != "" {
			rep.QuicGuard = qSt
		}
		if qWarn != "" {
			warns = append(warns, qWarn)
		}
	}

	rep.Fails = fails
	rep.Warns = warns
	if len(fails) > 0 {
		rep.Level = "FAIL"
		rep.OK = false
	} else if len(warns) > 0 {
		rep.Level = "WARN"
		rep.OK = true
	} else {
		rep.Level = "PASS"
		rep.OK = true
	}
	rep.Summary = fmt.Sprintf("%s (严重=%d, 预警=%d)", rep.Level, len(fails), len(warns))

	// 7. Bark notification & Sunday silent weekly heartbeat
	if cfg.notify && normalizeBarkURL(cfg.barkURL) != "" {
		_ = flushPendingAlert(cfg.storageDir, cfg.barkURL, cfg.proxyURL)
		if len(fails) > 0 || len(warns) > 0 {
			var lines []string
			for _, f := range fails {
				lines = append(lines, "🔴 "+f)
			}
			for _, w := range warns {
				lines = append(lines, "🟡 "+w)
			}
			title := fmt.Sprintf("🚨 RuleHub 异常 (%d严重/%d预警)", len(fails), len(warns))
			level := "timeSensitive"
			if len(fails) == 0 {
				title = fmt.Sprintf("⚠️ RuleHub 预警 (%d项)", len(warns))
				level = "passive"
			}
			body := strings.Join(lines, "\n")
			if err := sendBark(cfg.barkURL, title, body, level, cfg.proxyURL); err != nil {
				rep.NotifyError = err.Error()
				if serr := savePendingAlert(cfg.storageDir, title, body, level, now); serr == nil {
					rep.PendingSaved = true
				}
			} else {
				rep.Notified = true
			}
		} else if cfg.weeklyHeartbeat && now.Weekday() == time.Sunday {
			today := now.Format("2006-01-02")
			hbPath := heartbeatDatePath(cfg.storageDir)
			lastHB, _ := os.ReadFile(hbPath)
			if strings.TrimSpace(string(lastHB)) != today {
				subInfo := ""
				if rep.RemainGB > 0 {
					subInfo += fmt.Sprintf("\n机场剩余: %.1f GB", rep.RemainGB)
				}
				if rep.ExpireDays != nil {
					subInfo += fmt.Sprintf(" / 到期剩 %d 天", *rep.ExpireDays)
				}
				locInfo := ""
				if len(rep.ExitLocs) > 0 {
					var lp []string
					for _, k := range []string{"X", "OpenAI", "OKX", "Anthropic", "Perplexity"} {
						if v := rep.ExitLocs[k]; v != "" {
							lp = append(lp, k+"="+v)
						}
					}
					if len(lp) > 0 {
						locInfo = "\n出口校验: " + strings.Join(lp, ", ")
					}
				}
				routeInfo := ""
				if len(rep.RouteHits) > 0 {
					if totalRouteChecks > 0 {
						routeInfo = fmt.Sprintf("\n分流命中: %d/%d 正常", len(rep.RouteHits), totalRouteChecks)
					} else {
						routeInfo = fmt.Sprintf("\n分流命中: %d 项正常", len(rep.RouteHits))
					}
				}
				churnInfo := ""
				if len(rep.ExitChurn7d) > 0 {
					var cp []string
					for _, k := range []string{"X", "OpenAI", "OKX", "Anthropic"} {
						if v, ok := rep.ExitChurn7d[k]; ok {
							cp = append(cp, fmt.Sprintf("%s=%d", k, v))
						}
					}
					if len(cp) > 0 {
						churnInfo = "\nIP 7天变动: " + strings.Join(cp, ", ")
					}
				}
				purityInfo := ""
				if len(rep.IPPurity) > 0 {
					okCnt := 0
					for _, v := range rep.IPPurity {
						if strings.HasPrefix(v, "OK") {
							okCnt++
						}
					}
					purityInfo = fmt.Sprintf("\nIP 纯净度: %d/%d OK", okCnt, len(rep.IPPurity))
				}
				hbBody := fmt.Sprintf("本周同步与分流体检全正常 ✅\n规则源与策略组校验通过%s%s%s%s%s", locInfo, routeInfo, churnInfo, purityInfo, subInfo)
				if err := sendBark(cfg.barkURL, "✅ RuleHub 周报：一切正常", hbBody, "passive", cfg.proxyURL); err != nil {
					rep.NotifyError = err.Error()
				} else {
					rep.Notified = true
					rep.Heartbeat = true
					_ = atomicWriteBytes(hbPath, []byte(today+"\n"))
				}
			}
		}
	}
	return rep
}

func runCheckCLI(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	distDir := fs.String("dist", "", "RuleHub dist directory")
	storageDir := fs.String("storage", "", "RuleHub storage directory")
	controller := fs.String("controller", "", "Mihomo controller base URL")
	secret := fs.String("secret", "", "Mihomo controller secret")
	proxyURL := fs.String("proxy", "", "Mihomo HTTP proxy URL (e.g. http://127.0.0.1:23456)")
	barkURL := fs.String("bark", "", "Optional Bark URL override")
	weekly := fs.Bool("weekly", true, "Enable Sunday silent weekly heartbeat")
	notify := fs.Bool("notify", false, "Send Bark notification on WARN/FAIL or Sunday heartbeat")
	syncErr := fs.String("sync-error", "", "Optional sync error message to include as FAIL")
	if err := fs.Parse(args); err != nil {
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}

	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	stDir := strings.TrimSpace(*storageDir)
	if stDir == "" {
		stDir = strings.TrimSpace(env["RH_STORAGE"])
	}
	if stDir == "" {
		stDir = "/opt/rulehub"
	}
	dDir := strings.TrimSpace(*distDir)
	if dDir == "" {
		dDir = filepath.Join(stDir, "dist")
	}
	ctrl := strings.TrimSpace(*controller)
	if ctrl == "" {
		ctrl = "http://" + strings.TrimSpace(env["RH_MC_API"])
	}
	sec := *secret
	if sec == "" {
		sec = env["RH_MC_SECRET"]
	}
	bark := resolveBarkURL(*barkURL, env)
	wk := resolveBarkWeekly(*weekly, env)

	_, _, detYAML := detectLiveMihomoProcess()
	activeYAML := strings.TrimSpace(detYAML)
	if activeYAML == "" {
		activeYAML = strings.TrimSpace(env["RH_MC_YAML"])
	}
	startupYAML := resolveAutoStartupYAML(activeYAML)
	headYAML := resolveMagicCatlingHeadYAML(startupYAML)

	rep := runHealthCheck(checkConfig{
		distDir:         dDir,
		storageDir:      stDir,
		controller:      ctrl,
		secret:          sec,
		proxyURL:        strings.TrimSpace(*proxyURL),
		barkURL:         bark,
		weeklyHeartbeat: wk,
		notify:          *notify,
		syncError:       *syncErr,
		retryDelay:      5 * time.Second,
		activeYAML:      activeYAML,
		startupYAML:     startupYAML,
		headYAML:        headYAML,
	})
	emitMigrateJSON(os.Stdout, rep)
	if rep.Level == "FAIL" {
		return 1
	}
	return 0
}

func runNotifyCLI(args []string) int {
	fs := flag.NewFlagSet("notify", flag.ContinueOnError)
	barkURL := fs.String("bark", "", "Bark URL override")
	title := fs.String("title", "RuleHub 通知", "Notification title")
	body := fs.String("body", "", "Notification body")
	level := fs.String("level", "active", "Bark level (active/timeSensitive/passive)")
	proxyURL := fs.String("proxy", "http://127.0.0.1:23456", "Fallback HTTP proxy URL")
	if err := fs.Parse(args); err != nil {
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	bark := resolveBarkURL(*barkURL, env)
	if err := sendBark(bark, *title, *body, *level, strings.TrimSpace(*proxyURL)); err != nil {
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	emitMigrateJSON(os.Stdout, map[string]any{"ok": true})
	return 0
}

const (
	defaultBootCheckedFile = "/tmp/rulehub_boot_checked"
	defaultUSBWanDoneFile  = "/tmp/ks_usb_wan_done"
)

type bootCheckConfig struct {
	storageDir         string
	controller         string
	secret             string
	proxyURL           string
	barkURL            string
	notify             bool
	usb2jffsActive     bool
	usbWanDoneFile     string
	tailscaleInstalled bool
	tailscaleUpFn      func() bool
	activeYAML         string
	startupYAML        string
	headYAML           string
	retryDelay         time.Duration
	readForwardFn      func() (string, error)
}

type bootCheckReport struct {
	OK                 bool     `json:"ok"`
	Level              string   `json:"level"`
	CheckedAt          string   `json:"checked_at"`
	Fails              []string `json:"fails"`
	Summary            string   `json:"summary"`
	USB2JFFSActive     bool     `json:"usb2jffs_active"`
	USBWanDone         bool     `json:"usb_wan_done"`
	MihomoOK           bool     `json:"mihomo_ok"`
	TailscaleInstalled bool     `json:"tailscale_installed"`
	TailscaleOK        bool     `json:"tailscale_ok"`
	QuicGuard          string   `json:"quic_guard,omitempty"`
	Notified           bool     `json:"notified"`
	NotifyError        string   `json:"notify_error,omitempty"`
	PendingSaved       bool     `json:"pending_saved,omitempty"`
}

func isUSB2JFFSActive() bool {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	return strings.Contains(string(b), " /cifs2 ") && fileExists("/koolshare/init.d/S03ks_usb_ok.sh")
}

func isTailscaleInterfaceUp() bool {
	iface, err := net.InterfaceByName("tailscale0")
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			if v.IP != nil && v.IP.To4() != nil {
				return true
			}
		case *net.IPAddr:
			if v.IP != nil && v.IP.To4() != nil {
				return true
			}
		}
	}
	return false
}

func readSystemUptimeSec() (float64, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, false
	}
	up, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return up, true
}

func runBootSelfCheck(cfg bootCheckConfig) bootCheckReport {
	now := time.Now().In(resolveLocalLocation("/etc/TZ"))
	doneFile := cfg.usbWanDoneFile
	if doneFile == "" {
		doneFile = defaultUSBWanDoneFile
	}
	rep := bootCheckReport{
		CheckedAt:          now.Format("2006-01-02 15:04:05"),
		USB2JFFSActive:     cfg.usb2jffsActive,
		USBWanDone:         true,
		MihomoOK:           true,
		TailscaleInstalled: cfg.tailscaleInstalled,
		TailscaleOK:        true,
	}
	var fails []string

	if cfg.usb2jffsActive {
		if !fileExists(doneFile) {
			rep.USBWanDone = false
			fails = append(fails, "开机自启链未完成（缺少 /tmp/ks_usb_wan_done，部分 S* 插件可能未启动）")
		}
	}

	if strings.TrimSpace(cfg.controller) != "" {
		client := newControllerClient(cfg.controller, cfg.secret)
		var ver struct {
			Version string `json:"version"`
		}
		if err := retryOnce(cfg.retryDelay, func() error {
			_, e := client.requestJSON("GET", "/version", nil, &ver)
			return e
		}); err != nil {
			rep.MihomoOK = false
			fails = append(fails, "Mihomo 代理服务未启动（控制接口不可达）")
		} else {
			var mcfg map[string]any
			_, _ = client.requestJSON("GET", "/configs", nil, &mcfg)
			readFn := cfg.readForwardFn
			if readFn == nil {
				readFn = defaultReadForwardRules
			}
			fwdRules, fwdErr := readFn()
			qSt, qWarn := evaluateQuicGuard(mcfg, fwdRules, fwdErr)
			if qSt != "" {
				rep.QuicGuard = qSt
			}
			if qWarn != "" {
				fails = append(fails, qWarn)
			}
		}
	}

	if cfg.tailscaleInstalled {
		tsFn := cfg.tailscaleUpFn
		if tsFn == nil {
			tsFn = isTailscaleInterfaceUp
		}
		if !tsFn() {
			rep.TailscaleOK = false
			fails = append(fails, "Tailscale 未启动或未上线（tailscale0 无地址）")
		}
	}

	diskFails, _ := checkDiskYAMLHealth(cfg.activeYAML, cfg.startupYAML, cfg.headYAML)
	fails = append(fails, diskFails...)
	if uFails, _, _ := runUSBQuickCheck("/proc/mounts", "/tmp/syslog.log"); len(uFails) > 0 {
		fails = append(fails, uFails...)
	}

	rep.Fails = fails
	if len(fails) == 0 {
		rep.OK = true
		rep.Level = "PASS"
		rep.Summary = "PASS (开机核心服务正常)"
		return rep
	}

	rep.OK = false
	rep.Level = "FAIL"
	rep.Summary = fmt.Sprintf("FAIL (开机异常=%d)", len(fails))
	if cfg.notify && normalizeBarkURL(cfg.barkURL) != "" {
		var lines []string
		for _, f := range fails {
			lines = append(lines, "🔴 "+f)
		}
		title := fmt.Sprintf("🚨 RuleHub 开机自检异常 (%d项)", len(fails))
		body := strings.Join(lines, "\n")
		if err := sendBark(cfg.barkURL, title, body, "timeSensitive", cfg.proxyURL); err != nil {
			rep.NotifyError = err.Error()
			if serr := savePendingAlert(cfg.storageDir, title, body, "timeSensitive", now); serr == nil {
				rep.PendingSaved = true
			}
		} else {
			rep.Notified = true
		}
	}
	return rep
}

func computeBootCheckWait(uptimeSec float64) (time.Duration, bool) {
	if uptimeSec > 600 {
		return 0, false
	}
	rem := 150.0 - uptimeSec
	if rem < 60 {
		rem = 60
	}
	return time.Duration(rem) * time.Second, true
}

func startBootHealthCheck(ctx context.Context, envPath string) {
	go func() {
		if fileExists(defaultBootCheckedFile) {
			return
		}
		wait := 150 * time.Second
		if up, ok := readSystemUptimeSec(); ok {
			d, shouldRun := computeBootCheckWait(up)
			if !shouldRun {
				_ = os.WriteFile(defaultBootCheckedFile, []byte("skip\n"), 0o600)
				return
			}
			wait = d
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		_ = os.WriteFile(defaultBootCheckedFile, []byte("done\n"), 0o600)
		env := loadRuntimeEnv(envPath)
		stDir := strings.TrimSpace(env["RH_STORAGE"])
		if stDir == "" {
			stDir = "/opt/rulehub"
		}
		mcAPI := strings.TrimSpace(env["RH_MC_API"])
		ctrl := ""
		if mcAPI != "" {
			ctrl = "http://" + mcAPI
		}
		_, _, detYAML := detectLiveMihomoProcess()
		activeYAML := strings.TrimSpace(detYAML)
		if activeYAML == "" {
			activeYAML = strings.TrimSpace(env["RH_MC_YAML"])
		}
		startupYAML := resolveAutoStartupYAML(activeYAML)
		headYAML := resolveMagicCatlingHeadYAML(startupYAML)
		rep := runBootSelfCheck(bootCheckConfig{
			storageDir:         stDir,
			controller:         ctrl,
			secret:             env["RH_MC_SECRET"],
			proxyURL:           "http://127.0.0.1:23456",
			barkURL:            resolveBarkURL("", env),
			notify:             true,
			usb2jffsActive:     isUSB2JFFSActive(),
			usbWanDoneFile:     defaultUSBWanDoneFile,
			tailscaleInstalled: fileExists("/koolshare/init.d/S96tailscale.sh"),
			activeYAML:         activeYAML,
			startupYAML:        startupYAML,
			headYAML:           headYAML,
			retryDelay:         5 * time.Second,
		})
		log.Printf("boot-check: %s (notified=%v, pending_saved=%v)", rep.Summary, rep.Notified, rep.PendingSaved)
	}()
}

func runBootCheckCLI(args []string) int {
	fs := flag.NewFlagSet("boot-check", flag.ContinueOnError)
	controller := fs.String("controller", "", "Mihomo controller base URL")
	secret := fs.String("secret", "", "Mihomo controller secret")
	storageDir := fs.String("storage", "", "RuleHub storage directory")
	proxyURL := fs.String("proxy", "http://127.0.0.1:23456", "Fallback HTTP proxy URL for Bark")
	barkURL := fs.String("bark", "", "Optional Bark URL override")
	notify := fs.Bool("notify", false, "Send Bark notification if FAIL")
	if err := fs.Parse(args); err != nil {
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	stDir := strings.TrimSpace(*storageDir)
	if stDir == "" {
		stDir = strings.TrimSpace(env["RH_STORAGE"])
	}
	if stDir == "" {
		stDir = "/opt/rulehub"
	}
	ctrl := strings.TrimSpace(*controller)
	if ctrl == "" && strings.TrimSpace(env["RH_MC_API"]) != "" {
		ctrl = "http://" + strings.TrimSpace(env["RH_MC_API"])
	}
	sec := *secret
	if sec == "" {
		sec = env["RH_MC_SECRET"]
	}
	_, _, detYAML := detectLiveMihomoProcess()
	activeYAML := strings.TrimSpace(detYAML)
	if activeYAML == "" {
		activeYAML = strings.TrimSpace(env["RH_MC_YAML"])
	}
	startupYAML := resolveAutoStartupYAML(activeYAML)
	headYAML := resolveMagicCatlingHeadYAML(startupYAML)
	rep := runBootSelfCheck(bootCheckConfig{
		storageDir:         stDir,
		controller:         ctrl,
		secret:             sec,
		proxyURL:           strings.TrimSpace(*proxyURL),
		barkURL:            resolveBarkURL(*barkURL, env),
		notify:             *notify,
		usb2jffsActive:     isUSB2JFFSActive(),
		usbWanDoneFile:     defaultUSBWanDoneFile,
		tailscaleInstalled: fileExists("/koolshare/init.d/S96tailscale.sh"),
		activeYAML:         activeYAML,
		startupYAML:        startupYAML,
		headYAML:           headYAML,
		retryDelay:         2 * time.Second,
	})
	emitMigrateJSON(os.Stdout, rep)
	if rep.Level == "FAIL" {
		return 1
	}
	return 0
}
