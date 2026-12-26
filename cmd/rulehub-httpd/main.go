package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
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
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "2.4.29"

func runtimeVersion() string {
	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	if v := strings.TrimSpace(env["RH_VERSION"]); v != "" {
		return v
	}
	return version
}

var directClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
	},
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func isPrivateHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if h == "localhost" || h == "127.0.0.1" || h == "router.asus.com" || strings.HasSuffix(h, ".ts.net") || strings.HasSuffix(h, ".local") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 10 || ip4[0] == 127 {
			return true
		}
		if ip4[0] == 192 && ip4[1] == 168 {
			return true
		}
		if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
			return true
		}
		// Tailscale / CGNAT 100.64.0.0/10
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

func applyCORS(w http.ResponseWriter, r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if u, err := url.Parse(origin); err == nil && (u.Scheme == "http" || u.Scheme == "https") && isPrivateHost(u.Hostname()) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-RuleHub-Key, Authorization")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func isSingleToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\r\n")
}

func loadExpectedToken(tokenFile string) (tok string, src string, fileExists bool) {
	if _, err := os.Stat(tokenFile); err == nil {
		fileExists = true
		if b, rerr := os.ReadFile(tokenFile); rerr == nil {
			cand := strings.TrimSpace(string(b))
			if isSingleToken(cand) {
				return cand, "file", true
			}
		}
	}
	dbusBin := "dbus"
	if _, err := os.Stat("/koolshare/bin/dbus"); err == nil {
		dbusBin = "/koolshare/bin/dbus"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, dbusBin, "get", "rulehub_api_token").Output()
	if err == nil {
		cand := strings.TrimSpace(string(out))
		if isSingleToken(cand) {
			return cand, "dbus", fileExists
		}
	}
	return "", "empty", fileExists
}

func extractRequestToken(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-RuleHub-Key")); k != "" {
		return k
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(r.URL.Query().Get("token"))
}

func verifyAuth(w http.ResponseWriter, r *http.Request, tokenFile string) bool {
	gotTok := extractRequestToken(r)
	expectTok, src, fileExists := loadExpectedToken(tokenFile)
	if expectTok == "" || subtle.ConstantTimeCompare([]byte(gotTok), []byte(expectTok)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":          false,
			"error":       "unauthorized",
			"expect_len":  len(expectTok),
			"got_len":     len(gotTok),
			"src":         src,
			"file_exists": fileExists,
		})
		return false
	}
	return true
}

func loadRuntimeEnv(path string) map[string]string {
	m := map[string]string{
		"RH_MC_API":    "192.168.50.1:9990",
		"RH_MC_SECRET": "clash",
		"RH_STORAGE":   "/opt/rulehub",
	}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			v = strings.ReplaceAll(v[1:len(v)-1], "'\\''", "'")
		} else if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if v != "" {
			m[k] = v
		}
	}
	return m
}

func decodeB64Flexible(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func proxyMihomo(w http.ResponseWriter, r *http.Request, method, apiPath, rawQuery string, body []byte) {
	if !strings.HasPrefix(apiPath, "/") || strings.Contains(apiPath, "..") || strings.ContainsAny(apiPath, "\r\n\x00") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_path"})
		return
	}
	switch method {
	case http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodPost:
	default:
		method = http.MethodGet
	}
	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	mcAPI := env["RH_MC_API"]
	mcSecret := env["RH_MC_SECRET"]

	target := "http://" + mcAPI + apiPath
	if rawQuery != "" {
		target += "?" + rawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), method, target, bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad_request", "detail": err.Error()})
		return
	}
	if mcSecret != "" {
		req.Header.Set("Authorization", "Bearer "+mcSecret)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := directClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "mihomo_unreachable", "detail": err.Error()})
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "read_upstream_failed", "detail": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if resp.StatusCode == http.StatusNoContent {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}\n"))
		return
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		if len(bytes.TrimSpace(respBody)) == 0 {
			_, _ = w.Write([]byte("{}\n"))
		} else {
			_, _ = w.Write(respBody)
		}
	}
}

func handleLocalRules(w http.ResponseWriter, r *http.Request, tokenFile string) {
	if applyCORS(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	if !verifyAuth(w, r, tokenFile) {
		return
	}
	var payload struct {
		Direct string `json:"direct"`
		Proxy  string `json:"proxy"`
		Reject string `json:"reject"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 262144)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json", "detail": err.Error()})
		return
	}
	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	localDir := filepath.Join(env["RH_STORAGE"], "local_rules")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "mkdir_failed", "detail": err.Error()})
		return
	}
	for name, content := range map[string]string{
		"direct.txt": payload.Direct,
		"proxy.txt":  payload.Proxy,
		"reject.txt": payload.Reject,
	} {
		if err := os.WriteFile(filepath.Join(localDir, name), []byte(strings.ReplaceAll(content, "\r\n", "\n")), 0o644); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "write_failed", "detail": err.Error()})
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "/koolshare/scripts/rulehub_manage.sh", "init_local_rules")
	if out, err := cmd.CombinedOutput(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "normalize_failed", "detail": strings.TrimSpace(string(out))})
		return
	}
	_, detWD, _ := detectLiveMihomoProcess()
	if detWD == "" && dirExists("/koolshare/merlinclash") {
		detWD = "/koolshare/merlinclash"
	}
	if err := mirrorLocalHooksToWorkdir(filepath.Join(env["RH_STORAGE"], "dist"), detWD); err != nil {
		log.Printf("handleLocalRules: mirror local hooks warning: %v", err)
	}
	mcAPI := env["RH_MC_API"]
	mcSecret := env["RH_MC_SECRET"]
	reloaded := 0
	for _, pname := range []string{"Local_Direct", "Local_Proxy", "Local_Reject"} {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPut, "http://"+mcAPI+"/providers/rules/"+pname, nil)
		if err != nil {
			continue
		}
		if mcSecret != "" {
			req.Header.Set("Authorization", "Bearer "+mcSecret)
		}
		resp, err := directClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				reloaded++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"reloaded": reloaded,
		"output":   "已保存并热重载 " + strconv.Itoa(reloaded) + "/3 组自定义规则！",
	})
}

func handleUpdateSub(w http.ResponseWriter, r *http.Request, tokenFile string) {
	if applyCORS(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	if !verifyAuth(w, r, tokenFile) {
		return
	}
	var payload struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json", "detail": err.Error()})
		return
	}
	subURL := strings.TrimSpace(payload.URL)
	if (!strings.HasPrefix(subURL, "http://") && !strings.HasPrefix(subURL, "https://")) || strings.ContainsAny(subURL, "\r\n\x00") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_url", "output": "错误：订阅地址必须以 http:// 或 https:// 开头。"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "/koolshare/scripts/rulehub_manage.sh", "update_sub")
	cmd.Dir = "/koolshare/scripts"
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, "RH_NEW_SUB_URL=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"PATH=/koolshare/bin:/opt/bin:/opt/sbin:/usr/bin:/bin:/usr/sbin:/sbin:"+os.Getenv("PATH"),
		"RH_NEW_SUB_URL="+subURL,
	)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     err == nil,
		"output": strings.TrimSpace(string(out)),
	})
}

func runCGI(w http.ResponseWriter, r *http.Request, apiScript string, tokenFile string) {
	if applyCORS(w, r) {
		return
	}
	q := r.URL.Query()
	action := q.Get("action")
	if r.URL.Path == "/healthz" || action == "" || action == "ping" {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"service": "rulehub",
			"engine":  "rulehub-httpd",
			"version": runtimeVersion(),
		})
		return
	}

	if !verifyAuth(w, r, tokenFile) {
		return
	}

	const maxBody = 262144
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":     false,
			"error":  "read_body_failed",
			"detail": err.Error(),
		})
		return
	}

	// Native Go mc_proxy (no BusyBox base64/curl needed)
	if action == "mc_proxy" {
		method := strings.ToUpper(strings.TrimSpace(q.Get("method")))
		if method == "" {
			method = http.MethodGet
		}
		apiPath := strings.TrimSpace(q.Get("path"))
		if apiPath == "" {
			if pb64 := q.Get("path_b64"); pb64 != "" {
				if decoded, ok := decodeB64Flexible(pb64); ok {
					apiPath = decoded
				}
			}
		}
		rawQ := ""
		if p, rq, found := strings.Cut(apiPath, "?"); found {
			apiPath = p
			rawQ = rq
		}
		proxyMihomo(w, r, method, apiPath, rawQ, body)
		return
	}

	cgiTimeout := 55 * time.Second
	switch action {
	case "sync":
		cgiTimeout = 115 * time.Second
	case "migrate_apply", "migrate_dry_run", "migrate_rollback", "patch_rules_inplace", "rollback_yaml":
		cgiTimeout = 95 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), cgiTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "/bin/sh", apiScript)
	cmd.Dir = filepath.Dir(apiScript)
	cmd.Stdin = bytes.NewReader(body)
	overrides := map[string]string{
		"PATH":               "/koolshare/bin:/opt/bin:/opt/sbin:/usr/bin:/bin:/usr/sbin:/sbin:" + os.Getenv("PATH"),
		"REQUEST_METHOD":     r.Method,
		"QUERY_STRING":       r.URL.RawQuery,
		"CONTENT_LENGTH":     strconv.Itoa(len(body)),
		"CONTENT_TYPE":       r.Header.Get("Content-Type"),
		"HTTP_X_RULEHUB_KEY": r.Header.Get("X-RuleHub-Key"),
		"HTTP_AUTHORIZATION": r.Header.Get("Authorization"),
		"RULEHUB_AUTH_OK":    "1",
	}
	if action == "update_sub" {
		ub64 := q.Get("url_b64")
		if ub64 == "" && len(body) > 0 {
			if vals, err := url.ParseQuery(string(body)); err == nil {
				ub64 = vals.Get("url_b64")
			}
		}
		if decoded, ok := decodeB64Flexible(ub64); ok {
			overrides["RH_NEW_SUB_URL"] = strings.TrimSpace(decoded)
		}
	}
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, skip := overrides[k]; skip {
				continue
			}
		}
		env = append(env, kv)
	}
	for k, v := range overrides {
		env = append(env, k+"="+v)
	}
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	raw := stdout.Bytes()
	if len(raw) == 0 {
		detail := strings.TrimSpace(stderr.String())
		if runErr != nil {
			if detail != "" {
				detail = runErr.Error() + ": " + detail
			} else {
				detail = runErr.Error()
			}
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":     false,
			"error":  "cgi_exec_failed",
			"detail": detail,
		})
		return
	}

	var hdrRaw, payload []byte
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		hdrRaw = raw[:idx]
		payload = raw[idx+4:]
	} else if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		hdrRaw = raw[:idx]
		payload = raw[idx+2:]
	} else {
		if runErr != nil {
			detail := runErr.Error()
			if se := strings.TrimSpace(stderr.String()); se != "" {
				detail += ": " + se
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":     false,
				"error":  "cgi_exec_failed",
				"detail": detail,
			})
			return
		}
		payload = raw
	}

	statusCode := http.StatusOK
	contentType := "application/json; charset=utf-8"
	for _, line := range strings.Split(strings.ReplaceAll(string(hdrRaw), "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "status":
			fields := strings.Fields(strings.TrimSpace(v))
			if len(fields) > 0 {
				if parsed, err := strconv.Atoi(fields[0]); err == nil && parsed >= 100 && parsed <= 599 {
					statusCode = parsed
				}
			}
		case "content-type":
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				contentType = trimmed
			}
		}
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(statusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func buildRootCAs() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, cand := range []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/rom/etc/ssl/certs/ca-certificates.crt",
		"/opt/etc/ssl/certs/ca-certificates.crt",
		"/etc/ssl/cert.pem",
	} {
		if pem, rerr := os.ReadFile(cand); rerr == nil && len(pem) > 0 {
			pool.AppendCertsFromPEM(pem)
		}
	}
	return pool
}

func fetchURLToFile(rawURL, outPath, proxyURL string, timeout time.Duration) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid url: %q", rawURL)
	}
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("empty output path")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{RootCAs: buildRootCAs(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	if strings.TrimSpace(proxyURL) != "" {
		pu, perr := url.Parse(strings.TrimSpace(proxyURL))
		if perr != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return fmt.Errorf("invalid proxy url: %q", proxyURL)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	client := &http.Client{Timeout: timeout, Transport: tr}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "rulehub-httpd/"+version)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const maxBytes = 32 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("empty response body")
	}
	if len(data) > maxBytes {
		return fmt.Errorf("response exceeds %d bytes", maxBytes)
	}
	head := strings.ToLower(string(bytes.TrimSpace(data[:min(len(data), 128)])))
	if strings.HasPrefix(head, "<!doctype") || strings.HasPrefix(head, "<html") {
		return fmt.Errorf("unexpected HTML response")
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	tmpPath := outPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func parsePosixTZ(spec string) *time.Location {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	if strings.EqualFold(s, "UTC") || strings.EqualFold(s, "GMT") {
		return time.UTC
	}
	if strings.Contains(s, "/") {
		if loc, err := time.LoadLocation(s); err == nil {
			return loc
		}
		if s == "Asia/Shanghai" {
			return time.FixedZone("CST", 8*3600)
		}
		return nil
	}
	// POSIX TZ format: <STD><offset>, e.g. CST-8 means UTC+8 (sign is inverted)
	i := 0
	for i < len(s) && ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z')) {
		i++
	}
	if i == 0 || i == len(s) {
		return nil
	}
	name := s[:i]
	rest := s[i:]
	// Drop optional DST tail (e.g. "EST5EDT,M3.2.0,M11.1.0")
	for j, ch := range rest {
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == ',' {
			rest = rest[:j]
			break
		}
	}
	sign := 1
	if strings.HasPrefix(rest, "+") {
		rest = rest[1:]
	} else if strings.HasPrefix(rest, "-") {
		sign = -1
		rest = rest[1:]
	}
	parts := strings.Split(rest, ":")
	if len(parts) < 1 || len(parts) > 2 {
		return nil
	}
	hours, err := strconv.Atoi(parts[0])
	if err != nil || hours < 0 || hours > 24 {
		return nil
	}
	mins := 0
	if len(parts) == 2 {
		mins, err = strconv.Atoi(parts[1])
		if err != nil || mins < 0 || mins > 59 {
			return nil
		}
	}
	// POSIX offset is west of UTC, Go FixedZone is east of UTC
	eastSeconds := -sign * (hours*3600 + mins*60)
	return time.FixedZone(name, eastSeconds)
}

func resolveLocalLocation(tzFile string) *time.Location {
	if loc := parsePosixTZ(os.Getenv("TZ")); loc != nil {
		return loc
	}
	if b, err := os.ReadFile(tzFile); err == nil {
		if loc := parsePosixTZ(string(b)); loc != nil {
			return loc
		}
	}
	return time.Local
}

type cronField struct {
	any  bool
	vals map[int]bool
}

func (f cronField) match(v int) bool {
	return f.any || f.vals[v]
}

func parseCronField(expr string, minV, maxV int) (cronField, error) {
	expr = strings.TrimSpace(expr)
	if expr == "*" {
		return cronField{any: true}, nil
	}
	cf := cronField{vals: make(map[int]bool)}
	for _, part := range strings.Split(expr, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "*/") {
			step, err := strconv.Atoi(part[2:])
			if err != nil || step <= 0 {
				return cronField{}, fmt.Errorf("invalid step %q", part)
			}
			for v := minV; v <= maxV; v += step {
				cf.vals[v] = true
			}
			continue
		}
		v, err := strconv.Atoi(part)
		if err != nil || v < minV || v > maxV {
			return cronField{}, fmt.Errorf("value %q out of range [%d,%d]", part, minV, maxV)
		}
		cf.vals[v] = true
	}
	if len(cf.vals) == 0 {
		return cronField{}, fmt.Errorf("empty cron field")
	}
	return cf, nil
}

type cronSpec struct {
	expr   string
	minute cronField
	hour   cronField
	dom    cronField
	month  cronField
	dow    cronField
}

func parseSimpleCron(expr string) (cronSpec, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return cronSpec{}, fmt.Errorf("expected 5 cron fields, got %d", len(fields))
	}
	minF, err := parseCronField(fields[0], 0, 59)
	if err != nil {
		return cronSpec{}, err
	}
	hrF, err := parseCronField(fields[1], 0, 23)
	if err != nil {
		return cronSpec{}, err
	}
	domF, err := parseCronField(fields[2], 1, 31)
	if err != nil {
		return cronSpec{}, err
	}
	monF, err := parseCronField(fields[3], 1, 12)
	if err != nil {
		return cronSpec{}, err
	}
	dowF, err := parseCronField(fields[4], 0, 6)
	if err != nil {
		return cronSpec{}, err
	}
	return cronSpec{
		expr:   strings.Join(fields, " "),
		minute: minF,
		hour:   hrF,
		dom:    domF,
		month:  monF,
		dow:    dowF,
	}, nil
}

func (c cronSpec) matches(t time.Time) bool {
	return c.minute.match(t.Minute()) &&
		c.hour.match(t.Hour()) &&
		c.dom.match(t.Day()) &&
		c.month.match(int(t.Month())) &&
		c.dow.match(int(t.Weekday()))
}

type cronState struct {
	mu       sync.RWMutex
	schedule string
	lastSlot string
	lastRun  string
}

func (s *cronState) setSchedule(expr string) {
	s.mu.Lock()
	s.schedule = expr
	s.mu.Unlock()
}

func (s *cronState) getSchedule() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.schedule
}

func startCronScheduler(ctx context.Context, envPath, syncScript string, state *cronState) {
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				env := loadRuntimeEnv(envPath)
				expr := strings.TrimSpace(env["RH_CRON"])
				if expr == "" {
					expr = "0 8 * * *"
				}
				spec, err := parseSimpleCron(expr)
				if err != nil {
					log.Printf("builtin-cron: invalid RH_CRON=%q (%v)", expr, err)
					continue
				}
				state.setSchedule(spec.expr)
				now := time.Now().In(resolveLocalLocation("/etc/TZ"))
				slot := now.Format("2006-01-02 15:04")
				if !spec.matches(now) {
					continue
				}
				state.mu.Lock()
				already := state.lastSlot == slot
				if !already {
					state.lastSlot = slot
					state.lastRun = now.Format(time.RFC3339)
				}
				state.mu.Unlock()
				if already {
					continue
				}
				log.Printf("builtin-cron: triggering %s for slot %s", syncScript, slot)
				go func(script, s string) {
					cctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
					defer cancel()
					cmd := exec.CommandContext(cctx, "/bin/sh", script)
					cmd.Env = append(os.Environ(), "PATH=/koolshare/bin:/opt/bin:/opt/sbin:/usr/bin:/bin:/usr/sbin:/sbin:"+os.Getenv("PATH"))
					if out, rerr := cmd.CombinedOutput(); rerr != nil {
						log.Printf("builtin-cron: sync %s failed: %v (%s)", s, rerr, strings.TrimSpace(string(out)))
					} else {
						log.Printf("builtin-cron: sync %s finished ok", s)
					}
				}(syncScript, slot)
			}
		}
	}()
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "migrate" {
		os.Exit(runMigrateCLI(os.Args[2:]))
	}
	if len(os.Args) >= 2 && os.Args[1] == "check" {
		os.Exit(runCheckCLI(os.Args[2:]))
	}
	if len(os.Args) >= 2 && os.Args[1] == "notify" {
		os.Exit(runNotifyCLI(os.Args[2:]))
	}
	if len(os.Args) >= 2 && os.Args[1] == "boot-check" {
		os.Exit(runBootCheckCLI(os.Args[2:]))
	}
	if len(os.Args) >= 2 && os.Args[1] == "usb-health" {
		os.Exit(runUSBHealthCLI(os.Args[2:]))
	}
	sha256Path := flag.String("sha256", "", "print lowercase hex sha256 of file and exit")
	b64dInput := flag.String("b64d", "", "decode base64 string (std/url/raw) and exit")
	fetchURL := flag.String("fetch", "", "fetch URL to -out file and exit")
	fetchOut := flag.String("out", "", "output file path for -fetch")
	fetchProxy := flag.String("proxy", "", "optional HTTP proxy URL for -fetch")
	fetchTimeout := flag.Int("timeout", 30, "timeout in seconds for -fetch")
	listen := flag.String("listen", ":18767", "listen address")
	dir := flag.String("dir", "/opt/rulehub/dist", "static dist directory")
	api := flag.String("api", "/koolshare/scripts/rulehub_api.sh", "CGI API script path")
	syncScript := flag.String("sync-script", "/koolshare/scripts/rulehub_sync.sh", "sync script for built-in cron scheduler")
	tokenFile := flag.String("token-file", "/koolshare/configs/rulehub_api.token", "API token file path")
	flag.Parse()

	if *sha256Path != "" {
		sum, err := fileSHA256(*sha256Path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(sum)
		return
	}
	if *b64dInput != "" {
		decoded, err := decodeBase64Flexible(*b64dInput)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(decoded)
		return
	}
	if *fetchURL != "" {
		if err := fetchURLToFile(*fetchURL, *fetchOut, *fetchProxy, time.Duration(*fetchTimeout)*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	absDir, err := filepath.Abs(*dir)
	if err != nil {
		log.Fatalf("invalid dir: %v", err)
	}

	initEnv := loadRuntimeEnv("/tmp/rulehub_env.conf")
	initCron := strings.TrimSpace(initEnv["RH_CRON"])
	if initCron == "" {
		initCron = "0 8 * * *"
	}
	cronSt := &cronState{schedule: initCron}
	cronCtx, cronCancel := context.WithCancel(context.Background())
	defer cronCancel()
	startCronScheduler(cronCtx, "/tmp/rulehub_env.conf", *syncScript, cronSt)
	startPendingAlertFlusher(cronCtx, "/tmp/rulehub_env.conf")
	startBootHealthCheck(cronCtx, "/tmp/rulehub_env.conf")
	startUSBHealthScheduler(cronCtx, "/tmp/rulehub_env.conf")

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if applyCORS(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"service":       "rulehub",
			"engine":        "rulehub-httpd",
			"version":       runtimeVersion(),
			"cron_engine":   "builtin",
			"cron_schedule": cronSt.getSchedule(),
		})
	})
	mux.HandleFunc("/mc/", func(w http.ResponseWriter, r *http.Request) {
		if applyCORS(w, r) {
			return
		}
		if !verifyAuth(w, r, *tokenFile) {
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 262144))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read_body_failed"})
			return
		}
		apiPath := strings.TrimPrefix(r.URL.Path, "/mc")
		proxyMihomo(w, r, r.Method, apiPath, r.URL.RawQuery, body)
	})
	mux.HandleFunc("/api/local_rules", func(w http.ResponseWriter, r *http.Request) {
		handleLocalRules(w, r, *tokenFile)
	})
	mux.HandleFunc("/api/update_sub", func(w http.ResponseWriter, r *http.Request) {
		handleUpdateSub(w, r, *tokenFile)
	})
	mux.HandleFunc("/api/usb_health", func(w http.ResponseWriter, r *http.Request) {
		handleUSBHealth(w, r, *tokenFile, defaultUSBHealthStatePath)
	})
	mux.HandleFunc("/api/router_halt", func(w http.ResponseWriter, r *http.Request) {
		handleRouterHalt(w, r, *tokenFile)
	})
	mux.HandleFunc("/api/sys_info", func(w http.ResponseWriter, r *http.Request) {
		handleSysInfo(w, r, *tokenFile)
	})
	mux.HandleFunc("/cgi-bin/api.sh", func(w http.ResponseWriter, r *http.Request) {
		runCGI(w, r, *api, *tokenFile)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		clean := filepath.Clean("/" + r.URL.Path)
		if strings.Contains(clean, "..") || strings.ContainsRune(r.URL.Path, '\x00') {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		rel := strings.TrimPrefix(clean, "/")
		if rel == "" {
			rel = "status.json"
		}
		target := filepath.Join(absDir, filepath.FromSlash(rel))
		absTarget, err := filepath.Abs(target)
		if err != nil || !strings.HasPrefix(absTarget, absDir+string(filepath.Separator)) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		info, err := os.Stat(absTarget)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(absTarget, ".json") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, absTarget)
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      125 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("rulehub-httpd v%s listening on %s (dir=%s, api=%s, token_file=%s)", version, *listen, absDir, *api, *tokenFile)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}
