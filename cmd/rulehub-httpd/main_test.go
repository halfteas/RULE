package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileSHA256(t *testing.T) {
	dir := t.TempDir()

	// Known content
	sample := []byte("rulehub\n")
	samplePath := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(samplePath, sample, 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	wantBytes := sha256.Sum256(sample)
	want := hex.EncodeToString(wantBytes[:])
	got, err := fileSHA256(samplePath)
	if err != nil {
		t.Fatalf("fileSHA256(sample) error: %v", err)
	}
	if got != want {
		t.Fatalf("fileSHA256(sample) = %s, want %s", got, want)
	}

	// Empty file
	emptyPath := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	const wantEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	gotEmpty, err := fileSHA256(emptyPath)
	if err != nil {
		t.Fatalf("fileSHA256(empty) error: %v", err)
	}
	if gotEmpty != wantEmpty {
		t.Fatalf("fileSHA256(empty) = %s, want %s", gotEmpty, wantEmpty)
	}

	// Non-existent file
	if _, err := fileSHA256(filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestIsPrivateHost(t *testing.T) {
	allow := []string{
		"localhost",
		"127.0.0.1",
		"router.asus.com",
		"10.0.0.1",
		"192.168.50.1",
		"172.16.0.1",
		"172.31.255.254",
		"100.64.0.1",
		"100.64.0.10",
		"100.127.255.254",
		"device.example.ts.net",
		"mybox.local",
	}
	for _, h := range allow {
		if !isPrivateHost(h) {
			t.Errorf("isPrivateHost(%q) = false, want true", h)
		}
	}

	deny := []string{
		"",
		"100.63.255.254",
		"100.128.0.1",
		"172.15.0.1",
		"172.32.0.1",
		"8.8.8.8",
		"example.com",
	}
	for _, h := range deny {
		if isPrivateHost(h) {
			t.Errorf("isPrivateHost(%q) = true, want false", h)
		}
	}
}

func TestIsSingleToken(t *testing.T) {
	if !isSingleToken("abc123_XYZ-9") {
		t.Error("expected valid token to return true")
	}
	for _, bad := range []string{"", "a b", "a\tb", "a\nb", "a\rb"} {
		if isSingleToken(bad) {
			t.Errorf("isSingleToken(%q) = true, want false", bad)
		}
	}
}

func TestExtractRequestToken(t *testing.T) {
	// All three present -> X-RuleHub-Key wins
	r := httptest.NewRequest(http.MethodGet, "/cgi-bin/api.sh?token=from_query", nil)
	r.Header.Set("X-RuleHub-Key", "from_header")
	r.Header.Set("Authorization", "Bearer from_bearer")
	if got := extractRequestToken(r); got != "from_header" {
		t.Fatalf("got %q, want from_header", got)
	}

	// Bearer wins over query
	r2 := httptest.NewRequest(http.MethodGet, "/cgi-bin/api.sh?token=from_query", nil)
	r2.Header.Set("Authorization", "bearer from_bearer")
	if got := extractRequestToken(r2); got != "from_bearer" {
		t.Fatalf("got %q, want from_bearer", got)
	}

	// Query fallback
	r3 := httptest.NewRequest(http.MethodGet, "/cgi-bin/api.sh?token=from_query", nil)
	if got := extractRequestToken(r3); got != "from_query" {
		t.Fatalf("got %q, want from_query", got)
	}
}

func TestLoadRuntimeEnv(t *testing.T) {
	dir := t.TempDir()
	defs := loadRuntimeEnv(filepath.Join(dir, "missing.conf"))
	if defs["RH_MC_API"] != "192.168.50.1:9990" || defs["RH_MC_SECRET"] != "clash" || defs["RH_STORAGE"] != "/opt/rulehub" {
		t.Fatalf("unexpected defaults: %#v", defs)
	}

	envPath := filepath.Join(dir, "env.conf")
	content := "# comment line\n" +
		"RH_MC_API=\"127.0.0.1:9090\"\n" +
		"RH_MC_SECRET='it'\\''s-secret'\n" +
		"RH_STORAGE='/mnt/usb/rulehub'\n" +
		"RH_VERSION=2.4.12\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write env: %v", err)
	}
	got := loadRuntimeEnv(envPath)
	if got["RH_MC_API"] != "127.0.0.1:9090" {
		t.Errorf("RH_MC_API = %q", got["RH_MC_API"])
	}
	if got["RH_MC_SECRET"] != "it's-secret" {
		t.Errorf("RH_MC_SECRET = %q", got["RH_MC_SECRET"])
	}
	if got["RH_STORAGE"] != "/mnt/usb/rulehub" {
		t.Errorf("RH_STORAGE = %q", got["RH_STORAGE"])
	}
	if got["RH_VERSION"] != "2.4.12" {
		t.Errorf("RH_VERSION = %q", got["RH_VERSION"])
	}
}

func TestDecodeB64Flexible(t *testing.T) {
	plain := "https://example.com/sub?a=1&b=2~ok"
	encs := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for i, enc := range encs {
		got, ok := decodeB64Flexible(enc.EncodeToString([]byte(plain)))
		if !ok || got != plain {
			t.Errorf("enc[%d]: got (%q, %v), want (%q, true)", i, got, ok, plain)
		}
	}
	if _, ok := decodeB64Flexible(""); ok {
		t.Error("expected empty string to fail decode")
	}
	if _, ok := decodeB64Flexible("%%%not-base64%%%"); ok {
		t.Error("expected invalid base64 to fail decode")
	}
}

func TestApplyCORS(t *testing.T) {
	// Private origin preflight
	req := httptest.NewRequest(http.MethodOptions, "/healthz", nil)
	req.Header.Set("Origin", "http://192.168.50.1")
	rec := httptest.NewRecorder()
	if !applyCORS(rec, req) {
		t.Fatal("expected OPTIONS preflight to return handled=true")
	}
	if rec.Code != http.StatusNoContent {
		t.Errorf("OPTIONS status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://192.168.50.1" {
		t.Errorf("ACAO = %q, want http://192.168.50.1", got)
	}

	// Public origin must not receive ACAO
	req2 := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req2.Header.Set("Origin", "https://evil.example")
	rec2 := httptest.NewRecorder()
	if applyCORS(rec2, req2) {
		t.Fatal("expected GET to return handled=false")
	}
	if got := rec2.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("unexpected ACAO for public origin: %q", got)
	}
}

func TestVerifyAuth(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "api.token")
	const secret = "test-only-token-0123456789"
	if err := os.WriteFile(tokFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	// Valid
	okReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	okReq.Header.Set("X-RuleHub-Key", secret)
	okRec := httptest.NewRecorder()
	if !verifyAuth(okRec, okReq, tokFile) {
		t.Fatalf("expected valid token to pass, status=%d body=%s", okRec.Code, okRec.Body.String())
	}

	// Wrong token
	badReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	badReq.Header.Set("X-RuleHub-Key", "wrong-token")
	badRec := httptest.NewRecorder()
	if verifyAuth(badRec, badReq, tokFile) {
		t.Fatal("expected wrong token to fail")
	}
	if badRec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", badRec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(badRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	if payload["error"] != "unauthorized" {
		t.Errorf("error field = %v, want unauthorized", payload["error"])
	}

	// Missing token
	missReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	missRec := httptest.NewRecorder()
	if verifyAuth(missRec, missReq, tokFile) {
		t.Fatal("expected missing token to fail")
	}
	if missRec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", missRec.Code)
	}
}

func TestFetchURLToFileDirect(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.list":
			_, _ = w.Write([]byte("DOMAIN-SUFFIX,example.com\n"))
		case "/html":
			_, _ = w.Write([]byte("<!DOCTYPE html><html>err</html>"))
		case "/empty":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	outOK := filepath.Join(dir, "ok.list")
	if err := fetchURLToFile(srv.URL+"/ok.list", outOK, "", 5*time.Second); err != nil {
		t.Fatalf("expected ok fetch, got %v", err)
	}
	b, err := os.ReadFile(outOK)
	if err != nil || string(b) != "DOMAIN-SUFFIX,example.com\n" {
		t.Fatalf("unexpected content: %q err=%v", string(b), err)
	}

	if err := fetchURLToFile(srv.URL+"/missing", filepath.Join(dir, "m.list"), "", 5*time.Second); err == nil {
		t.Fatal("expected 404 to fail")
	}
	if err := fetchURLToFile(srv.URL+"/html", filepath.Join(dir, "h.list"), "", 5*time.Second); err == nil {
		t.Fatal("expected HTML response to be rejected")
	}
	if err := fetchURLToFile(srv.URL+"/empty", filepath.Join(dir, "e.list"), "", 5*time.Second); err == nil {
		t.Fatal("expected empty response to be rejected")
	}
}

func TestFetchURLToFileViaHTTPProxy(t *testing.T) {
	dir := t.TempDir()
	proxyHit := false
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHit = true
		if r.URL.Host != "upstream.invalid" {
			t.Errorf("expected proxied host upstream.invalid, got %q", r.URL.Host)
		}
		_, _ = w.Write([]byte(`{"built_at":"2026-12-23T01:58:20Z"}`))
	}))
	defer proxySrv.Close()

	out := filepath.Join(dir, "status.json")
	if err := fetchURLToFile("http://upstream.invalid/dist/status.json", out, proxySrv.URL, 5*time.Second); err != nil {
		t.Fatalf("fetch via proxy failed: %v", err)
	}
	if !proxyHit {
		t.Fatal("expected request to traverse HTTP proxy")
	}
	b, err := os.ReadFile(out)
	if err != nil || string(b) != `{"built_at":"2026-12-23T01:58:20Z"}` {
		t.Fatalf("unexpected proxied body: %q err=%v", string(b), err)
	}
}

func TestParsePosixTZ(t *testing.T) {
	ref := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	if loc := parsePosixTZ("CST-8"); loc == nil || ref.In(loc).Hour() != 8 {
		t.Fatalf("CST-8 should be UTC+8, got loc=%v hour=%v", loc, ref.In(loc).Hour())
	}
	if loc := parsePosixTZ("UTC-8"); loc == nil || ref.In(loc).Hour() != 8 {
		t.Fatalf("UTC-8 should be UTC+8, got loc=%v", loc)
	}
	if loc := parsePosixTZ("EST5"); loc == nil || ref.In(loc).Hour() != 19 {
		t.Fatalf("EST5 should be UTC-5, got loc=%v", loc)
	}
	if loc := parsePosixTZ("UTC"); loc != time.UTC {
		t.Fatalf("UTC expected time.UTC, got %v", loc)
	}
	if loc := parsePosixTZ("not-a-tz"); loc != nil {
		t.Fatalf("expected nil for invalid TZ, got %v", loc)
	}
}

func TestParseSimpleCronAndMatches(t *testing.T) {
	c, err := parseSimpleCron("30 6 * * *")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if !c.matches(time.Date(2026, 12, 23, 6, 30, 0, 0, time.UTC)) {
		t.Fatal("expected 06:30 to match '30 6 * * *'")
	}
	if c.matches(time.Date(2026, 12, 23, 6, 31, 0, 0, time.UTC)) {
		t.Fatal("did not expect 06:31 to match '30 6 * * *'")
	}

	c2, err := parseSimpleCron("*/15 6,18 * * *")
	if err != nil {
		t.Fatalf("parse step/list failed: %v", err)
	}
	if !c2.matches(time.Date(2026, 12, 23, 18, 45, 0, 0, time.UTC)) {
		t.Fatal("expected 18:45 to match '*/15 6,18 * * *'")
	}
	if c2.matches(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("did not expect 12:00 to match '*/15 6,18 * * *'")
	}

	if _, err := parseSimpleCron("30 6 * *"); err == nil {
		t.Fatal("expected 4-field cron to fail")
	}
	if _, err := parseSimpleCron("61 6 * * *"); err == nil {
		t.Fatal("expected minute=61 to fail")
	}
}
