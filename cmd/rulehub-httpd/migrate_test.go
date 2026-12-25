package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSplitAndRenderStoreSelected(t *testing.T) {
	src := "# header\nmixed-port: 23456\nrouting-mark: 0\nprofile:\n  store-selected: false\n  store-fake-ip: false\nrules:\n  - MATCH,DIRECT\n"
	_, secs := splitTopLevelSections(src)
	if getStoreSelected(secs) {
		t.Fatal("expected store-selected false")
	}
	updated := renderWithStoreSelected(src, true)
	_, secs2 := splitTopLevelSections(updated)
	if !getStoreSelected(secs2) {
		t.Fatalf("expected store-selected true after render:\n%s", updated)
	}
	n, err := getScalarInt(secs2, "mixed-port", 0)
	if err != nil || n != 23456 {
		t.Fatalf("expected mixed-port 23456, got %d (%v)", n, err)
	}
}

func TestMatchRegionFilterAllSixAndNonPremium(t *testing.T) {
	specPath := filepath.Join("..", "..", "routing_spec.json")
	var spec routingSpec
	if err := readJSONFile(specPath, &spec); err != nil {
		t.Fatalf("read routing_spec.json: %v", err)
	}
	cases := []struct {
		region string
		node   string
		want   bool
	}{
		{"US", "🇺🇸 USA Los Angeles 05 Direct Google", true},
		{"US", "🇺🇸 USA Premium 01", false},
		{"JP", "🇯🇵 Japan 24", true},
		{"JP", "🇯🇵 Japan Premium 01", false},
		{"SG", "🇸🇬 Singapore 09", true},
		{"HK", "🇭🇰 Hong Kong 01", true},
		{"TW", "🇨🇳 Taiwan 04", true},
		{"KR", "🇰🇷 Korea 02", true},
		{"NON_PREMIUM", "🇺🇸 USA Los Angeles 05 Direct Google", true},
		{"NON_PREMIUM", "剩余流量：100 GB", false},
		{"NON_PREMIUM", "🇷🇺 Russia 01", false},
		{"NON_PREMIUM", "🇺🇸 USA Premium 01", false},
	}
	for _, tc := range cases {
		pat := spec.RegionFilters[tc.region]
		got, err := matchRegionFilter(pat, tc.node)
		if err != nil {
			t.Fatalf("%s regex error: %v", tc.region, err)
		}
		if got != tc.want {
			t.Errorf("region=%s node=%q: got %v, want %v", tc.region, tc.node, got, tc.want)
		}
	}
}

func TestParseTemplateProxyGroupsParityWithSpec(t *testing.T) {
	specPath := filepath.Join("..", "..", "routing_spec.json")
	distDir := filepath.Join("..", "..", "dist")
	var spec routingSpec
	if err := readJSONFile(specPath, &spec); err != nil {
		t.Fatalf("read routing_spec.json: %v", err)
	}
	_, specTypes, specFilters, specDefaults, err := buildProxyGroupsSection(&spec, "Full")
	if err != nil {
		t.Fatalf("buildProxyGroupsSection failed: %v", err)
	}
	tplLines, tplTypes, tplFilters, tplDefaults, err := parseTemplateProxyGroups(distDir, "Full")
	if err != nil {
		t.Fatalf("parseTemplateProxyGroups failed: %v", err)
	}
	if !reflect.DeepEqual(tplTypes, specTypes) {
		t.Fatalf("groupTypes mismatch:\n template=%v\n spec=%v", tplTypes, specTypes)
	}
	if !reflect.DeepEqual(tplFilters, specFilters) {
		t.Fatalf("usedFilters mismatch:\n template=%v\n spec=%v", tplFilters, specFilters)
	}
	if !reflect.DeepEqual(tplDefaults, specDefaults) {
		t.Fatalf("groupDefaults mismatch:\n template=%v\n spec=%v", tplDefaults, specDefaults)
	}
	if len(tplTypes) != len(specTypes) || len(tplTypes) < 36 {
		t.Fatalf("expected >= 36 proxy groups matching spec (%d), got %d", len(specTypes), len(tplTypes))
	}
	for gid, want := range map[string]string{"Anthropic": "JP", "RedotPay": "TW", "Duolingo": "DIRECT"} {
		if tplDefaults[gid] != want {
			t.Fatalf("groupDefaults[%s]: got %q, want %q", gid, tplDefaults[gid], want)
		}
	}
	foundUse := false
	for _, ln := range tplLines {
		if ln == "    use: [Full]" {
			foundUse = true
			break
		}
	}
	if !foundUse {
		t.Fatal("expected rewritten '    use: [Full]' line in template proxy-groups")
	}
}

func TestIndependentStartupYAMLPatching(t *testing.T) {
	dir := t.TempDir()
	distDir := filepath.Join("..", "..", "dist")
	ruleLines, behaviors, targets, err := parseTemplateRulesAndProviders(distDir)
	if err != nil {
		t.Fatalf("parseTemplateRulesAndProviders: %v", err)
	}
	startupPath := filepath.Join(dir, "yaml_bak", "active_profile.yaml")
	startupSrc := "port: 7890\nrouting-mark: 255\nproxy-providers:\n  Full:\n    type: http\n    url: https://example.invalid/sub\nproxy-groups:\n  - name: Old\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,DIRECT\nrule-providers:\n  Old:\n    type: http\n"
	if err := atomicWriteText(startupPath, startupSrc); err != nil {
		t.Fatal(err)
	}
	c := &migrateConfig{
		startupYAML: startupPath,
		distDir:     distDir,
	}
	out, err := buildCandidateStartup(c, nil, ruleLines, behaviors, targets)
	if err != nil {
		t.Fatalf("buildCandidateStartup failed: %v", err)
	}
	_, secs := splitTopLevelSections(out)
	if p, err := getScalarInt(secs, "port", 0); err != nil || p != 7890 {
		t.Fatalf("startup port should stay 7890, got %d (%v)", p, err)
	}
	if rm, err := getScalarInt(secs, "routing-mark", 0); err != nil || rm != 255 {
		t.Fatalf("startup routing-mark should stay 255, got %d (%v)", rm, err)
	}
	if !getStoreSelected(secs) {
		t.Fatal("startup store-selected should be enabled")
	}
}

func TestSyncLocalHooksFromDist(t *testing.T) {
	dir := t.TempDir()
	distDir := filepath.Join(dir, "dist")
	rulesDir := filepath.Join(dir, "workdir", "rules")
	src := filepath.Join(distDir, "mihomo", "Local_Direct.list")
	if err := atomicWriteText(src, "DOMAIN-SUFFIX,nas.local\n"); err != nil {
		t.Fatal(err)
	}
	changed, err := syncRuleFiles(distDir, rulesDir, []string{"Local_Direct", "Local_Proxy"}, true)
	if err != nil {
		t.Fatalf("syncRuleFiles failed: %v", err)
	}
	if len(changed) != 2 {
		t.Fatalf("expected 2 changed local hooks, got %v", changed)
	}
	got, err := os.ReadFile(filepath.Join(rulesDir, "Local_Direct.list"))
	if err != nil || string(got) != "DOMAIN-SUFFIX,nas.local\n" {
		t.Fatalf("unexpected Local_Direct content: %q err=%v", string(got), err)
	}
	// Update source and verify syncLocalFromDist=true updates destination
	if err := atomicWriteText(src, "DOMAIN-SUFFIX,nas2.local\n"); err != nil {
		t.Fatal(err)
	}
	changed2, err := syncRuleFiles(distDir, rulesDir, []string{"Local_Direct", "Local_Proxy"}, true)
	if err != nil {
		t.Fatalf("second syncRuleFiles failed: %v", err)
	}
	if !reflect.DeepEqual(changed2, []string{"Local_Direct"}) {
		t.Fatalf("expected only Local_Direct changed, got %v", changed2)
	}
}

func TestCheckRuntimeFieldsMatch(t *testing.T) {
	_, secs := splitTopLevelSections("mixed-port: 23456\nrouting-mark: 255\n")
	live := map[string]any{"mixed-port": float64(23456), "routing-mark": float64(0)}
	if err := checkRuntimeFieldsMatch(secs, live); err == nil {
		t.Fatal("expected routing-mark mismatch error")
	}
	live["routing-mark"] = float64(255)
	if err := checkRuntimeFieldsMatch(secs, live); err != nil {
		t.Fatalf("unexpected mismatch: %v", err)
	}
}

func TestFileLockContention(t *testing.T) {
	dir := t.TempDir()
	lp := filepath.Join(dir, "migrator.lock")
	l1, err := acquireLock(lp)
	if err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	if _, err := acquireLock(lp); err == nil {
		t.Fatal("expected second lock to fail")
	}
	l1.release()
	l2, err := acquireLock(lp)
	if err != nil {
		t.Fatalf("lock after release failed: %v", err)
	}
	l2.release()
}

func TestPutConfigsErrorClassification(t *testing.T) {
	s500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"boom"}`))
	}))
	defer s500.Close()
	c1 := newControllerClient(s500.URL, "")
	err := c1.putConfigs("x.yaml", false)
	if err == nil || errors.Is(err, ErrAmbiguousApply) {
		t.Fatalf("expected non-ambiguous HTTP 500 error, got %v", err)
	}

	sDrop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, _, _ := hj.Hijack()
		_ = conn.Close()
	}))
	defer sDrop.Close()
	c2 := newControllerClient(sDrop.URL, "")
	err2 := c2.putConfigs("x.yaml", false)
	if !errors.Is(err2, ErrAmbiguousApply) {
		t.Fatalf("expected ErrAmbiguousApply on abrupt drop, got %v", err2)
	}
}

func TestParseManifestChecksumsRejectsBadEntry(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manifest_checksums.txt"), []byte("badline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseManifestChecksums(dir); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestDetectLayoutDetectsMissingGroups(t *testing.T) {
	distDir := filepath.Join("..", "..", "dist")
	expectedProviders := expectedTemplateProviders(distDir)
	expectedGroups := expectedTemplateGroups(distDir)
	if len(expectedProviders) < 46 || len(expectedGroups) < 36 {
		t.Fatalf("unexpected template sizes: providers=%d groups=%d", len(expectedProviders), len(expectedGroups))
	}
	providers := make(map[string]ruleProviderInfo, len(expectedProviders))
	for nm := range expectedProviders {
		providers[nm] = ruleProviderInfo{Name: nm, VehicleType: "File", Format: "TextRule"}
	}
	proxies := make(map[string]proxyInfo, len(expectedGroups))
	for gid := range expectedGroups {
		proxies[gid] = proxyInfo{Type: "Selector"}
	}
	if got := detectLayout(providers, expectedProviders, proxies, expectedGroups); got != "RULEHUB_FILE" {
		t.Fatalf("expected RULEHUB_FILE with full providers+groups, got %s", got)
	}
	delete(proxies, "RedotPay")
	if got := detectLayout(providers, expectedProviders, proxies, expectedGroups); got != "RULEHUB_OUTDATED" {
		t.Fatalf("expected RULEHUB_OUTDATED when a proxy-group is missing, got %s", got)
	}
}
