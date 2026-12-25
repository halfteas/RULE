package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	startupSrc := "port: 7890\nrouting-mark: 255\nprofile:\n  store-selected: true\n  store-fake-ip: false\nproxy-providers:\n  Full:\n    type: http\n    url: https://example.invalid/sub\nproxy-groups:\n  - name: Old\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,DIRECT\nrule-providers:\n  Old:\n    type: http\n"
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
	for _, sec := range secs {
		if sec.key == "profile" {
			t.Fatalf("startup yaml_bak must strip profile: so Magic Catling head.yaml owns it:\n%s", out)
		}
	}
}

func TestBuildMigratedYAMLNeverInjectsProfile(t *testing.T) {
	distDir := filepath.Join("..", "..", "dist")
	ruleLines, behaviors, targets, err := parseTemplateRulesAndProviders(distDir)
	if err != nil {
		t.Fatalf("parseTemplateRulesAndProviders: %v", err)
	}

	withoutProfile := "port: 7890\nproxy-providers:\n  Full:\n    type: http\n    url: https://example.invalid/sub\nrules:\n  - MATCH,DIRECT\n"
	outNoProf, _, _, _, err := buildMigratedYAML(withoutProfile, nil, distDir, ruleLines, behaviors, targets, "Full", false)
	if err != nil {
		t.Fatalf("buildMigratedYAML without profile failed: %v", err)
	}
	_, secsNoProf := splitTopLevelSections(outNoProf)
	for _, sec := range secsNoProf {
		if sec.key == "profile" {
			t.Fatalf("buildMigratedYAML(..., false) must not inject synthetic profile:\n%s", outNoProf)
		}
	}

	withProfile := "port: 7890\nprofile:\n  store-fake-ip: true\nproxy-providers:\n  Full:\n    type: http\n    url: https://example.invalid/sub\nrules:\n  - MATCH,DIRECT\n"
	outKeep, _, _, _, err := buildMigratedYAML(withProfile, nil, distDir, ruleLines, behaviors, targets, "Full", false)
	if err != nil {
		t.Fatalf("buildMigratedYAML preserve profile failed: %v", err)
	}
	_, secsKeep := splitTopLevelSections(outKeep)
	profCount := 0
	for _, sec := range secsKeep {
		if sec.key == "profile" {
			profCount++
			want := []string{"profile:", "  store-fake-ip: true"}
			if !reflect.DeepEqual(sec.lines, want) {
				t.Fatalf("expected existing profile section preserved verbatim %v, got %v", want, sec.lines)
			}
		}
	}
	if profCount != 1 {
		t.Fatalf("expected exactly 1 profile section, got %d:\n%s", profCount, outKeep)
	}

	outStrip, _, _, _, err := buildMigratedYAML(withProfile, nil, distDir, ruleLines, behaviors, targets, "Full", true)
	if err != nil {
		t.Fatalf("buildMigratedYAML strip profile failed: %v", err)
	}
	_, secsStrip := splitTopLevelSections(outStrip)
	for _, sec := range secsStrip {
		if sec.key == "profile" {
			t.Fatalf("buildMigratedYAML(..., true) must strip profile:\n%s", outStrip)
		}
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

func TestCheckDuplicateTopLevelKeysAndHeadOverlap(t *testing.T) {
	dupYAML := "port: 7890\nprofile:\n  store-selected: false\nrules:\n  - MATCH,DIRECT\nprofile:\n  store-fake-ip: true\n"
	dups := checkDuplicateTopLevelKeys(dupYAML)
	if !reflect.DeepEqual(dups, []string{"profile"}) {
		t.Fatalf("expected duplicate [profile], got %v", dups)
	}

	base := "proxy-providers:\n  Full:\n    type: http\nprofile:\n  store-selected: false\ndns:\n  enable: true\n"
	head := "profile:\n  store-fake-ip: true\ndns:\n  enable: true\n"
	overlaps := findTopLevelKeyOverlaps(base, head)
	if !reflect.DeepEqual(overlaps, []string{"dns", "profile"}) {
		t.Fatalf("expected overlaps [dns profile], got %v", overlaps)
	}

	cleaned, removed := stripTopLevelKeys(base, map[string]bool{"profile": true})
	if !reflect.DeepEqual(removed, []string{"profile"}) {
		t.Fatalf("expected removed [profile], got %v", removed)
	}
	if strings.Contains(cleaned, "\nprofile:") || strings.HasPrefix(cleaned, "profile:") {
		t.Fatalf("profile section should be stripped:\n%s", cleaned)
	}
	if rem := findTopLevelKeyOverlaps(cleaned, head); !reflect.DeepEqual(rem, []string{"dns"}) {
		t.Fatalf("expected remaining overlap [dns], got %v", rem)
	}
}

func TestBuildCandidateStartupRejectsHeadOverlap(t *testing.T) {
	dir := t.TempDir()
	distDir := filepath.Join("..", "..", "dist")
	ruleLines, behaviors, targets, err := parseTemplateRulesAndProviders(distDir)
	if err != nil {
		t.Fatalf("parseTemplateRulesAndProviders: %v", err)
	}
	headPath := filepath.Join(dir, "yaml_basic", "head.yaml")
	if err := atomicWriteText(headPath, "profile:\n  store-fake-ip: true\ndns:\n  enable: true\n"); err != nil {
		t.Fatal(err)
	}
	startupPath := filepath.Join(dir, "yaml_bak", "active_profile.yaml")
	cleanSrc := "port: 7890\nprofile:\n  store-selected: true\nproxy-providers:\n  Full:\n    type: http\n    url: https://example.invalid/sub\nrules:\n  - MATCH,DIRECT\n"
	if err := atomicWriteText(startupPath, cleanSrc); err != nil {
		t.Fatal(err)
	}
	c := &migrateConfig{startupYAML: startupPath, distDir: distDir}
	if _, err := buildCandidateStartup(c, nil, ruleLines, behaviors, targets); err != nil {
		t.Fatalf("expected clean startup with profile stripped to pass head.yaml check, got: %v", err)
	}

	overlapSrc := "port: 7890\ndns:\n  enable: true\nproxy-providers:\n  Full:\n    type: http\n    url: https://example.invalid/sub\nrules:\n  - MATCH,DIRECT\n"
	if err := atomicWriteText(startupPath, overlapSrc); err != nil {
		t.Fatal(err)
	}
	if _, err := buildCandidateStartup(c, nil, ruleLines, behaviors, targets); err == nil || !strings.Contains(err.Error(), "dns") {
		t.Fatalf("expected overlap error mentioning dns, got: %v", err)
	}
}

func TestSanitizeStartupStripsProfileAndDryRun(t *testing.T) {
	dir := t.TempDir()
	headPath := filepath.Join(dir, "yaml_basic", "head.yaml")
	if err := atomicWriteText(headPath, "profile:\n  store-fake-ip: true\n"); err != nil {
		t.Fatal(err)
	}
	startupPath := filepath.Join(dir, "yaml_bak", "NX_TEST.yaml")
	orig := "port: 7890\nprofile:\n  store-selected: false\n  store-fake-ip: false\nrules:\n  - MATCH,DIRECT\n"
	if err := atomicWriteText(startupPath, orig); err != nil {
		t.Fatal(err)
	}
	cDry := &migrateConfig{
		startupYAML: startupPath,
		backupDir:   filepath.Join(dir, "backup"),
		dryRun:      true,
	}
	resDry, err := cmdSanitizeStartup(cDry)
	if err != nil {
		t.Fatalf("dry-run sanitize failed: %v", err)
	}
	if changed, _ := resDry["changed"].(bool); !changed {
		t.Fatalf("expected dry-run changed=true, got %v", resDry)
	}
	gotAfterDry, _ := os.ReadFile(startupPath)
	if string(gotAfterDry) != orig {
		t.Fatal("dry-run must not modify startup_yaml")
	}

	cApply := &migrateConfig{
		startupYAML: startupPath,
		backupDir:   filepath.Join(dir, "backup"),
		dryRun:      false,
	}
	resApply, err := cmdSanitizeStartup(cApply)
	if err != nil {
		t.Fatalf("apply sanitize failed: %v", err)
	}
	if changed, _ := resApply["changed"].(bool); !changed {
		t.Fatalf("expected apply changed=true, got %v", resApply)
	}
	bak, err := os.ReadFile(startupPath + ".pre_sanitize.bak")
	if err != nil || string(bak) != orig {
		t.Fatalf("expected .pre_sanitize.bak matching original, err=%v", err)
	}
	after, _ := os.ReadFile(startupPath)
	if strings.Contains(string(after), "profile:") {
		t.Fatalf("expected profile: removed after sanitize:\n%s", string(after))
	}
}
