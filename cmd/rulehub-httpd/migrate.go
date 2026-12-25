package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const expectedMihomoVersion = "v1.19.34"

type migrateConfig struct {
	workdir               string
	activeYAML            string
	startupYAML           string
	distDir               string
	client                *controllerClient
	mihomoBin             string
	backupDir             string
	specPath              string
	verifyCmd             string
	dryRun                bool
	forceAfterManualCheck bool
}

type ruleProviderInfo struct {
	Name        string `json:"name"`
	Behavior    string `json:"behavior"`
	VehicleType string `json:"vehicleType"`
	Format      string `json:"format"`
	RuleCount   int    `json:"ruleCount"`
}

type proxyInfo struct {
	Type string   `json:"type"`
	Now  string   `json:"now"`
	All  []string `json:"all"`
}

type liveState struct {
	version   string
	configs   map[string]any
	proxies   map[string]proxyInfo
	providers map[string]ruleProviderInfo
	ruleCount int
	layout    string
	selectors map[string]string
}

type fileLock struct {
	path string
}

func acquireLock(path string) (*fileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("Lockfile busy: %s (another operation in progress or stale lock)", path)
		}
		return nil, err
	}
	_, _ = fmt.Fprintf(f, "pid=%d ts=%d\n", os.Getpid(), time.Now().Unix())
	_ = f.Close()
	return &fileLock{path: path}, nil
}

func (l *fileLock) release() {
	if l != nil {
		_ = os.Remove(l.path)
	}
}

func pendingMarker(backupDir string) string { return filepath.Join(backupDir, "pending_verify") }
func backupFolder(backupDir string) string  { return filepath.Join(backupDir, "pre_migration") }
func stateFile(backupDir string) string     { return filepath.Join(backupDir, "state.json") }

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func resolveAutoStartupYAML(activeYAML string) string {
	if activeYAML == "" {
		return ""
	}
	dir := filepath.Dir(activeYAML)
	if filepath.Base(dir) != "yaml_use" {
		return ""
	}
	cand := filepath.Join(filepath.Dir(dir), "yaml_bak", filepath.Base(activeYAML))
	if isRegularNonSymlink(cand) {
		return cand
	}
	return ""
}

func expectedTemplateProviders(distDir string) map[string]bool {
	if distDir == "" {
		return nil
	}
	_, behaviors, _, err := parseTemplateRulesAndProviders(distDir)
	if err != nil || len(behaviors) == 0 {
		return nil
	}
	out := make(map[string]bool, len(behaviors))
	for nm := range behaviors {
		out[nm] = true
	}
	return out
}

func expectedTemplateGroups(distDir string) map[string]bool {
	if distDir == "" {
		return nil
	}
	_, groupTypes, _, _, err := parseTemplateProxyGroups(distDir, "Full")
	if err != nil || len(groupTypes) == 0 {
		return nil
	}
	out := make(map[string]bool, len(groupTypes))
	for nm := range groupTypes {
		out[nm] = true
	}
	return out
}

func detectLayout(
	providers map[string]ruleProviderInfo,
	expectedProviders map[string]bool,
	proxies map[string]proxyInfo,
	expectedGroups map[string]bool,
) string {
	_, hasLocal := providers["Local_Direct"]
	_, hasMeta := providers["Meta"]
	_, hasWise := providers["Wise"]
	if hasLocal && hasMeta && hasWise {
		for _, p := range providers {
			if p.VehicleType != "File" {
				return "RULEHUB_NONFILE"
			}
		}
		if len(expectedProviders) > 0 {
			if len(providers) != len(expectedProviders) {
				return "RULEHUB_OUTDATED"
			}
			for nm := range expectedProviders {
				if _, ok := providers[nm]; !ok {
					return "RULEHUB_OUTDATED"
				}
			}
		} else if len(providers) < 46 {
			return "LEGACY"
		}
		if len(expectedGroups) > 0 {
			for gid := range expectedGroups {
				if _, ok := proxies[gid]; !ok {
					return "RULEHUB_OUTDATED"
				}
			}
		}
		return "RULEHUB_FILE"
	}
	return "LEGACY"
}

func selectorMap(proxies map[string]proxyInfo) map[string]string {
	out := map[string]string{}
	for k, v := range proxies {
		if v.Type == "Selector" {
			out[k] = v.Now
		}
	}
	return out
}

func cfgInt(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}

func gate1InspectLive(client *controllerClient, expectedProviders, expectedGroups map[string]bool) (*liveState, error) {
	var ver struct {
		Version string `json:"version"`
	}
	if _, err := client.requestJSON("GET", "/version", nil, &ver); err != nil {
		return nil, err
	}
	if ver.Version != expectedMihomoVersion {
		return nil, fmt.Errorf("unsupported Mihomo version %q (expected %q)", ver.Version, expectedMihomoVersion)
	}
	var cfg map[string]any
	if _, err := client.requestJSON("GET", "/configs", nil, &cfg); err != nil {
		return nil, err
	}
	if mode, _ := cfg["mode"].(string); mode != "rule" {
		return nil, fmt.Errorf("Mihomo mode must be 'rule', got %q", mode)
	}
	var pxWrap struct {
		Proxies map[string]proxyInfo `json:"proxies"`
	}
	if _, err := client.requestJSON("GET", "/proxies", nil, &pxWrap); err != nil {
		return nil, err
	}
	var rpWrap struct {
		Providers map[string]ruleProviderInfo `json:"providers"`
	}
	if _, err := client.requestJSON("GET", "/providers/rules", nil, &rpWrap); err != nil {
		return nil, err
	}
	var rlWrap struct {
		Rules []any `json:"rules"`
	}
	if _, err := client.requestJSON("GET", "/rules", nil, &rlWrap); err != nil {
		return nil, err
	}
	return &liveState{
		version:   ver.Version,
		configs:   cfg,
		proxies:   pxWrap.Proxies,
		providers: rpWrap.Providers,
		ruleCount: len(rlWrap.Rules),
		layout:    detectLayout(rpWrap.Providers, expectedProviders, pxWrap.Proxies, expectedGroups),
		selectors: selectorMap(pxWrap.Proxies),
	}, nil
}

func checkRuntimeFieldsMatch(sections []yamlSection, liveCfg map[string]any) error {
	var mismatches []string
	for _, k := range portKeys {
		yv, err := getScalarInt(sections, k, 0)
		if err != nil {
			return err
		}
		lv := cfgInt(liveCfg, k)
		if yv != lv {
			mismatches = append(mismatches, fmt.Sprintf("%s: yaml=%d vs live=%d", k, yv, lv))
		}
	}
	if len(mismatches) > 0 {
		msg := "runtime field mismatch between active_yaml and live /configs: "
		for i, s := range mismatches {
			if i > 0 {
				msg += ", "
			}
			msg += s
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func collectProviderNodeNames(client *controllerClient, providerName string, proxies map[string]proxyInfo) []string {
	var pp struct {
		Providers map[string]struct {
			Proxies []struct {
				Name string `json:"name"`
			} `json:"proxies"`
		} `json:"providers"`
	}
	if _, err := client.requestJSON("GET", "/providers/proxies", nil, &pp); err == nil {
		if prov, ok := pp.Providers[providerName]; ok && len(prov.Proxies) > 0 {
			out := make([]string, 0, len(prov.Proxies))
			for _, x := range prov.Proxies {
				if x.Name != "" {
					out = append(out, x.Name)
				}
			}
			return out
		}
	}
	if px, ok := proxies["Proxies"]; ok {
		return px.All
	}
	return nil
}

func checkRegionFiltersKeepSelected(liveSelectors, usedFilters map[string]string, availableNodes []string) error {
	avail := map[string]bool{}
	for _, n := range availableNodes {
		avail[n] = true
	}
	var missing []string
	for gid, pattern := range usedFilters {
		if gid == "Proxies" {
			continue
		}
		sel := liveSelectors[gid]
		if sel == "" {
			continue
		}
		if !avail[sel] {
			missing = append(missing, fmt.Sprintf("%s: selected node %q not in live proxy-provider", gid, sel))
			continue
		}
		ok, err := matchRegionFilter(pattern, sel)
		if err != nil {
			return fmt.Errorf("invalid region regex for %s: %w", gid, err)
		}
		if !ok {
			missing = append(missing, fmt.Sprintf("%s: selected node %q does not match new filter %q", gid, sel, pattern))
		}
	}
	if len(missing) > 0 {
		msg := "region filter would drop live selected node(s): "
		for i, s := range missing {
			if i > 0 {
				msg += "; "
			}
			msg += s
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func runMihomoTest(mihomoBin, workdir, yamlPath string) (bool, float64, string) {
	if mihomoBin == "" {
		return false, 0, "mihomo binary path not found (pass -mihomo-bin)"
	}
	t0 := time.Now()
	cmd := exec.Command(mihomoBin, "-t", "-d", workdir, "-f", yamlPath)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	ms := float64(time.Since(t0).Microseconds()) / 1000.0
	return err == nil, ms, out.String()
}

func syncRuleFiles(distDir, rulesDir string, names []string, syncLocalFromDist bool) ([]string, error) {
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		return nil, err
	}
	var changed []string
	for _, nm := range names {
		dst := filepath.Join(rulesDir, nm+".list")
		if localHookNames[nm] {
			src := filepath.Join(distDir, "mihomo", nm+".list")
			if isRegularNonSymlink(src) {
				srcBytes, err := os.ReadFile(src)
				if err != nil {
					return nil, err
				}
				need := !fileExists(dst)
				if !need && syncLocalFromDist {
					if isRegularNonSymlink(dst) {
						dstBytes, rerr := os.ReadFile(dst)
						if rerr != nil || sha256Bytes(dstBytes) != sha256Bytes(srcBytes) {
							need = true
						}
					} else {
						return nil, fmt.Errorf("unsafe local hook destination: %s", dst)
					}
				}
				if need {
					if err := atomicWriteBytes(dst, srcBytes); err != nil {
						return nil, err
					}
					changed = append(changed, nm)
				}
				continue
			}
			if !fileExists(dst) {
				if err := atomicWriteText(dst, "# empty\n"); err != nil {
					return nil, err
				}
				changed = append(changed, nm)
			}
			continue
		}
		src := filepath.Join(distDir, "mihomo", nm+".list")
		srcBytes, err := os.ReadFile(src)
		if err != nil {
			return nil, err
		}
		need := true
		if isRegularNonSymlink(dst) {
			if dstBytes, err := os.ReadFile(dst); err == nil && sha256Bytes(dstBytes) == sha256Bytes(srcBytes) {
				need = false
			}
		}
		if need {
			if err := atomicWriteBytes(dst, srcBytes); err != nil {
				return nil, err
			}
			changed = append(changed, nm)
		}
	}
	return changed, nil
}

func mirrorLocalHooksToWorkdir(distDir, workdir string) error {
	if workdir == "" {
		return nil
	}
	rulesDir := filepath.Join(workdir, "rules")
	if !dirExists(rulesDir) {
		return nil
	}
	names := make([]string, 0, len(localHookNames))
	for nm := range localHookNames {
		names = append(names, nm)
	}
	sort.Strings(names)
	_, err := syncRuleFiles(distDir, rulesDir, names, true)
	return err
}

func createImmutableBackup(c *migrateConfig, live *liveState) error {
	bdir := backupFolder(c.backupDir)
	if fileExists(filepath.Join(bdir, "active.yaml")) {
		return nil
	}
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		return err
	}
	activeBytes, err := os.ReadFile(c.activeYAML)
	if err != nil {
		return err
	}
	if err := atomicWriteBytes(filepath.Join(bdir, "active.yaml"), activeBytes); err != nil {
		return err
	}
	checksums := map[string]string{"active.yaml": sha256Bytes(activeBytes)}
	if c.startupYAML != "" && fileExists(c.startupYAML) {
		stBytes, err := os.ReadFile(c.startupYAML)
		if err != nil {
			return err
		}
		if err := atomicWriteBytes(filepath.Join(bdir, "startup.yaml"), stBytes); err != nil {
			return err
		}
		checksums["startup.yaml"] = sha256Bytes(stBytes)
	}
	if err := writeJSONFile(filepath.Join(bdir, "selections.json"), live.selectors); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(bdir, "configs.json"), live.configs); err != nil {
		return err
	}
	var pnames []string
	for k := range live.providers {
		pnames = append(pnames, k)
	}
	sort.Strings(pnames)
	if err := writeJSONFile(filepath.Join(bdir, "providers_meta.json"), map[string]any{
		"count": len(live.providers),
		"names": pnames,
	}); err != nil {
		return err
	}
	return writeJSONFile(filepath.Join(bdir, "checksums.json"), checksums)
}

func verifyPostMigration(
	c *migrateConfig,
	legacyCfg map[string]any,
	legacySel map[string]string,
	newGroupTypes map[string]string,
	groupDefaults map[string]string,
	expectedTotal int,
	expectedCounts map[string]int,
) error {
	var cfg map[string]any
	if _, err := c.client.requestJSON("GET", "/configs", nil, &cfg); err != nil {
		return err
	}
	if mode, _ := cfg["mode"].(string); mode != "rule" {
		return fmt.Errorf("post-check: mode changed to %q", mode)
	}
	for _, k := range portKeys {
		if cfgInt(cfg, k) != cfgInt(legacyCfg, k) {
			return fmt.Errorf("post-check: runtime field %q drifted (%d -> %d)", k, cfgInt(legacyCfg, k), cfgInt(cfg, k))
		}
	}

	var rpWrap struct {
		Providers map[string]ruleProviderInfo `json:"providers"`
	}
	if _, err := c.client.requestJSON("GET", "/providers/rules", nil, &rpWrap); err != nil {
		return err
	}
	if len(rpWrap.Providers) != expectedTotal {
		return fmt.Errorf("post-check: expected %d rule-providers, got %d", expectedTotal, len(rpWrap.Providers))
	}
	for nm, info := range rpWrap.Providers {
		if info.VehicleType != "File" || info.Format != "TextRule" {
			return fmt.Errorf("post-check: provider %s bad vehicle/format: %s/%s", nm, info.VehicleType, info.Format)
		}
		if exp, ok := expectedCounts[nm]; ok {
			if info.RuleCount != exp || info.RuleCount <= 0 {
				return fmt.Errorf("post-check: provider %s ruleCount=%d (expected %d)", nm, info.RuleCount, exp)
			}
		}
	}

	var pxWrap struct {
		Proxies map[string]proxyInfo `json:"proxies"`
	}
	if _, err := c.client.requestJSON("GET", "/proxies", nil, &pxWrap); err != nil {
		return err
	}
	liveSel := selectorMap(pxWrap.Proxies)
	var missingGroups []string
	for gid := range newGroupTypes {
		if _, ok := pxWrap.Proxies[gid]; !ok {
			missingGroups = append(missingGroups, gid)
		}
	}
	if len(missingGroups) > 0 {
		sort.Strings(missingGroups)
		return fmt.Errorf("post-check: missing proxy-groups after reload: %v", missingGroups)
	}
	var drifted []string
	for gid, oldVal := range legacySel {
		if newGroupTypes[gid] == "select" && liveSel[gid] != oldVal {
			drifted = append(drifted, fmt.Sprintf("%s: %q -> %q", gid, oldVal, liveSel[gid]))
		}
	}
	if len(drifted) > 0 {
		return fmt.Errorf("post-check: selection drift detected: %v", drifted)
	}
	for gid, expDef := range groupDefaults {
		if _, existed := legacySel[gid]; existed {
			continue
		}
		if liveSel[gid] != expDef {
			return fmt.Errorf("post-check: new group %s expected %q, got %q", gid, expDef, liveSel[gid])
		}
	}

	if c.verifyCmd != "" {
		out, err := runShellCommand(c.verifyCmd)
		if err != nil {
			if len(out) > 240 {
				out = out[:240]
			}
			return fmt.Errorf("post-check verify-cmd failed (%v): %s", err, out)
		}
	}
	return nil
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func performRollback(c *migrateConfig, restoreStartup bool) (map[string]any, error) {
	bdir := backupFolder(c.backupDir)
	bakActive := filepath.Join(bdir, "active.yaml")
	bakChk := filepath.Join(bdir, "checksums.json")
	if !fileExists(bakActive) || !fileExists(bakChk) {
		return nil, fmt.Errorf("no valid pre_migration backup found in %s", bdir)
	}
	var chk map[string]string
	if err := readJSONFile(bakChk, &chk); err != nil {
		return nil, err
	}
	activeBytes, err := os.ReadFile(bakActive)
	if err != nil {
		return nil, err
	}
	if sha256Bytes(activeBytes) != chk["active.yaml"] {
		return nil, fmt.Errorf("backup active.yaml SHA-256 verification failed")
	}
	if err := atomicWriteBytes(c.activeYAML, activeBytes); err != nil {
		return nil, err
	}
	if err := c.client.putConfigs(c.activeYAML, false); err != nil {
		return nil, err
	}

	startupRestored := false
	if restoreStartup && c.startupYAML != "" && fileExists(filepath.Join(bdir, "startup.yaml")) {
		stBytes, err := os.ReadFile(filepath.Join(bdir, "startup.yaml"))
		if err != nil {
			return nil, err
		}
		if sha256Bytes(stBytes) != chk["startup.yaml"] {
			return nil, fmt.Errorf("backup startup.yaml SHA-256 verification failed")
		}
		if err := atomicWriteBytes(c.startupYAML, stBytes); err != nil {
			return nil, err
		}
		startupRestored = true
	}

	bakSel := filepath.Join(bdir, "selections.json")
	if fileExists(bakSel) {
		var saved map[string]string
		if err := readJSONFile(bakSel, &saved); err != nil {
			return nil, err
		}
		var pxWrap struct {
			Proxies map[string]proxyInfo `json:"proxies"`
		}
		if _, err := c.client.requestJSON("GET", "/proxies", nil, &pxWrap); err != nil {
			return nil, err
		}
		for gid, member := range saved {
			info, ok := pxWrap.Proxies[gid]
			if ok && info.Type == "Selector" && containsStr(info.All, member) {
				if err := c.client.selectProxy(gid, member); err != nil {
					return nil, err
				}
			}
		}
	}

	var rpWrap struct {
		Providers map[string]ruleProviderInfo `json:"providers"`
	}
	if _, err := c.client.requestJSON("GET", "/providers/rules", nil, &rpWrap); err != nil {
		return nil, err
	}
	gotCnt := len(rpWrap.Providers)
	bakMeta := filepath.Join(bdir, "providers_meta.json")
	if fileExists(bakMeta) {
		var meta struct {
			Count int `json:"count"`
		}
		if err := readJSONFile(bakMeta, &meta); err == nil && meta.Count > 0 && gotCnt != meta.Count {
			return nil, fmt.Errorf("rollback verification failed: providers=%d, expected=%d", gotCnt, meta.Count)
		}
	}
	return map[string]any{
		"ok":               true,
		"providers":        gotCnt,
		"startup_restored": startupRestored,
	}, nil
}

func cmdInspect(c *migrateConfig) (map[string]any, error) {
	expected := expectedTemplateProviders(c.distDir)
	expectedGroups := expectedTemplateGroups(c.distDir)
	live, err := gate1InspectLive(c.client, expected, expectedGroups)
	if err != nil {
		return nil, err
	}
	groupCount := 0
	for gid := range expectedGroups {
		if _, ok := live.proxies[gid]; ok {
			groupCount++
		}
	}
	raw, err := os.ReadFile(c.activeYAML)
	if err != nil {
		return nil, err
	}
	_, sections := splitTopLevelSections(string(raw))
	rtErr := checkRuntimeFieldsMatch(sections, live.configs)
	rtErrStr := ""
	if rtErr != nil {
		rtErrStr = rtErr.Error()
	}
	rmYAML, _ := getScalarInt(sections, "routing-mark", 0)
	return map[string]any{
		"ok":                      true,
		"version":                 live.version,
		"mode":                    live.configs["mode"],
		"layout":                  live.layout,
		"provider_count":          len(live.providers),
		"expected_provider_count": len(expected),
		"group_count":             groupCount,
		"expected_group_count":    len(expectedGroups),
		"rule_count":              live.ruleCount,
		"mihomo_bin":           c.mihomoBin,
		"workdir":              c.workdir,
		"active_yaml":          c.activeYAML,
		"startup_yaml":         c.startupYAML,
		"startup_exists":       c.startupYAML != "" && fileExists(c.startupYAML),
		"store_selected_yaml":  getStoreSelected(sections),
		"routing_mark_live":    cfgInt(live.configs, "routing-mark"),
		"routing_mark_yaml":    rmYAML,
		"runtime_fields_match": rtErr == nil,
		"runtime_fields_error": rtErrStr,
		"pending_verify":       fileExists(pendingMarker(c.backupDir)),
		"has_backup":           fileExists(filepath.Join(backupFolder(c.backupDir), "active.yaml")),
		"selectors":            live.selectors,
	}, nil
}

func buildCandidateStartup(c *migrateConfig, spec *routingSpec, ruleLines []string, behaviors map[string]string, targets []ruleTarget) (string, error) {
	if c.startupYAML == "" {
		return "", nil
	}
	if !isRegularNonSymlink(c.startupYAML) {
		return "", fmt.Errorf("missing or non-regular startup_yaml: %s", c.startupYAML)
	}
	stBytes, err := os.ReadFile(c.startupYAML)
	if err != nil {
		return "", err
	}
	stText := string(stBytes)
	_, stSections := splitTopLevelSections(stText)
	stPPNames := getProxyProviderNames(stSections)
	if len(stPPNames) != 1 {
		return "", fmt.Errorf("expected exactly 1 proxy-provider in startup_yaml, found %v", stPPNames)
	}
	candidate, _, _, _, err := buildMigratedYAML(stText, spec, c.distDir, ruleLines, behaviors, targets, stPPNames[0], true)
	if err != nil {
		return "", fmt.Errorf("failed to build candidate startup_yaml: %w", err)
	}
	if dups := checkDuplicateTopLevelKeys(candidate); len(dups) > 0 {
		return "", fmt.Errorf("candidate startup_yaml has duplicate top-level keys: %s", strings.Join(dups, ", "))
	}
	if headPath := resolveMagicCatlingHeadYAML(c.startupYAML); headPath != "" {
		headBytes, herr := os.ReadFile(headPath)
		if herr != nil {
			return "", fmt.Errorf("failed to read Magic Catling head.yaml (%s): %w", headPath, herr)
		}
		if overlaps := findTopLevelKeyOverlaps(candidate, string(headBytes)); len(overlaps) > 0 {
			return "", fmt.Errorf("candidate startup_yaml overlaps with Magic Catling head.yaml keys: %s", strings.Join(overlaps, ", "))
		}
	}
	return candidate, nil
}

func cmdMigrate(c *migrateConfig) (map[string]any, error) {
	pm := pendingMarker(c.backupDir)
	if fileExists(pm) {
		return nil, fmt.Errorf("refusing migrate: unresolved pending_verify marker exists (%s)", pm)
	}
	lock, err := acquireLock(filepath.Join(c.backupDir, "migrator.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.release()

	expected := expectedTemplateProviders(c.distDir)
	expectedGroups := expectedTemplateGroups(c.distDir)
	live, err := gate1InspectLive(c.client, expected, expectedGroups)
	if err != nil {
		return nil, err
	}
	if live.layout != "LEGACY" && live.layout != "RULEHUB_OUTDATED" {
		return nil, fmt.Errorf("refusing migrate: live layout is %s (use 'refresh' for day-to-day updates)", live.layout)
	}

	_, lineCounts, err := verifyMirror(c.distDir, true)
	if err != nil {
		return nil, err
	}
	for lnm := range localHookNames {
		lfp := filepath.Join(c.workdir, "rules", lnm+".list")
		if fileExists(lfp) && !isRegularNonSymlink(lfp) {
			return nil, fmt.Errorf("unsafe local hook file: %s", lfp)
		}
	}

	if !isRegularNonSymlink(c.activeYAML) {
		return nil, fmt.Errorf("Missing or non-regular active_yaml: %s", c.activeYAML)
	}
	activeBytes, err := os.ReadFile(c.activeYAML)
	if err != nil {
		return nil, err
	}
	activeText := string(activeBytes)
	_, sections := splitTopLevelSections(activeText)
	if err := checkRuntimeFieldsMatch(sections, live.configs); err != nil {
		return nil, err
	}
	ppNames := getProxyProviderNames(sections)
	if len(ppNames) != 1 {
		return nil, fmt.Errorf("expected exactly 1 proxy-provider in active_yaml, found %v", ppNames)
	}
	ppName := ppNames[0]

	var spec *routingSpec
	if c.specPath != "" {
		var parsed routingSpec
		if err := readJSONFile(c.specPath, &parsed); err != nil {
			return nil, err
		}
		spec = &parsed
	}
	ruleLines, behaviors, targets, err := parseTemplateRulesAndProviders(c.distDir)
	if err != nil {
		return nil, err
	}
	expectedTotal := len(behaviors)
	if expectedTotal != len(lineCounts)+len(localHookNames) {
		return nil, fmt.Errorf("template provider count (%d) does not match mirror (%d) + local hooks (%d)", expectedTotal, len(lineCounts), len(localHookNames))
	}
	candidateYAML, groupTypes, usedFilters, groupDefaults, err := buildMigratedYAML(activeText, spec, c.distDir, ruleLines, behaviors, targets, ppName, false)
	if err != nil {
		return nil, err
	}
	candidateStartupYAML, err := buildCandidateStartup(c, spec, ruleLines, behaviors, targets)
	if err != nil {
		return nil, err
	}
	availNodes := collectProviderNodeNames(c.client, ppName, live.proxies)
	if err := checkRegionFiltersKeepSelected(live.selectors, usedFilters, availNodes); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(c.backupDir, 0o755); err != nil {
		return nil, err
	}
	stageCandidate := filepath.Join(c.backupDir, "stage_candidate.yaml")
	if err := atomicWriteText(stageCandidate, candidateYAML); err != nil {
		return nil, err
	}
	okT, tMS, tOut := runMihomoTest(c.mihomoBin, c.workdir, stageCandidate)
	if !okT {
		return nil, fmt.Errorf("mihomo -t failed on candidate YAML:\n%s", tOut)
	}
	startupHeadChecked := false
	if candidateStartupYAML != "" {
		if headPath := resolveMagicCatlingHeadYAML(c.startupYAML); headPath != "" {
			headBytes, herr := os.ReadFile(headPath)
			if herr != nil {
				return nil, fmt.Errorf("failed to read Magic Catling head.yaml (%s): %w", headPath, herr)
			}
			mergedText := strings.TrimRight(candidateStartupYAML, "\n") + "\n" + string(headBytes)
			if dups := checkDuplicateTopLevelKeys(mergedText); len(dups) > 0 {
				return nil, fmt.Errorf("simulated startup_yaml + head.yaml merge has duplicate top-level keys: %s", strings.Join(dups, ", "))
			}
			stageMerged := filepath.Join(c.backupDir, "stage_startup_merged.yaml")
			if err := atomicWriteText(stageMerged, mergedText); err != nil {
				return nil, err
			}
			okM, _, mOut := runMihomoTest(c.mihomoBin, c.workdir, stageMerged)
			if !okM {
				return nil, fmt.Errorf("mihomo -t failed on simulated startup_yaml + head.yaml merge:\n%s", mOut)
			}
			startupHeadChecked = true
		}
	}
	if c.dryRun {
		return map[string]any{
			"ok":                   true,
			"dry_run":              true,
			"validate_ms":          tMS,
			"providers_target":     len(behaviors),
			"startup_head_checked": startupHeadChecked,
			"group_source": func() string {
				if spec != nil {
					return "routing_spec"
				}
				return "router_template"
			}(),
			"startup_prepared": candidateStartupYAML != "",
			"mihomo_bin":       c.mihomoBin,
			"workdir":          c.workdir,
			"active_yaml":      c.activeYAML,
			"startup_yaml":     c.startupYAML,
		}, nil
	}

	if err := createImmutableBackup(c, live); err != nil {
		return nil, err
	}

	var allNames []string
	for nm := range behaviors {
		allNames = append(allNames, nm)
	}
	sort.Strings(allNames)
	if _, err := syncRuleFiles(c.distDir, filepath.Join(c.workdir, "rules"), allNames, true); err != nil {
		return nil, err
	}

	// Step B: Atomically write candidate to active_yaml & call PUT /configs EXACTLY ONCE
	if err := atomicWriteText(c.activeYAML, candidateYAML); err != nil {
		return nil, err
	}
	if err := writeJSONFile(pm, map[string]any{
		"phase":  "put_configs_sent",
		"ts":     time.Now().Unix(),
		"target": c.activeYAML,
	}); err != nil {
		return nil, err
	}

	if err := c.client.putConfigs(c.activeYAML, false); err != nil {
		if errors.Is(err, ErrAmbiguousApply) {
			// Leave pending_verify INTACT; do NOT retry or blindly overwrite!
			return nil, err
		}
		// Clean HTTP 4xx/5xx rejection -> clear pending_verify & restore disk active.yaml
		_ = os.Remove(pm)
		if bak, rerr := os.ReadFile(filepath.Join(backupFolder(c.backupDir), "active.yaml")); rerr == nil {
			_ = atomicWriteBytes(c.activeYAML, bak)
		}
		return nil, err
	}

	// Restore preserved selector choices via Mihomo API without injecting a synthetic profile: block
	for gid, member := range live.selectors {
		if gid == "GLOBAL" || groupTypes[gid] != "select" {
			continue
		}
		if err := c.client.selectProxy(gid, member); err != nil {
			_, rbErr := performRollback(c, false)
			_ = os.Remove(pm)
			if rbErr != nil {
				return nil, fmt.Errorf("post-reload selector restore %s=%s failed (%v); AUTO-ROLLBACK ALSO FAILED: %v", gid, member, err, rbErr)
			}
			return nil, fmt.Errorf("post-reload selector restore %s=%s failed (%v); automatically rolled back to previous layout (startup_yaml untouched)", gid, member, err)
		}
	}

	// Step C: Post-check & auto-rollback on clean-204 verification failure
	if err := verifyPostMigration(c, live.configs, live.selectors, groupTypes, groupDefaults, expectedTotal, lineCounts); err != nil {
		_, rbErr := performRollback(c, false)
		_ = os.Remove(pm)
		if rbErr != nil {
			return nil, fmt.Errorf("post-check failed (%v); AUTO-ROLLBACK ALSO FAILED: %v", err, rbErr)
		}
		return nil, fmt.Errorf("post-check failed (%v); automatically rolled back to previous layout (startup_yaml untouched)", err)
	}

	if c.startupYAML != "" && candidateStartupYAML != "" {
		if err := atomicWriteText(c.startupYAML, candidateStartupYAML); err != nil {
			return nil, err
		}
	}
	_ = os.Remove(pm)
	_ = writeJSONFile(stateFile(c.backupDir), map[string]any{
		"status":      "completed",
		"ts":          time.Now().Unix(),
		"providers":   expectedTotal,
		"validate_ms": tMS,
	})
	return map[string]any{
		"ok":                   true,
		"providers":            expectedTotal,
		"validate_ms":          tMS,
		"startup_updated":      c.startupYAML != "" && candidateStartupYAML != "",
		"startup_head_checked": startupHeadChecked,
	}, nil
}

func cmdRefresh(c *migrateConfig) (map[string]any, error) {
	pm := pendingMarker(c.backupDir)
	if fileExists(pm) {
		return nil, fmt.Errorf("refusing refresh: unresolved pending_verify marker exists (%s)", pm)
	}
	lock, err := acquireLock(filepath.Join(c.backupDir, "migrator.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.release()

	expected := expectedTemplateProviders(c.distDir)
	expectedGroups := expectedTemplateGroups(c.distDir)
	live, err := gate1InspectLive(c.client, expected, expectedGroups)
	if err != nil {
		return nil, err
	}
	if live.layout != "RULEHUB_FILE" {
		return nil, fmt.Errorf("refusing refresh: live layout is %s (expected RULEHUB_FILE)", live.layout)
	}

	_, lineCounts, err := verifyMirror(c.distDir, true)
	if err != nil {
		return nil, err
	}
	nameSet := map[string]bool{}
	for nm := range lineCounts {
		nameSet[nm] = true
	}
	for nm := range localHookNames {
		nameSet[nm] = true
	}
	var names []string
	for nm := range nameSet {
		names = append(names, nm)
	}
	sort.Strings(names)
	changed, err := syncRuleFiles(c.distDir, filepath.Join(c.workdir, "rules"), names, true)
	if err != nil {
		return nil, err
	}
	var refreshed []string
	for _, nm := range changed {
		if err := c.client.putRuleProvider(nm); err != nil {
			return nil, err
		}
		refreshed = append(refreshed, nm)
	}
	if len(refreshed) > 0 {
		var rpWrap struct {
			Providers map[string]ruleProviderInfo `json:"providers"`
		}
		if _, err := c.client.requestJSON("GET", "/providers/rules", nil, &rpWrap); err != nil {
			return nil, err
		}
		for _, nm := range refreshed {
			if localHookNames[nm] {
				continue
			}
			got := rpWrap.Providers[nm].RuleCount
			exp := lineCounts[nm]
			if got != exp {
				return nil, fmt.Errorf("refresh verification failed for %s: ruleCount=%d, expected=%d", nm, got, exp)
			}
		}
	}
	if refreshed == nil {
		refreshed = []string{}
	}
	return map[string]any{
		"ok":      true,
		"changed": refreshed,
		"count":   len(refreshed),
	}, nil
}

func cmdRollback(c *migrateConfig) (map[string]any, error) {
	pm := pendingMarker(c.backupDir)
	if fileExists(pm) && !c.forceAfterManualCheck {
		return nil, fmt.Errorf("refusing rollback: unresolved pending_verify marker exists (%s)", pm)
	}
	lock, err := acquireLock(filepath.Join(c.backupDir, "migrator.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.release()

	res, err := performRollback(c, true)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(pm)
	_ = writeJSONFile(stateFile(c.backupDir), map[string]any{
		"status":    "rolled_back",
		"ts":        time.Now().Unix(),
		"providers": res["providers"],
	})
	return res, nil
}

func cmdSanitizeStartup(c *migrateConfig) (map[string]any, error) {
	lock, err := acquireLock(filepath.Join(c.backupDir, "migrator.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.release()

	var activeDups []string
	if c.activeYAML != "" && isRegularNonSymlink(c.activeYAML) {
		if aBytes, rerr := os.ReadFile(c.activeYAML); rerr == nil {
			activeDups = checkDuplicateTopLevelKeys(string(aBytes))
		}
	}
	if activeDups == nil {
		activeDups = []string{}
	}

	if c.startupYAML == "" || !isRegularNonSymlink(c.startupYAML) {
		return nil, fmt.Errorf("missing or non-regular startup_yaml: %s", c.startupYAML)
	}
	stBytes, err := os.ReadFile(c.startupYAML)
	if err != nil {
		return nil, err
	}
	stText := string(stBytes)

	headPath := resolveMagicCatlingHeadYAML(c.startupYAML)
	headText := ""
	if headPath != "" {
		hb, herr := os.ReadFile(headPath)
		if herr != nil {
			return nil, fmt.Errorf("failed to read Magic Catling head.yaml (%s): %w", headPath, herr)
		}
		headText = string(hb)
	}

	cleaned, removedKeys := stripTopLevelKeys(stText, map[string]bool{"profile": true})
	if removedKeys == nil {
		removedKeys = []string{}
	}
	if dups := checkDuplicateTopLevelKeys(cleaned); len(dups) > 0 {
		return nil, fmt.Errorf("startup_yaml still has duplicate top-level keys after sanitization: %s", strings.Join(dups, ", "))
	}

	var remainingOverlaps []string
	if headText != "" {
		remainingOverlaps = findTopLevelKeyOverlaps(cleaned, headText)
		if len(remainingOverlaps) > 0 {
			return nil, fmt.Errorf("startup_yaml still overlaps with head.yaml after stripping profile: %s", strings.Join(remainingOverlaps, ", "))
		}
	}
	if remainingOverlaps == nil {
		remainingOverlaps = []string{}
	}

	var validatedMS float64
	if headText != "" && c.mihomoBin != "" && fileExists(c.mihomoBin) {
		if err := os.MkdirAll(c.backupDir, 0o755); err != nil {
			return nil, err
		}
		mergedText := strings.TrimRight(cleaned, "\n") + "\n" + headText
		if dups := checkDuplicateTopLevelKeys(mergedText); len(dups) > 0 {
			return nil, fmt.Errorf("simulated sanitized merge has duplicate top-level keys: %s", strings.Join(dups, ", "))
		}
		stageMerged := filepath.Join(c.backupDir, "stage_sanitize_merged.yaml")
		if err := atomicWriteText(stageMerged, mergedText); err != nil {
			return nil, err
		}
		okM, ms, mOut := runMihomoTest(c.mihomoBin, c.workdir, stageMerged)
		if !okM {
			return nil, fmt.Errorf("mihomo -t failed on sanitized startup_yaml + head.yaml merge:\n%s", mOut)
		}
		validatedMS = ms
	}

	changed := cleaned != stText
	if changed && !c.dryRun {
		if err := atomicWriteText(c.startupYAML+".pre_sanitize.bak", stText); err != nil {
			return nil, err
		}
		if err := atomicWriteText(c.startupYAML, cleaned); err != nil {
			return nil, err
		}
	}

	return map[string]any{
		"ok":                     true,
		"dry_run":                c.dryRun,
		"startup_yaml":           c.startupYAML,
		"head_yaml":              headPath,
		"changed":                changed,
		"removed_keys":           removedKeys,
		"remaining_overlaps":     remainingOverlaps,
		"active_yaml_duplicates": activeDups,
		"validated_merged_ms":    validatedMS,
	}, nil
}

func emitMigrateJSON(w *os.File, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	_, _ = fmt.Fprintln(w, string(b))
}

func runMigrateCLI(args []string) int {
	if len(args) < 1 {
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": "missing action (inspect|migrate|refresh|rollback|sanitize-startup)"})
		return 1
	}
	action := args[0]
	fs := flag.NewFlagSet("migrate "+action, flag.ContinueOnError)
	workdir := fs.String("workdir", "", "Mihomo working directory (empty or 'auto' to detect)")
	activeYAML := fs.String("active-yaml", "", "Active Mihomo YAML path (empty or 'auto' to detect)")
	startupYAML := fs.String("startup-yaml", "", "Startup Mihomo YAML path (optional, or 'auto')")
	distDir := fs.String("dist", "", "RuleHub dist directory")
	controller := fs.String("controller", "", "Mihomo controller base URL")
	secret := fs.String("secret", "", "Mihomo controller secret")
	mihomoBin := fs.String("mihomo-bin", "", "Path to mihomo binary for -t validation (empty or 'auto' to detect)")
	backupDir := fs.String("backup-dir", "", "Backup & lock directory")
	specPath := fs.String("routing-spec", "", "Optional path to routing_spec.json (uses router_template.yaml if omitted)")
	verifyCmd := fs.String("verify-cmd", "", "Optional post-migration verification command")
	dryRun := fs.Bool("dry-run", false, "Validate only without mutating")
	forceRB := fs.Bool("force-after-manual-check", false, "Allow rollback even if pending_verify exists")

	if err := fs.Parse(args[1:]); err != nil {
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": err.Error()})
		return 1
	}

	env := loadRuntimeEnv("/tmp/rulehub_env.conf")
	ctrlVal := strings.TrimSpace(*controller)
	if ctrlVal == "" {
		ctrlVal = "http://" + strings.TrimSpace(env["RH_MC_API"])
	}
	secVal := *secret
	if secVal == "" {
		secVal = env["RH_MC_SECRET"]
	}
	distVal := strings.TrimSpace(*distDir)
	if distVal == "" {
		distVal = filepath.Join(env["RH_STORAGE"], "dist")
	}
	bakVal := strings.TrimSpace(*backupDir)
	if bakVal == "" {
		bakVal = filepath.Join(env["RH_STORAGE"], "migrator")
	}

	wdVal := strings.TrimSpace(*workdir)
	ayVal := strings.TrimSpace(*activeYAML)
	mbVal := strings.TrimSpace(*mihomoBin)
	if wdVal == "" || wdVal == "auto" || ayVal == "" || ayVal == "auto" || mbVal == "" || mbVal == "auto" {
		detBin, detWD, detYAML := detectLiveMihomoProcess()
		if mbVal == "" || mbVal == "auto" {
			mbVal = detBin
		}
		if wdVal == "" || wdVal == "auto" {
			wdVal = detWD
		}
		if ayVal == "" || ayVal == "auto" {
			ayVal = detYAML
		}
	}
	if ayVal == "" {
		ayVal = strings.TrimSpace(env["RH_MC_YAML"])
	}
	if wdVal == "" && dirExists("/koolshare/merlinclash") {
		wdVal = "/koolshare/merlinclash"
	}

	stVal := strings.TrimSpace(*startupYAML)
	if stVal == "auto" {
		stVal = resolveAutoStartupYAML(ayVal)
	}

	abs := func(p string) string {
		if p == "" {
			return ""
		}
		a, err := filepath.Abs(p)
		if err != nil {
			return p
		}
		return a
	}

	c := &migrateConfig{
		workdir:               abs(wdVal),
		activeYAML:            abs(ayVal),
		startupYAML:           abs(stVal),
		distDir:               abs(distVal),
		client:                newControllerClient(ctrlVal, secVal),
		mihomoBin:             abs(mbVal),
		backupDir:             abs(bakVal),
		specPath:              abs(strings.TrimSpace(*specPath)),
		verifyCmd:             *verifyCmd,
		dryRun:                *dryRun,
		forceAfterManualCheck: *forceRB,
	}

	var (
		out map[string]any
		err error
	)
	switch action {
	case "inspect":
		out, err = cmdInspect(c)
	case "migrate":
		out, err = cmdMigrate(c)
	case "refresh":
		out, err = cmdRefresh(c)
	case "rollback":
		out, err = cmdRollback(c)
	case "sanitize-startup":
		out, err = cmdSanitizeStartup(c)
	default:
		err = fmt.Errorf("unknown action: %s", action)
	}

	if err != nil {
		amb := errors.Is(err, ErrAmbiguousApply)
		emitMigrateJSON(os.Stderr, map[string]any{"ok": false, "error": err.Error(), "ambiguous": amb})
		if amb {
			return 2
		}
		return 1
	}
	emitMigrateJSON(os.Stdout, out)
	return 0
}
