package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	topKeyRE   = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*:(.*)$`)
	safePathRE = regexp.MustCompile(`^(surge|mihomo)/[A-Za-z0-9_.-]+$`)

	replacedSections = map[string]bool{
		"profile":        true,
		"proxy-groups":   true,
		"rules":          true,
		"rule-providers": true,
	}
	builtinPolicies = map[string]bool{
		"DIRECT":      true,
		"REJECT":      true,
		"REJECT-DROP": true,
	}
	localHookNames = map[string]bool{
		"Local_Direct": true,
		"Local_Proxy":  true,
		"Local_Reject": true,
	}
	portKeys = []string{"port", "socks-port", "mixed-port", "redir-port", "tproxy-port", "routing-mark"}
)

type yamlSection struct {
	key   string
	lines []string
}

type routingSpec struct {
	RegionFilters map[string]string `json:"region_filters"`
	Groups        []specGroup       `json:"groups"`
}

type specGroup struct {
	ID            string   `json:"id"`
	Platforms     []string `json:"platforms"`
	MihomoType    string   `json:"mihomo_type"`
	MihomoMembers []string `json:"mihomo_members"`
	Region        string   `json:"region"`
}

type ruleTarget struct {
	provider string
	policy   string
}

func sha256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sha256File(path string) (string, error) {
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

func isRegularNonSymlink(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

func countRuleLines(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, raw := range strings.Split(string(data), "\n") {
		s := strings.TrimSpace(raw)
		if s != "" && !strings.HasPrefix(s, "#") {
			n++
		}
	}
	return n, nil
}

func atomicWriteBytes(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func atomicWriteText(path, text string) error {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	return atomicWriteBytes(path, []byte(norm))
}

func splitTopLevelSections(text string) ([]string, []yamlSection) {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	rawLines := strings.Split(norm, "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var preamble []string
	var sections []yamlSection
	var cur *yamlSection

	for _, raw := range rawLines {
		if raw != "" && raw[0] != ' ' && raw[0] != '\t' && raw[0] != '#' {
			if m := topKeyRE.FindStringSubmatch(raw); m != nil {
				if cur != nil {
					sections = append(sections, *cur)
				}
				cur = &yamlSection{key: m[1], lines: []string{raw}}
				continue
			}
		}
		if cur == nil {
			preamble = append(preamble, raw)
		} else {
			cur.lines = append(cur.lines, raw)
		}
	}
	if cur != nil {
		sections = append(sections, *cur)
	}
	return preamble, sections
}

func getScalarInt(sections []yamlSection, key string, def int) (int, error) {
	for _, sec := range sections {
		if sec.key == key && len(sec.lines) > 0 {
			_, rest, ok := strings.Cut(sec.lines[0], ":")
			if !ok {
				return def, nil
			}
			val, _, _ := strings.Cut(rest, "#")
			val = strings.Trim(strings.TrimSpace(val), `"'`)
			if val == "" {
				return def, nil
			}
			n, err := strconv.Atoi(val)
			if err != nil {
				return 0, fmt.Errorf("non-integer value for top-level key %q: %q", key, val)
			}
			return n, nil
		}
	}
	return def, nil
}

func getStoreSelected(sections []yamlSection) bool {
	for _, sec := range sections {
		if sec.key == "profile" {
			for _, ln := range sec.lines[1:] {
				s, _, _ := strings.Cut(ln, "#")
				s = strings.TrimSpace(s)
				if strings.HasPrefix(s, "store-selected:") {
					val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s, "store-selected:")))
					return val == "true"
				}
			}
		}
	}
	return false
}

func getProxyProviderNames(sections []yamlSection) []string {
	var names []string
	for _, sec := range sections {
		if sec.key == "proxy-providers" {
			for _, ln := range sec.lines[1:] {
				if strings.HasPrefix(ln, "  ") && !strings.HasPrefix(ln, "   ") {
					s := strings.TrimSpace(ln)
					if !strings.HasPrefix(s, "#") && strings.HasSuffix(s, ":") {
						names = append(names, strings.TrimSpace(strings.TrimSuffix(s, ":")))
					}
				}
			}
		}
	}
	return names
}

func checkDuplicateTopLevelKeys(text string) []string {
	_, sections := splitTopLevelSections(text)
	counts := map[string]int{}
	for _, sec := range sections {
		counts[sec.key]++
	}
	var dups []string
	for k, n := range counts {
		if n > 1 {
			dups = append(dups, k)
		}
	}
	sort.Strings(dups)
	return dups
}

func findTopLevelKeyOverlaps(baseText, headText string) []string {
	_, baseSecs := splitTopLevelSections(baseText)
	_, headSecs := splitTopLevelSections(headText)
	headKeys := map[string]bool{}
	for _, sec := range headSecs {
		headKeys[sec.key] = true
	}
	seen := map[string]bool{}
	var overlaps []string
	for _, sec := range baseSecs {
		if headKeys[sec.key] && !seen[sec.key] {
			seen[sec.key] = true
			overlaps = append(overlaps, sec.key)
		}
	}
	sort.Strings(overlaps)
	return overlaps
}

func stripTopLevelKeys(text string, dropKeys map[string]bool) (string, []string) {
	preamble, sections := splitTopLevelSections(text)
	out := append([]string{}, preamble...)
	seen := map[string]bool{}
	var removed []string
	for _, sec := range sections {
		if dropKeys[sec.key] {
			if !seen[sec.key] {
				seen[sec.key] = true
				removed = append(removed, sec.key)
			}
			continue
		}
		out = append(out, sec.lines...)
	}
	sort.Strings(removed)
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n", removed
}

func resolveMagicCatlingHeadYAML(startupYAML string) string {
	if startupYAML == "" {
		return ""
	}
	cand := filepath.Join(filepath.Dir(filepath.Dir(startupYAML)), "yaml_basic", "head.yaml")
	if isRegularNonSymlink(cand) {
		return cand
	}
	return ""
}

func renderProfileSection(existing []string, storeSelected bool) []string {
	val := "false"
	if storeSelected {
		val = "true"
	}
	if len(existing) == 0 {
		return []string{"profile:", "  store-selected: " + val, "  store-fake-ip: false"}
	}
	out := []string{"profile:"}
	found := false
	for _, ln := range existing[1:] {
		if strings.HasPrefix(strings.TrimSpace(ln), "store-selected:") {
			indentLen := len(ln) - len(strings.TrimLeft(ln, " \t"))
			out = append(out, ln[:indentLen]+"store-selected: "+val)
			found = true
		} else {
			out = append(out, ln)
		}
	}
	if !found {
		out = append(out, "  store-selected: "+val)
	}
	return out
}

func renderWithStoreSelected(activeText string, storeSelected bool) string {
	preamble, sections := splitTopLevelSections(activeText)
	out := append([]string{}, preamble...)
	sawProfile := false
	for _, sec := range sections {
		if sec.key == "profile" {
			out = append(out, renderProfileSection(sec.lines, storeSelected)...)
			sawProfile = true
		} else {
			out = append(out, sec.lines...)
		}
	}
	if !sawProfile {
		out = append(out, renderProfileSection(nil, storeSelected)...)
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

func parseManifestChecksums(distDir string) (map[string]string, error) {
	mf := filepath.Join(distDir, "manifest_checksums.txt")
	if !isRegularNonSymlink(mf) {
		return nil, fmt.Errorf("missing or non-regular manifest_checksums.txt: %s", mf)
	}
	raw, err := os.ReadFile(mf)
	if err != nil {
		return nil, err
	}
	checksums := map[string]string{}
	for _, ln := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(ln)
		if s == "" {
			continue
		}
		parts := strings.Fields(s)
		if len(parts) != 2 || len(parts[0]) != 64 || !safePathRE.MatchString(parts[1]) {
			return nil, fmt.Errorf("invalid manifest_checksums.txt entry: %q", ln)
		}
		if _, dup := checksums[parts[1]]; dup {
			return nil, fmt.Errorf("duplicate manifest_checksums.txt entry: %s", parts[1])
		}
		checksums[parts[1]] = strings.ToLower(parts[0])
	}
	if checksums["mihomo/router_template.yaml"] == "" {
		return nil, fmt.Errorf("manifest_checksums.txt missing mihomo/router_template.yaml")
	}
	return checksums, nil
}

func verifyMirror(distDir string, requireNonEmpty bool) (map[string]string, map[string]int, error) {
	checksums, err := parseManifestChecksums(distDir)
	if err != nil {
		return nil, nil, err
	}
	var mihomoEntries []string
	for k := range checksums {
		if strings.HasPrefix(k, "mihomo/") {
			mihomoEntries = append(mihomoEntries, k)
		}
	}
	sort.Strings(mihomoEntries)
	lineCounts := map[string]int{}
	for _, rel := range mihomoEntries {
		fp := filepath.Join(distDir, filepath.FromSlash(rel))
		if !isRegularNonSymlink(fp) {
			return nil, nil, fmt.Errorf("missing or non-regular mirror file: %s", fp)
		}
		actual, err := sha256File(fp)
		if err != nil {
			return nil, nil, err
		}
		if actual != checksums[rel] {
			return nil, nil, fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", rel, checksums[rel][:12], actual[:12])
		}
		if strings.HasSuffix(rel, ".list") {
			name := strings.TrimSuffix(filepath.Base(rel), ".list")
			cnt, err := countRuleLines(fp)
			if err != nil {
				return nil, nil, err
			}
			if requireNonEmpty && cnt <= 0 {
				return nil, nil, fmt.Errorf("mirror rule file is empty: %s", rel)
			}
			lineCounts[name] = cnt
		}
	}
	if len(lineCounts) < 43 {
		return nil, nil, fmt.Errorf("expected at least 43 mihomo/*.list files in mirror, found %d", len(lineCounts))
	}
	return checksums, lineCounts, nil
}

func parseTemplateRulesAndProviders(distDir string) ([]string, map[string]string, []ruleTarget, error) {
	tplPath := filepath.Join(distDir, "mihomo", "router_template.yaml")
	raw, err := os.ReadFile(tplPath)
	if err != nil {
		return nil, nil, nil, err
	}
	txt := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if strings.Count(txt, "\nrules:\n") != 1 || strings.Count(txt, "\nrule-providers:\n") != 1 {
		return nil, nil, nil, fmt.Errorf("router_template.yaml must contain exactly one rules: and rule-providers: section")
	}
	_, afterRules, _ := strings.Cut(txt, "\nrules:\n")
	rulesSec, rpSec, _ := strings.Cut(afterRules, "\nrule-providers:\n")

	behaviors := map[string]string{}
	curName := ""
	for _, ln := range strings.Split(rpSec, "\n") {
		if ln != "" && ln[0] != ' ' && ln[0] != '\t' && ln[0] != '#' {
			break
		}
		if strings.HasPrefix(ln, "  ") && !strings.HasPrefix(ln, "   ") {
			s := strings.TrimSpace(ln)
			if !strings.HasPrefix(s, "#") && strings.HasSuffix(s, ":") {
				curName = strings.TrimSpace(strings.TrimSuffix(s, ":"))
				if _, dup := behaviors[curName]; dup {
					return nil, nil, nil, fmt.Errorf("duplicate provider in template: %s", curName)
				}
				behaviors[curName] = ""
			}
		} else if curName != "" && strings.HasPrefix(strings.TrimSpace(ln), "behavior:") {
			behaviors[curName] = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "behavior:"))
		}
	}

	var ruleLines []string
	var targets []ruleTarget
	for _, ln := range strings.Split(rulesSec, "\n") {
		s := strings.TrimSpace(ln)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if !strings.HasPrefix(s, "- ") {
			return nil, nil, nil, fmt.Errorf("unexpected rule line in template: %q", ln)
		}
		ruleLines = append(ruleLines, "  "+s)
		body := s[2:]
		if strings.HasPrefix(body, "RULE-SET,") {
			parts := strings.Split(body, ",")
			if len(parts) < 3 {
				return nil, nil, nil, fmt.Errorf("invalid RULE-SET line: %s", body)
			}
			targets = append(targets, ruleTarget{
				provider: strings.TrimSpace(parts[1]),
				policy:   strings.TrimSpace(parts[2]),
			})
		}
	}

	if len(behaviors) < 46 {
		return nil, nil, nil, fmt.Errorf("expected at least 46 rule-providers in template, got %d", len(behaviors))
	}
	for nm, bh := range behaviors {
		if bh != "classical" && bh != "domain" && bh != "ipcidr" {
			return nil, nil, nil, fmt.Errorf("unsupported behavior %q for provider %s", bh, nm)
		}
	}
	return ruleLines, behaviors, targets, nil
}

func unquoteYAMLSingle(s string) string {
	t := strings.TrimSpace(s)
	if len(t) >= 2 && t[0] == '\'' && t[len(t)-1] == '\'' {
		return strings.ReplaceAll(t[1:len(t)-1], "''", "'")
	}
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		return t[1 : len(t)-1]
	}
	return t
}

// parseTemplateProxyGroups parses proxy-groups directly from dist/mihomo/router_template.yaml
// and rewrites each group's use: entries to providerName.
func parseTemplateProxyGroups(distDir, providerName string) ([]string, map[string]string, map[string]string, map[string]string, error) {
	tplPath := filepath.Join(distDir, "mihomo", "router_template.yaml")
	raw, err := os.ReadFile(tplPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	_, sections := splitTopLevelSections(string(raw))
	var pgLines []string
	found := false
	for _, sec := range sections {
		if sec.key == "proxy-groups" {
			pgLines = sec.lines
			found = true
			break
		}
	}
	if !found || len(pgLines) < 2 {
		return nil, nil, nil, nil, fmt.Errorf("router_template.yaml missing proxy-groups section")
	}

	out := []string{"proxy-groups:"}
	groupTypes := map[string]string{}
	usedFilters := map[string]string{}
	firstMember := map[string]string{}
	curName := ""
	inUseList := false
	inProxiesList := false

	for _, ln := range pgLines[1:] {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(ln, "  - ") {
			inUseList = false
			inProxiesList = false
			rest := strings.TrimSpace(strings.TrimPrefix(ln, "  - "))
			if strings.HasPrefix(rest, "name:") {
				curName = unquoteYAMLSingle(strings.TrimPrefix(rest, "name:"))
				if curName == "" {
					return nil, nil, nil, nil, fmt.Errorf("empty group name in router_template.yaml")
				}
			} else {
				return nil, nil, nil, nil, fmt.Errorf("expected 'name:' at proxy-group start, got %q", ln)
			}
			out = append(out, "  - name: "+curName)
			continue
		}
		if inUseList {
			if strings.HasPrefix(ln, "      - ") {
				continue
			}
			inUseList = false
		}
		if inProxiesList {
			if strings.HasPrefix(ln, "      - ") {
				if curName != "" && firstMember[curName] == "" {
					firstMember[curName] = unquoteYAMLSingle(strings.TrimPrefix(ln, "      - "))
				}
				out = append(out, ln)
				continue
			}
			inProxiesList = false
		}
		if strings.HasPrefix(ln, "    use:") {
			rest := strings.TrimSpace(strings.TrimPrefix(ln, "    use:"))
			out = append(out, "    use: ["+providerName+"]")
			if rest == "" {
				inUseList = true
			}
			continue
		}
		if strings.HasPrefix(ln, "    proxies:") {
			rest := strings.TrimSpace(strings.TrimPrefix(ln, "    proxies:"))
			if rest == "" {
				inProxiesList = true
			} else if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") && curName != "" && firstMember[curName] == "" {
				inner := strings.TrimSpace(rest[1 : len(rest)-1])
				if inner != "" {
					first := strings.SplitN(inner, ",", 2)[0]
					firstMember[curName] = unquoteYAMLSingle(first)
				}
			}
			out = append(out, ln)
			continue
		}
		if curName != "" && strings.HasPrefix(ln, "    type:") {
			groupTypes[curName] = unquoteYAMLSingle(strings.TrimPrefix(ln, "    type:"))
		} else if curName != "" && strings.HasPrefix(ln, "    filter:") {
			usedFilters[curName] = unquoteYAMLSingle(strings.TrimPrefix(ln, "    filter:"))
		}
		out = append(out, ln)
	}
	if len(groupTypes) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("no proxy-groups parsed from router_template.yaml")
	}
	groupDefaults := map[string]string{}
	for nm, def := range firstMember {
		if groupTypes[nm] == "select" && def != "" {
			groupDefaults[nm] = def
		}
	}
	return out, groupTypes, usedFilters, groupDefaults, nil
}

// matchRegionFilter evaluates routing_spec.json region_filters using pure Go stdlib RE2
// by stripping leading negative lookahead assertions (?i)^(?!.*<neg>) and checking them separately.
func matchRegionFilter(pattern, name string) (bool, error) {
	p := pattern
	ci := ""
	if strings.HasPrefix(p, "(?i)") {
		ci = "(?i)"
		p = p[4:]
	}
	negMarker := "^(?!.*"
	var negPatterns []string
	for strings.HasPrefix(p, negMarker) {
		depth := 0
		end := -1
		for i := 1; i < len(p); i++ {
			switch p[i] {
			case '\\':
				i++
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = i
				}
			}
			if end != -1 {
				break
			}
		}
		if end == -1 {
			return false, fmt.Errorf("unbalanced negative lookahead in %q", pattern)
		}
		negBody := p[len(negMarker):end]
		negPatterns = append(negPatterns, ci+negBody)
		p = p[end+1:]
	}

	for _, np := range negPatterns {
		nrx, err := regexp.Compile(np)
		if err != nil {
			return false, fmt.Errorf("invalid negative regex %q: %w", np, err)
		}
		if nrx.MatchString(name) {
			return false, nil
		}
	}
	prx, err := regexp.Compile(ci + p)
	if err != nil {
		return false, fmt.Errorf("invalid positive regex %q: %w", ci+p, err)
	}
	return prx.MatchString(name), nil
}

func containsPlatform(platforms []string, want string) bool {
	for _, pl := range platforms {
		if pl == want {
			return true
		}
	}
	return false
}

func buildProxyGroupsSection(spec *routingSpec, providerName string) ([]string, map[string]string, map[string]string, map[string]string, error) {
	if len(spec.RegionFilters) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("routing_spec.json missing region_filters")
	}
	lines := []string{"proxy-groups:"}
	groupTypes := map[string]string{}
	usedFilters := map[string]string{}
	groupDefaults := map[string]string{}

	for _, g := range spec.Groups {
		if !containsPlatform(g.Platforms, "mihomo") {
			continue
		}
		groupTypes[g.ID] = g.MihomoType
		lines = append(lines, "  - name: "+g.ID, "    type: "+g.MihomoType)
		if g.Region != "" {
			filt, ok := spec.RegionFilters[g.Region]
			if !ok {
				return nil, nil, nil, nil, fmt.Errorf("missing region_filter for %s", g.Region)
			}
			usedFilters[g.ID] = filt
			lines = append(lines, "    use: ["+providerName+"]", "    filter: '"+filt+"'")
			if g.MihomoType == "url-test" {
				lines = append(lines, "    url: http://www.gstatic.com/generate_204", "    interval: 600")
			}
		} else {
			if len(g.MihomoMembers) == 0 {
				return nil, nil, nil, nil, fmt.Errorf("group %s has empty mihomo_members", g.ID)
			}
			if g.MihomoType == "select" {
				groupDefaults[g.ID] = g.MihomoMembers[0]
			}
			lines = append(lines, "    proxies: ["+strings.Join(g.MihomoMembers, ", ")+"]")
		}
	}
	return lines, groupTypes, usedFilters, groupDefaults, nil
}

func buildMigratedYAML(
	activeText string,
	spec *routingSpec,
	distDir string,
	ruleLines []string,
	behaviors map[string]string,
	targets []ruleTarget,
	providerName string,
	stripProfile bool,
) (string, map[string]string, map[string]string, map[string]string, error) {
	preamble, sections := splitTopLevelSections(activeText)
	var (
		pgLines       []string
		groupTypes    map[string]string
		usedFilters   map[string]string
		groupDefaults map[string]string
		err           error
	)
	if spec != nil {
		pgLines, groupTypes, usedFilters, groupDefaults, err = buildProxyGroupsSection(spec, providerName)
	} else {
		pgLines, groupTypes, usedFilters, groupDefaults, err = parseTemplateProxyGroups(distDir, providerName)
	}
	if err != nil {
		return "", nil, nil, nil, err
	}

	for _, rt := range targets {
		if _, ok := behaviors[rt.provider]; !ok {
			return "", nil, nil, nil, fmt.Errorf("RULE-SET references undeclared provider: %s", rt.provider)
		}
		if _, ok := groupTypes[rt.policy]; !ok && !builtinPolicies[rt.policy] {
			return "", nil, nil, nil, fmt.Errorf("RULE-SET %s references unknown policy target: %s", rt.provider, rt.policy)
		}
	}

	var rpNames []string
	for nm := range behaviors {
		rpNames = append(rpNames, nm)
	}
	sort.Strings(rpNames)

	rpLines := []string{"rule-providers:"}
	for _, nm := range rpNames {
		rpLines = append(rpLines,
			"  "+nm+":",
			"    type: file",
			"    behavior: "+behaviors[nm],
			"    format: text",
			"    path: ./rules/"+nm+".list",
		)
	}

	rulesBlock := append([]string{"rules:"}, ruleLines...)
	out := append([]string{}, preamble...)
	for _, sec := range sections {
		if sec.key == "profile" {
			if !stripProfile {
				out = append(out, sec.lines...)
			}
		} else if replacedSections[sec.key] {
			continue
		} else {
			out = append(out, sec.lines...)
		}
	}
	out = append(out, pgLines...)
	out = append(out, rulesBlock...)
	out = append(out, rpLines...)
	result := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	if dups := checkDuplicateTopLevelKeys(result); len(dups) > 0 {
		return "", nil, nil, nil, fmt.Errorf("generated YAML has duplicate top-level keys: %s", strings.Join(dups, ", "))
	}
	return result, groupTypes, usedFilters, groupDefaults, nil
}

func readJSONFile(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func writeJSONFile(path string, val any) error {
	data, err := json.MarshalIndent(val, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteBytes(path, append(data, '\n'))
}
