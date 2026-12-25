"""Read-only checks shared by live verification and the Windows daily monitor."""
import hashlib
import ipaddress
import json
import re
from collections import Counter
from urllib.parse import urlsplit

CORE_APP_HOST_RE = re.compile(
    r"(?:^|\.)(?:"
    r"openai\.com|chatgpt\.com|oaistatic\.com|oaiusercontent\.com|"
    r"x\.com|twitter\.com|twimg\.com|grok\.com|"
    r"meta\.ai|facebook\.com|fbcdn\.net|instagram\.com|cdninstagram\.com|whatsapp\.com|whatsapp\.net|"
    r"google\.com|googleapis\.com|gstatic\.com|googlevideo\.com|youtube\.com|ytimg\.com|ggpht\.com|gvt[0-9]\.com|turns\.goog|"
    r"anthropic\.com|claude\.ai|cursor\.com|cursor\.sh|perplexity\.ai|"
    r"okx\.com|redotpay\.com|redotpay\.net|binance\.com|bybit\.com|"
    r"telegram\.org|t\.me|github\.com|githubusercontent\.com"
    r")$",
    re.IGNORECASE,
)


def _strip_host_port(raw):
    s = str(raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        s = urlsplit(s).hostname or ""
    elif s.startswith("["):
        s = s[1:].split("]", 1)[0]
    else:
        s = s.split("/", 1)[0].rsplit(":", 1)[0]
    return s.strip(".").lower()


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _audit_traffic_rows(rows, ip_warn_mb=5.0, top_n=8):
    final_by_host = {}
    anomalies = []
    seen_anom = set()
    final_total = 0
    ip_thresh = float(ip_warn_mb) * 1024 * 1024

    for host, is_final, is_direct, total_bytes, rule_desc, policy_desc in rows:
        if not host:
            continue
        if is_final:
            final_total += 1
            final_by_host[host] = final_by_host.get(host, 0) + total_bytes
        if host.endswith(".cn"):
            continue
        is_core = bool(CORE_APP_HOST_RE.search(host))
        if is_core and is_final:
            msg = f"核心应用掉入 Final: {host} (rule={rule_desc}, policy={policy_desc}, bytes={total_bytes})"
            if ("final", host) not in seen_anom:
                seen_anom.add(("final", host))
                anomalies.append(msg)
        elif is_core and is_direct:
            msg = f"核心应用误走 DIRECT: {host} (rule={rule_desc}, policy={policy_desc}, bytes={total_bytes})"
            if ("direct", host) not in seen_anom:
                seen_anom.add(("direct", host))
                anomalies.append(msg)

    for host, total_bytes in sorted(final_by_host.items(), key=lambda kv: kv[1], reverse=True):
        if _is_ip(host) and total_bytes >= ip_thresh:
            mb = total_bytes / (1024 * 1024)
            msg = f"大流量裸 IP 掉入 Final: {host} ({mb:.2f} MB)"
            if ("ip", host) not in seen_anom:
                seen_anom.add(("ip", host))
                anomalies.append(msg)

    final_top = [
        {"host": h, "bytes": b}
        for h, b in sorted(final_by_host.items(), key=lambda kv: kv[1], reverse=True)[:top_n]
    ]
    return {"final_total": final_total, "final_top": final_top, "anomalies": anomalies}


def audit_surge_requests(data, ip_warn_mb=5.0):
    items = data.get("requests", []) if isinstance(data, dict) else (data or [])
    rows = []
    for item in items:
        if not isinstance(item, dict):
            continue
        host = _strip_host_port(item.get("remoteHost") or item.get("URL") or "")
        rule = str(item.get("rule") or "")
        policy = str(item.get("policyName") or item.get("originalPolicyName") or "")
        total_bytes = int(item.get("inBytes") or 0) + int(item.get("outBytes") or 0)
        is_final = rule.upper().startswith("FINAL") or policy.upper() == "FINAL"
        is_direct = policy.upper() == "DIRECT"
        rows.append((host, is_final, is_direct, total_bytes, rule, policy))
    return _audit_traffic_rows(rows, ip_warn_mb=ip_warn_mb)


def audit_mihomo_connections(data, ip_warn_mb=5.0):
    items = data.get("connections", []) if isinstance(data, dict) else (data or [])
    rows = []
    for item in items:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        host = _strip_host_port(meta.get("host") or meta.get("destinationIP") or "")
        rule = str(item.get("rule") or "")
        chains = [str(c) for c in (item.get("chains") or [])]
        policy = chains[-1] if chains else ""
        total_bytes = int(item.get("upload") or 0) + int(item.get("download") or 0)
        is_final = rule.upper() == "MATCH" or any(c == "Final" for c in chains)
        is_direct = bool(chains) and chains[0].upper() == "DIRECT" and policy.upper() == "DIRECT"
        rows.append((host, is_final, is_direct, total_bytes, rule, policy))
    return _audit_traffic_rows(rows, ip_warn_mb=ip_warn_mb)

# Each key is a source list. Values exercise first-match behavior, including IP rules.
PROBES = {
    "Direct_Custom": "api.apibdzy.com", "Reject_Domain": "51.la",
    "Reject_NonIP": "omtrdc.net", "Reject_Drop": "data.bilibili.com",
    "Talkatone_Reject": "ads.inmobi.com", "Direct": "acm.org", "Duolingo": "duolingo.com",
    "Meta": "messenger.com hatch.metaaivm.com atmeta.com fbmessenger.com facebookconnect.com cdn.metaaiusercontent.com llama.com",
    "Google": "gvt2.com rt.turns.goog 74.125.247.130", "X": "grok.com 104.244.42.1",
    "OpenAI": "chatgpt.com openaiassets.blob.core.windows.net", "Anthropic": "claude.ai",
    "Cursor": "cursor-cdn.com test.us8.cursorvm.com",
    "Perplexity": "perplexity.ai ppl-ai-file-upload.s3.amazonaws.com pplx-res.cloudinary.com",
    "GitHub": "github.com github.dev raw.githubusercontent.com api.githubcopilot.com 140.82.121.4", "Microsoft_CDN": "officecdn.microsoft.com vscode.download.prss.microsoft.com",
    "Steam": "steampowered.com 162.254.192.1 steamcloudsweden.blob.core.windows.net steamugcquincy.blob.core.windows.net",
    "Microsoft": "microsoft.com msedge.net copilot.com other.blob.core.windows.net vscode.dev insiders.vscode.dev ms-python.gallery.vsassets.io ms-python.gallerycdn.vsassets.io main.vscode-cdn.net content.vscode-webview.net ms-python.vscode-unpkg.net vsmarketplacebadges.dev vscode-sync.trafficmanager.net",
    "Binance": "binance.com", "OKX": "okx.com", "Bybit": "bybit.com api.byapps.net bycbe.com wsot2022.com",
    "RedotPay": "apiv2.redotpay.com cnt.redotpay.net redotpay.zendesk.com api.red-3t5nvttg.com",
    "Talkatone": "talkatone.com 50.117.27.1", "Snap": "snapchat.com", "Reddit": "reddit.com",
    "TikTok": "tiktok.com", "Twitch": "twitch.tv", "Netflix": "netflix.com 23.246.0.1",
    "Disney": "disneyplus.com", "Spotify": "spotify.com", "Telegram_NonIP": "t.me telegram-cdn.org",
    "PayPal": "paypal.com", "Wise": "wise.com", "Apple_CN": "swcdn.apple.com www.apple.cn",
    "Apple": "apple.com", "Bilibili": "bilibili.com", "Global": "ddgksf2013.top",
    "LAN_NonIP": "pi.hole", "Domestic": "baidu.com", "Domestic_CDN": "qpic.cn",
    "Reject_IP": "39.107.15.115", "Telegram_IP": "149.154.167.51",
    "Domestic_IP": "140.205.1.1", "ChinaIP": "1.1.8.1",
}
FIRST_MATCH = {"pi.hole": "Direct", "qpic.cn": "Domestic"}


def expected_chain(spec, router=False):
    rules = [(r["set"], r["policy"]) for r in spec["routing_rules"] if "set" in r]
    if router:
        return [(r["name"], r["policy"]) for r in spec["mihomo_local_hooks"]] + rules
    return rules


def probes(spec):
    policies = dict(expected_chain(spec))
    for source, targets in PROBES.items():
        for host in targets.split():
            name = FIRST_MATCH.get(host, source)
            yield host, name, policies[name]


def surge_chain(lines):
    result = []
    for line in lines:
        parts = line.split(",")
        if len(parts) >= 3 and parts[0] in ("RULE-SET", "DOMAIN-SET"):
            filename = urlsplit(parts[1]).path.rsplit("/", 1)[-1]
            if filename.endswith(".list"):
                result.append((filename[:-5], parts[2].strip('" ')))
    return result


def match_error(response, name, policy):
    rule = response.get("rule", "") if isinstance(response, dict) else ""
    selected = surge_chain([rule])
    if selected == [(name, policy)]:
        return None
    return f"expected {name}/{policy}, got {selected or rule.split(',')[0] or 'unknown'}"


def chain_errors(expected, actual):
    if expected == actual:
        return []
    missing = list((Counter(expected) - Counter(actual)).elements())
    extra = list((Counter(actual) - Counter(expected)).elements())
    if missing or extra:
        return [f"missing={missing}, unexpected={extra}"]
    return [f"order: #{i} expected {a[0]}, got {b[0]}"
            for i, (a, b) in enumerate(zip(expected, actual), 1) if a != b][:2]


def checksums(text, count):
    result = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, name = line.split()
        if not re.fullmatch("[0-9a-f]{64}", digest) or name in result:
            raise ValueError("invalid or duplicate checksum")
        result[name] = digest
    if not result or len(result) != count:
        raise ValueError(f"expected {count} checksums, got {len(result)}")
    return result


def log_records(text):
    """Read only complete records when Surge cuts a response at its byte limit."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = re.match(r'^\s*\{\s*"records"\s*:\s*\[', text)
        if not start:
            raise
        pos = start.end()
        records = []
        decoder = json.JSONDecoder()
        while pos < len(text):
            sep = re.match(r"[\s,]*", text[pos:])
            pos += sep.end()
            try:
                record, pos = decoder.raw_decode(text, pos)
            except json.JSONDecodeError:
                break
            records.append(record)
        return records, True
    if isinstance(data, list):
        return data, False
    if not isinstance(data, dict) or not isinstance(data.get("records"), list):
        raise ValueError("missing logbook records")
    return data["records"], bool(data.get("truncated"))

def surge_rule_errors(spec, lines):
    """Compare shared rules, ignoring comments, provider location and module-owned rows."""
    expected = []
    for item in spec["routing_rules"]:
        if "raw_surge" in item:
            expected.append(item["raw_surge"])
        elif "set" in item:
            kind = "DOMAIN-SET" if item.get("kind") == "domainset" else "RULE-SET"
            ext = ",extended-matching" if item.get("ext") else ""
            expected.append(f"{kind},{item['set']}.list,{item['policy']}{ext}")
    expected.append("FINAL,Final,dns-failed")

    actual = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith(("#", ";")) or " #!FROM-MODULE:" in line:
            continue
        parts = [p.strip('" ') for p in line.split(",")]
        if parts[0] in ("RULE-SET", "DOMAIN-SET") and len(parts) >= 3:
            parts[1] = urlsplit(parts[1]).path.rsplit("/", 1)[-1]
            parts = [p for p in parts if not p.startswith("update-interval=")]
        actual.append(",".join(parts))
    for device in spec.get("surge_device_overrides", {}).values():
        prefix = device.get("extra_rules", [])
        if prefix and actual[:len(prefix)] == prefix:
            actual = actual[len(prefix):]
            break
    if actual == expected:
        return []
    index = next((i for i, pair in enumerate(zip(actual, expected)) if pair[0] != pair[1]),
                 min(len(actual), len(expected)))
    wanted = expected[index] if index < len(expected) else "结束"
    return [f"Surge 主规则第 {index + 1} 条不符，预期 {wanted}"]


def surge_member_errors(spec, groups):
    """Verify the order of named options, leaving the user's selection intact."""
    if isinstance(groups, list):
        groups = {g["name"]: g for g in groups if isinstance(g, dict) and "name" in g}
    errors = []
    for g in spec["groups"]:
        if "surge" not in g["platforms"]:
            continue
        name = g.get("surge_name", g["id"])
        obj = groups.get(name)
        if not isinstance(obj, dict) or not obj.get("options"):
            errors.append(f"{name} 缺失或没有可选策略")
            continue
        names = [o.get("name") if isinstance(o, dict) else o for o in obj["options"]]
        if "surge_members" in g and names != g["surge_members"]:
            errors.append(f"{name} 候选策略或顺序与规范不符")
        if obj.get("selected") and obj["selected"] not in names:
            errors.append(f"{name} 当前选择不在候选列表中")
    return errors


# Opt in only. HTTP status is separate from whether the expected rule won.
HTTP_TARGETS = {
    "www.baidu.com": "Domestic", "www.gstatic.com/generate_204": "Google",
    "github.com": "GitHub", "vscode.dev": "Microsoft", "store.steampowered.com": "Steam",
    "www.apple.com": "Apple", "chatgpt.com": "OpenAI", "www.instagram.com": "Meta",
    "www.paypal.com/robots.txt": "PayPal", "www.tiktok.com": "TikTok", "x.com": "X",
    "www.youtube.com": "Google", "fast.com": "Netflix", "www.bilibili.com": "Bilibili",
}


def http_result(call, target, name, policy):
    url = "https://" + target + ("" if "/" in target else "/")
    try:
        result = call("http_probe", url=url)
        if not isinstance(result, dict):
            return None, "未获得探测结果"
        return int(result["status"]), match_error(result, name, policy)
    except (KeyError, ValueError, TypeError, OSError) as exc:
        return None, f"探测未完成 ({type(exc).__name__})"


def check_surge_http(spec, call):
    policies = dict(expected_chain(spec))
    errors = []
    for target, name in HTTP_TARGETS.items():
        status, error = http_result(call, target, name, policies[name])
        print(f"  HEAD {target} HTTP {status or '-'} 规则 {error or name}")
        if error:
            errors.append(f"{target} {error}")
        if status is not None and not 200 <= status < 400:
            errors.append(f"{target} HTTP {status}，请单独核实站点响应")
    return errors


def mihomo_sequence(spec):
    """Translate the spec to the fields exposed by Mihomo GET /rules."""
    rows = [("RULESET", h["name"], h["policy"]) for h in spec["mihomo_local_hooks"]]
    for item in spec["routing_rules"]:
        if "set" in item:
            rows.append(("RULESET", item["set"], item["policy"]))
        elif "raw_mihomo" in item:
            kind, body = item["raw_mihomo"].removesuffix(",no-resolve").split(",", 1)
            payload, policy = body.rsplit(",", 1)
            if kind == "AND":
                payload = payload.replace("),(", ") && (")
            rows.append((kind.replace("-", ""), payload, policy))
    return [*rows, ("MATCH", "", "Final")]


def _normalize_mihomo(kind, payload, policy):
    # Rule-set names and policies are case sensitive. API renders DST-PORT as DstPort.
    if kind.upper() == "AND":
        payload = re.sub(r"\(([a-zA-Z-]+),", lambda m: "(" + m[1].replace("-", "") + ",", payload)
        payload = payload.replace(" ", "").lower()
    elif kind.upper() == "GEOIP":
        payload = payload.lower()
    return kind.upper(), payload, policy


def router_errors(spec, providers, rules):
    expected = expected_chain(spec, router=True)
    actual = [(r["payload"], r["proxy"]) for r in rules if r["type"].lower() == "ruleset"]
    errors = chain_errors(expected, actual)
    wanted = [_normalize_mihomo(*row) for row in mihomo_sequence(spec)]
    live = [_normalize_mihomo(r["type"], r["payload"], r["proxy"]) for r in rules]
    if live != wanted:
        errors.insert(0, f"运行规则与模板不一致，已加载 {len(actual)}/{len(expected)} 组。镜像同步成功不代表已生效，请核对插件启动配置。")
        for kind in ("AND", "IPCIDR", "GEOIP", "MATCH"):
            if [r for r in wanted if r[0] == kind] != [r for r in live if r[0] == kind]:
                errors.append(f"{kind} 规则与规范不符" + ("，请核对 OpenAI 的 UDP/443 限制" if kind == "AND" else ""))
    names = {name for name, _ in expected}
    if names != set(providers):
        errors.append(f"missing providers={sorted(names - providers.keys())}, extra={sorted(providers.keys() - names)}")
    return errors


def check_surge_routes(spec, call):
    expected = expected_chain(spec)
    lines = call("list_rules")["rules"]
    actual = surge_chain(lines)
    errors = chain_errors(expected, actual) + surge_rule_errors(spec, lines)
    order_ok = not errors
    samples = list(probes(spec))
    failed = 0
    for host, name, policy in samples:
        try:
            result = call("match_rule", target=host, port=443, protocol="TCP")
            error = match_error(result, name, policy)
        except (ValueError, KeyError) as exc:
            error = f"invalid match response ({type(exc).__name__})"
        if error:
            failed += 1
            errors.append(f"{host}: {error}")
    print(f"  rule sets={len(actual)}/{len(expected)}, order and policies={'FAIL' if not order_ok else 'OK'}, "
          f"routing={len(samples) - failed}/{len(samples)}")
    return errors


def workspace_errors(root, spec):
    """Check local delivery files without loading subscription keys or private settings."""
    surge = root / "Surge_Optimized"
    dist = root / "RuleHub" / "dist"
    expected = expected_chain(spec)
    errors = []
    hashes = checksums((dist / "manifest_checksums.txt").read_text("utf-8"), 2 * len(expected) + 1)
    for name, _ in expected:
        path = surge / "rules" / f"{name}.list"
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != hashes[f"surge/{path.name}"]:
            errors.append(f"离线副本缺失或过期 {path.name}")
    rules = (surge / "Rules.dconf").read_text("utf-8").splitlines()
    errors.extend(f"Rules.dconf {e}" for e in chain_errors(expected, surge_chain(rules)))
    section = "\n".join(rules).partition("[Rule]")[2].split("\n[", 1)[0].splitlines()
    errors.extend(surge_rule_errors(spec, section + ["FINAL,Final,dns-failed"]))
    for device, cfg in spec["surge_device_overrides"].items():
        content = (surge / f"{device}.conf").read_text("utf-8")
        section = content.partition("[Rule]")[2].split("\n[", 1)[0]
        lines = [s.strip() for s in section.splitlines() if s.strip()]
        if lines != [*cfg.get("extra_rules", []), "#!include Rules.dconf", "FINAL,Final,dns-failed"]:
            errors.append(f"{device}.conf 的规则入口与规范不一致")
    for filename in ("RHLocal.yaml", "RHGitHub.yaml"):
        text = (root / "Router_RuleHub" / filename).read_text("utf-8")
        actual = re.findall(r"^  - RULE-SET,([^,\n]+),([^,\n]+)", text, re.M)
        wanted = expected_chain(spec, router=filename == "RHLocal.yaml")
        errors.extend(f"{filename} {e}" for e in chain_errors(wanted, actual))
    return errors
