#!/usr/bin/env python3
"""
RuleHub Builder (stdlib-only)
多源自动降级 + 空文件/暴跌熔断 + 全局剔除黑名单 + Surge/Mihomo 同源输出
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import ipaddress
import json
import pathlib
import re
import shutil
import sys
import urllib.error
import urllib.request

from rule_matcher import RuleMatcher
from routing_checks import FIRST_MATCH, PROBES

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "manifest.json"
DIST_DIR = ROOT / "dist"
SURGE_DIR = DIST_DIR / "surge"
MIHOMO_DIR = DIST_DIR / "mihomo"

USER_AGENT = "RuleHub-Builder/1.0 (+https://github.com)"

SURGE_NON_IP_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "URL-REGEX",
    "USER-AGENT",
}
MIHOMO_NON_IP_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
}
IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN"}
OPTION_TOKENS = {"no-resolve", "extended-matching", "pre-matching"}
MIHOMO_OPTION_TOKENS = {"no-resolve"}

DOMAIN_RE = re.compile(
    r"^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?)+$"
)
TLD_RE = re.compile(r"^[a-z]{2,24}$")
IP_CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/\d{1,3}$")


def fetch_source(src: str, timeout: int = 20) -> str:
    if src.startswith("http://") or src.startswith("https://"):
        req = urllib.request.Request(src, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            raw = resp.read()
        text = raw.decode("utf-8", errors="replace")
    else:
        path = ROOT / src
        if not path.is_file():
            raise FileNotFoundError(f"Local source missing: {path}")
        text = path.read_text(encoding="utf-8")

    # Reject HTML/XML/JSON error pages
    head = text.lstrip()[:128].lower()
    if head.startswith("<!doctype") or head.startswith("<html") or head.startswith("<?xml") or head.startswith("{"):
        raise ValueError("Source returned HTML/XML/JSON instead of rule list")
    return text


def strip_comment_and_yaml(line: str) -> str:
    s = line.strip()
    if not s:
        return ""
    if s.startswith(("#", "//", ";")):
        return ""
    if s.lower() == "payload:":
        return ""
    if s.startswith("- "):
        s = s[2:].strip()
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        s = s[1:-1].strip()
    # Strip inline // comments carefully (avoid breaking URL-REGEX)
    if not s.upper().startswith("URL-REGEX,") and " //" in s:
        s = s.split(" //", 1)[0].strip()
    if s.startswith("#"):
        return ""
    return s


def is_valid_domain(d: str) -> bool:
    d = d.strip().lower()
    if not d or " " in d or "/" in d or "," in d:
        return False
    if d.startswith("this_ruleset_is_made_by_"):
        return False
    return bool(DOMAIN_RE.match(d))


def parse_cidr(val: str) -> tuple[str, str] | None:
    try:
        net = ipaddress.ip_network(val.strip(), strict=False)
        rtype = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
        return rtype, str(net)
    except ValueError:
        return None


def normalize_lines(
    raw_text: str,
    kind: str,
    exclude_res: list[re.Pattern[str]],
    allow_ip_no_resolve: bool = False,
    default_no_resolve: bool = False,
    preserve_comments: bool = False,
    allow_tld_suffix: bool = False,
) -> tuple[list[str], list[str]]:
    """Returns (surge_lines, mihomo_lines) deduplicated preserving order."""
    surge_out: list[str] = []
    mihomo_out: list[str] = []
    seen_surge: set[str] = set()
    seen_mihomo: set[str] = set()

    def add_surge(s_line: str) -> None:
        for rx in exclude_res:
            if rx.search(s_line):
                return
        if s_line not in seen_surge:
            seen_surge.add(s_line)
            surge_out.append(s_line)

    def add_mihomo(m_line: str) -> None:
        for rx in exclude_res:
            if rx.search(m_line):
                return
        if m_line not in seen_mihomo:
            seen_mihomo.add(m_line)
            mihomo_out.append(m_line)

    def add_pair(s_line: str, m_line: str) -> None:
        add_surge(s_line)
        add_mihomo(m_line)

    for raw in raw_text.splitlines():
        if preserve_comments and raw.strip().startswith("#"):
            c_line = raw.strip()
            surge_out.append(c_line)
            mihomo_out.append(c_line)
            continue
        s = strip_comment_and_yaml(raw)
        if not s:
            continue
        if any(rx.search(s) for rx in exclude_res):
            continue

        if kind == "domainset":
            # Convert various formats to Surge (.suffix / exact) & Mihomo (+.suffix / exact)
            if "," in s:
                parts = [p.strip() for p in s.split(",")]
                rtype = parts[0].upper()
                val = parts[1].lower() if len(parts) > 1 else ""
                if rtype == "DOMAIN-SUFFIX" and is_valid_domain(val):
                    add_pair(f".{val}", f"+.{val}")
                elif rtype == "DOMAIN" and is_valid_domain(val):
                    add_pair(val, val)
            elif s.startswith("+."):
                val = s[2:].lower()
                if is_valid_domain(val):
                    add_pair(f".{val}", f"+.{val}")
            elif s.startswith("."):
                val = s[1:].lower()
                if is_valid_domain(val):
                    add_pair(f".{val}", f"+.{val}")
            else:
                val = s.lower()
                if is_valid_domain(val):
                    add_pair(val, val)
            continue

        if kind == "classical_non_ip":
            if "," in s:
                parts = [p.strip() for p in s.split(",")]
                rtype = parts[0].upper()
                if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and len(parts) >= 2:
                    vlow = parts[1].lower().lstrip("+.")
                    if rtype == "DOMAIN-SUFFIX":
                        if not (is_valid_domain(vlow) or (allow_tld_suffix and bool(TLD_RE.match(vlow)))):
                            continue
                    elif not is_valid_domain(vlow):
                        continue
                    line = f"{rtype},{vlow}"
                    add_pair(line, line)
                elif (rtype in SURGE_NON_IP_TYPES or rtype in MIHOMO_NON_IP_TYPES) and len(parts) >= 2:
                    val = parts[1]
                    if rtype in SURGE_NON_IP_TYPES:
                        s_opts = [p.lower() for p in parts[2:] if p.lower() in OPTION_TOKENS]
                        add_surge(",".join([rtype, val] + s_opts))
                    if rtype in MIHOMO_NON_IP_TYPES:
                        m_opts = [p.lower() for p in parts[2:] if p.lower() in MIHOMO_OPTION_TOKENS]
                        add_mihomo(",".join([rtype, val] + m_opts))
                elif allow_ip_no_resolve and rtype in IP_TYPES and len(parts) >= 2:
                    val = parts[1]
                    s_opts = [p.lower() for p in parts[2:] if p.lower() in OPTION_TOKENS]
                    if "no-resolve" not in s_opts:
                        s_opts.append("no-resolve")
                    add_surge(",".join([rtype, val] + s_opts))
                    add_mihomo(",".join([rtype, val, "no-resolve"]))
            elif s.startswith("+.") or s.startswith("."):
                val = s.lstrip("+.").lower()
                if is_valid_domain(val):
                    line = f"DOMAIN-SUFFIX,{val}"
                    add_pair(line, line)
            else:
                val = s.lower()
                if is_valid_domain(val):
                    line = f"DOMAIN,{val}"
                    add_pair(line, line)
            continue

        if kind == "ip":
            if "," in s:
                parts = [p.strip() for p in s.split(",")]
                rtype = parts[0].upper()
                if rtype in IP_TYPES and len(parts) >= 2:
                    val = parts[1]
                    has_no_res = any(p.lower() == "no-resolve" for p in parts[2:])
                    if rtype in ("IP-CIDR", "IP-CIDR6"):
                        parsed = parse_cidr(val)
                        if not parsed:
                            continue
                        rtype, val = parsed
                        use_nr = has_no_res or default_no_resolve
                        s_line = f"{rtype},{val},no-resolve" if use_nr else f"{rtype},{val}"
                        # Mihomo text ipcidr behavior expects bare CIDR (e.g. 1.1.8.0/24)
                        add_pair(s_line, val)
                    elif rtype == "IP-ASN" and val.isdigit():
                        use_nr = has_no_res or default_no_resolve
                        s_line = f"{rtype},{val},no-resolve" if use_nr else f"{rtype},{val}"
                        # Skip IP-ASN in pure Mihomo ipcidr text lists
                        if not any(rx.search(s_line) for rx in exclude_res) and s_line not in seen_surge:
                            seen_surge.add(s_line)
                            surge_out.append(s_line)
            elif IP_CIDR_RE.match(s):
                parsed = parse_cidr(s)
                if parsed:
                    rtype, val = parsed
                    s_line = f"{rtype},{val},no-resolve" if default_no_resolve else f"{rtype},{val}"
                    add_pair(s_line, val)
            continue

    return surge_out, mihomo_out


def count_existing_lines(path: pathlib.Path) -> int:
    if not path.is_file():
        return 0
    return sum(
        1
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_domain_coverage(name: str, kind: str, lines: list[str]) -> None:
    """A parseable response may be incomplete. Check before accepting a source."""
    if kind not in ("classical_non_ip", "domainset"):
        return
    targets = [h for h in PROBES.get(name, "").split()
               if FIRST_MATCH.get(h, name) == name and not parse_cidr(h)]
    if not targets:
        return
    compiled = [(name, name, RuleMatcher.compile_lines(lines, kind))]
    missing = [h for h in targets if RuleMatcher.match_domain(h, compiled)[0] != name]
    if missing:
        raise ValueError(f"missing service domains: {', '.join(missing)}")


def document_domains(text: str, config: dict) -> list[str]:
    """Read only the vendor's hostname list. Ignore unrelated third-party endpoints."""
    section = text.split(config["heading"] + "\n", 1)
    if len(section) != 2:
        raise ValueError("vendor hostname section not found")
    body = re.split(r"(?m)^#{1,2} ", section[1], maxsplit=1)[0]
    scope = re.compile(config["include"])
    values = {}
    for match in re.finditer(r"(?m)^[-*] `(\*\.)?([a-zA-Z0-9.-]+)`", body):
        wildcard, name = match.groups()
        name = name.lower()
        if is_valid_domain(name) and scope.fullmatch(name):
            values[name] = "DOMAIN-SUFFIX" if wildcard or name in config.get("suffix", []) else "DOMAIN"
    if not config["min"] <= len(values) <= config["max"] or not set(config["anchors"]) <= values.keys():
        raise ValueError("vendor hostname list outside expected scope or size")
    return [f"{kind},{name}" for name, kind in values.items()]


def supplement_domains(rule: dict) -> list[str]:
    """Only admit reviewed product namespaces, never arbitrary backup rules."""
    lines = []
    if doc := rule.get("document_domains"):
        lines.extend(document_domains(fetch_source(doc["url"]), doc))
    if config := rule.get("consensus_domains"):
        scope = re.compile(config["include"])
        feeds = set(config["sources"])
        if len(feeds) < 2 or not feeds.isdisjoint(rule.get("sources", [])):
            raise ValueError("consensus requires two separate non-primary sources")
        agreed = None
        for url in sorted(feeds):
            candidates = set()
            for line in fetch_source(url).splitlines():
                parts = strip_comment_and_yaml(line).lower().split(",")
                if len(parts) == 2 and parts[0] == "domain-suffix" and scope.fullmatch(parts[1]) and is_valid_domain(parts[1]):
                    candidates.add(parts[1])
            if not candidates:
                raise ValueError("empty product namespace in backup")
            agreed = candidates if agreed is None else agreed & candidates
        if not agreed or len(agreed) > config["max"]:
            raise ValueError("backup agreement outside expected size")
        lines.extend("DOMAIN-SUFFIX," + name for name in sorted(agreed))
    return list(dict.fromkeys(lines))


def process_rule(
    rule: dict,
    exclude_res: list[re.Pattern[str]],
    min_lines: int,
    max_drop_ratio: float,
    force: bool,
) -> dict:
    name = rule["name"]
    kind = rule["kind"]
    sources = rule.get("sources", [])
    merge_groups = rule.get("merge_groups", [])
    extra_local = rule.get("extra_local", [])
    allow_ip_nr = bool(rule.get("allow_ip_no_resolve", False))
    default_nr = bool(rule.get("default_no_resolve", False))
    preserve_comments = bool(rule.get("preserve_comments", False))
    allow_tld_suffix = bool(rule.get("allow_tld_suffix", False))
    rule_exclude_res = exclude_res + [re.compile(p) for p in rule.get("exclude_regex", [])]

    surge_path = SURGE_DIR / f"{name}.list"
    mihomo_path = MIHOMO_DIR / f"{name}.list"
    prev_lines = count_existing_lines(surge_path)

    errors: list[str] = []
    chosen_src = ""
    chosen_idx = -1
    surge_lines: list[str] = []
    mihomo_lines: list[str] = []

    try:
        supplement = supplement_domains(rule)
    except Exception as exc:
        # A broken source must not silently erase the service's deployed rules.
        errors.append(f"[supplement:{name}] {exc}")
        sources = merge_groups = []

    if merge_groups:
        raw_parts: list[str] = []
        used_srcs: list[str] = []
        max_fb_idx = 0
        all_ok = True
        for gi, grp in enumerate(merge_groups):
            grp_raw = None
            grp_src = ""
            grp_idx = -1
            for s_idx, src in enumerate(grp):
                try:
                    grp_raw = fetch_source(src)
                    grp_src = src
                    grp_idx = s_idx
                    break
                except Exception as exc:
                    errors.append(f"[group#{gi}:{src}] {exc}")
            if grp_raw is None:
                all_ok = False
                break
            raw_parts.append(grp_raw)
            used_srcs.append(grp_src)
            if grp_idx > max_fb_idx:
                max_fb_idx = grp_idx
        if all_ok:
            try:
                for ext in extra_local:
                    raw_parts.append(fetch_source(ext))
                raw_parts.extend(supplement)
                s_lines, m_lines = normalize_lines(
                    "\n".join(raw_parts),
                    kind=kind,
                    exclude_res=rule_exclude_res,
                    allow_ip_no_resolve=allow_ip_nr,
                    default_no_resolve=default_nr,
                    preserve_comments=preserve_comments,
                    allow_tld_suffix=allow_tld_suffix,
                )
                check_domain_coverage(name, kind, s_lines)
                check_domain_coverage(name, kind, m_lines)
                s_rule_cnt = sum(1 for l in s_lines if not l.startswith("#"))
                if s_rule_cnt < min_lines:
                    raise ValueError(f"Only {s_rule_cnt} valid lines (< min_lines={min_lines})")
                if not force and prev_lines >= 10 and s_rule_cnt < prev_lines * (1.0 - max_drop_ratio):
                    raise ValueError(
                        f"Circuit breaker: dropped from {prev_lines} to {s_rule_cnt} lines (>{int(max_drop_ratio*100)}%)"
                    )
                chosen_src = " + ".join(used_srcs)
                chosen_idx = max_fb_idx
                surge_lines = s_lines
                mihomo_lines = m_lines
            except Exception as exc:
                errors.append(f"[merge:{name}] {exc}")
    else:
        for idx, src in enumerate(sources):
            try:
                raw = fetch_source(src)
                # Merge optional extra_local files cleanly
                for ext in extra_local:
                    raw = raw + "\n" + fetch_source(ext)
                if supplement:
                    raw += "\n" + "\n".join(supplement)
                s_lines, m_lines = normalize_lines(
                    raw,
                    kind=kind,
                    exclude_res=rule_exclude_res,
                    allow_ip_no_resolve=allow_ip_nr,
                    default_no_resolve=default_nr,
                    preserve_comments=preserve_comments,
                    allow_tld_suffix=allow_tld_suffix,
                )
                check_domain_coverage(name, kind, s_lines)
                check_domain_coverage(name, kind, m_lines)
                s_rule_cnt = sum(1 for l in s_lines if not l.startswith("#"))
                if s_rule_cnt < min_lines:
                    raise ValueError(f"Only {s_rule_cnt} valid lines (< min_lines={min_lines})")
                if not force and prev_lines >= 10 and s_rule_cnt < prev_lines * (1.0 - max_drop_ratio):
                    raise ValueError(
                        f"Circuit breaker: dropped from {prev_lines} to {s_rule_cnt} lines (>{int(max_drop_ratio*100)}%)"
                    )
                chosen_src = src
                chosen_idx = idx
                surge_lines = s_lines
                mihomo_lines = m_lines
                break
            except Exception as exc:
                errors.append(f"[{src}] {exc}")

    if chosen_src:
        rule_count_s = sum(1 for l in surge_lines if not l.startswith("#"))
        rule_count_m = sum(1 for l in mihomo_lines if not l.startswith("#"))
        header = (
            f"# RuleHub: {name} ({kind})\n"
            f"# Source: {chosen_src}\n"
            f"# Lines: {rule_count_s}\n"
        )
        m_header = (
            f"# RuleHub: {name} ({kind})\n"
            f"# Source: {chosen_src}\n"
            f"# Lines: {rule_count_m}\n"
        )
        s_bytes = (header + "\n".join(surge_lines) + "\n").encode("utf-8")
        m_bytes = (m_header + "\n".join(mihomo_lines) + "\n").encode("utf-8")
        surge_path.write_bytes(s_bytes)
        mihomo_path.write_bytes(m_bytes)
        status = "OK" if chosen_idx == 0 else "FALLBACK"
        return {
            "name": name,
            "kind": kind,
            "status": status,
            "lines": rule_count_s,
            **({"supplement_domains": len(supplement)} if supplement else {}),
            "source": chosen_src,
            "fallback_index": chosen_idx,
            "sha256_surge": sha256_bytes(s_bytes),
            "sha256_mihomo": sha256_bytes(m_bytes),
            "errors": errors,
        }

    # All sources failed: preserve Last-Known-Good if present
    if surge_path.is_file() and mihomo_path.is_file() and prev_lines > 0:
        return {
            "name": name,
            "kind": kind,
            "status": "PRESERVED_LKG",
            "lines": prev_lines,
            "source": "LKG",
            "fallback_index": -1,
            "sha256_surge": sha256_bytes(surge_path.read_bytes()),
            "sha256_mihomo": sha256_bytes(mihomo_path.read_bytes()),
            "errors": errors,
        }

    return {
        "name": name,
        "kind": kind,
        "status": "FAILED",
        "lines": 0,
        "source": "",
        "fallback_index": -1,
        "sha256_surge": "",
        "sha256_mihomo": "",
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Surge & Mihomo rules from manifest.json")
    parser.add_argument("--force", action="store_true", help="Bypass drop-ratio circuit breaker")
    parser.add_argument("--workers", type=int, default=8, help="Concurrent fetch workers")
    parser.add_argument("--sync-surge-dir", type=str, default="", help="Copy dist/surge/*.list to target folder")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    exclude_res = [re.compile(p) for p in manifest.get("global_exclude_regex", [])]
    cb = manifest.get("circuit_breaker", {})
    min_lines = int(cb.get("min_lines", 1))
    max_drop_ratio = float(cb.get("max_drop_ratio", 0.5))
    rules = manifest["rules"]

    SURGE_DIR.mkdir(parents=True, exist_ok=True)
    MIHOMO_DIR.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        fut_map = {
            ex.submit(process_rule, r, exclude_res, min_lines, max_drop_ratio, args.force): r["name"]
            for r in rules
        }
        res_by_name: dict[str, dict] = {}
        for fut in concurrent.futures.as_completed(fut_map):
            res = fut.result()
            res_by_name[res["name"]] = res
            tag = res["status"]
            print(f"[{tag:13}] {res['name']:20} {res['lines']:6} lines <- {res['source']}")
            if tag in ("FALLBACK", "PRESERVED_LKG", "FAILED"):
                for err in res["errors"]:
                    print(f"    ! {err}")

    for r in rules:
        results.append(res_by_name[r["name"]])

    ok = sum(1 for x in results if x["status"] == "OK")
    fb = sum(1 for x in results if x["status"] == "FALLBACK")
    lkg = sum(1 for x in results if x["status"] == "PRESERVED_LKG")
    fail = sum(1 for x in results if x["status"] == "FAILED")

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    status_obj = {
        "built_at": now,
        "total": len(results),
        "ok": ok,
        "fallback": fb,
        "lkg_preserved": lkg,
        "failed": fail,
        "rules": results,
    }
    (DIST_DIR / "status.json").write_text(
        json.dumps(status_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    checksum_lines: list[str] = []
    for item in results:
        if item["sha256_surge"]:
            checksum_lines.append(f"{item['sha256_surge']}  surge/{item['name']}.list")
        if item["sha256_mihomo"]:
            checksum_lines.append(f"{item['sha256_mihomo']}  mihomo/{item['name']}.list")
    tpl_file = MIHOMO_DIR / "router_template.yaml"
    if tpl_file.is_file():
        checksum_lines.append(f"{sha256_bytes(tpl_file.read_bytes())}  mihomo/router_template.yaml")
    (DIST_DIR / "manifest_checksums.txt").write_text(
        "\n".join(checksum_lines) + "\n", encoding="utf-8", newline="\n"
    )

    valid_names = {r["name"] for r in rules}
    valid_lower = {n.lower() for n in valid_names}
    pruned = 0
    for d in (SURGE_DIR, MIHOMO_DIR):
        for p in list(d.glob("*.list")):
            if p.stem.startswith("Local_"):
                continue
            if p.stem not in valid_names and p.stem.lower() not in valid_lower:
                p.unlink()
                pruned += 1
    if pruned:
        print(f"Pruned {pruned} obsolete .list files from dist/")

    if args.sync_surge_dir:
        dest = pathlib.Path(args.sync_surge_dir)
        dest.mkdir(parents=True, exist_ok=True)
        for p in list(dest.glob("*.list")):
            if p.stem.startswith("Local_"):
                continue
            if p.stem not in valid_names and p.stem.lower() not in valid_lower:
                p.unlink()
        copied = 0
        for p in sorted(SURGE_DIR.glob("*.list")):
            shutil.copy2(p, dest / p.name)
            copied += 1
        print(f"Synced {copied} Surge rule lists to {dest}")

    print(f"Summary: total={len(results)} ok={ok} fallback={fb} lkg_preserved={lkg} failed={fail}")
    return 1 if fail > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
