"""Compare secondary app feeds with the effective domain routing. Never publish candidates."""
import concurrent.futures
import json
import re
from collections import Counter

import build_rules as build
from rule_matcher import RuleMatcher


def compare(lines, owner, match):
    result = {"final": set(), "blocked": set(), "other": set()}
    for line in lines:
        parts = build.strip_comment_and_yaml(line).split(",")
        if len(parts) < 2 or parts[0].upper() not in ("DOMAIN", "DOMAIN-SUFFIX"):
            continue
        host = parts[1].lower().strip()
        if not build.is_valid_domain(host) or "*" in host:
            continue
        selected, _ = match(host)
        if selected == owner:
            continue
        key = "final" if selected == "FINAL" else "blocked" if "Reject" in selected else "other"
        result[key].add(host)
    return result


def secondary_sources(rule, active):
    groups = list(rule.get("merge_groups") or [rule.get("sources", [])])
    groups.extend([rule.get("audit_sources", []), rule.get("consensus_domains", {}).get("sources", [])])
    return sorted({url for group in groups for url in group if url.startswith("https://")
                   and url not in active and "ruleset-mirror.skk.moe/" not in url})


def inspect(rule, active, matcher, exclusions):
    owner = rule["name"]
    votes = Counter()
    blocked, other = set(), set()
    urls = secondary_sources(rule, active)
    failed = 0
    for url in urls:
        try:
            raw = build.fetch_source(url, timeout=12)
            lines, _ = build.normalize_lines(raw, rule["kind"], exclusions)
            if not lines:
                raise ValueError("empty")
        except (OSError, RuntimeError, ValueError):
            failed += 1
            continue
        report = compare(lines, owner, matcher.match)
        votes.update(report["final"])
        blocked.update(report["blocked"])
        other.update(report["other"])
    return owner, len(urls), failed, votes, len(other), len(blocked)


def main():
    manifest = json.loads(build.MANIFEST_PATH.read_text(encoding="utf8"))
    spec = json.loads((build.ROOT / "routing_spec.json").read_text(encoding="utf8"))
    status = json.loads((build.DIST_DIR / "status.json").read_text(encoding="utf8"))
    active = {r["name"]: set(r["source"].split(" + ")) for r in status["rules"]}
    matcher = RuleMatcher("surge", build.SURGE_DIR, spec, manifest)
    order = [r["set"] for r in spec["routing_rules"] if "set" in r]
    apps = set(order[order.index("Duolingo"):order.index("Global")])
    rules = [r for r in manifest["rules"] if r["name"] in apps and r["kind"] == "classical_non_ip"]
    print("### 应用规则来源核对")
    print("按域名模拟首条匹配，仅供核查。没有独立备用源显示 0/0，第三方服务不会自动并入。")
    print("\n| 应用 | 可用备用源 | 落到兜底 | 已有其他规则 | 已拦截 | 兜底样例（来源数优先） |")
    print("|---|---:|---:|---:|---:|---|")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = []
        for rule in rules:
            excluded = manifest.get("global_exclude_regex", []) + rule.get("exclude_regex", [])
            jobs.append(pool.submit(inspect, rule, active[rule["name"]], matcher, [re.compile(p) for p in excluded]))
        for job in jobs:
            owner, total, failed, votes, other, blocked = job.result()
            examples = sorted(votes, key=lambda h: (-votes[h], h))[:5]
            sample = ", ".join(f"`{h}` ({votes[h]})" for h in examples)
            print(f"| {owner} | {total-failed}/{total} | {len(votes)} | {other} | {blocked} | {sample} |")
    for row in status["rules"]:
        if row["status"] == "PRESERVED_LKG":
            print(f"\n**{row['name']} 沿用旧版**，请检查 dist/status.json 中的失败原因。")
        if row.get("supplement_domains"):
            print(f"\n{row['name']} 自动来源通过校验的专用域名数为 {row['supplement_domains']}。")


if __name__ == "__main__":
    main()
