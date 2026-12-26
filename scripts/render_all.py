#!/usr/bin/env python3
"""
RuleHub Single-Source Renderer (stdlib-only)
从 routing_spec.json + secrets.local.json + manifest.json 一键渲染：
  - 三端 Surge 配置：Surge_Optimized/{iPhone,iPad,Mac}.conf, MyProxies.dconf, Providers.dconf, Groups.dconf, Rules.dconf
  - 路由器 Mihomo 配置：Router_RuleHub/RHGitHub.yaml, RHLocal.yaml

用法：
  python scripts/render_all.py
  python scripts/render_all.py --surge-source router
  python scripts/render_all.py --surge-source jsdelivr
  python scripts/render_all.py --surge-source local
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

TOP_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:")

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKSPACE = ROOT.parent
SPEC_PATH = ROOT / "routing_spec.json"
MANIFEST_PATH = ROOT / "manifest.json"
SECRETS_PATH = ROOT / "secrets.local.json"

SURGE_OUT = WORKSPACE / "Surge_Optimized"
ROUTER_OUT = WORKSPACE / "Router_RuleHub"


def write_lf(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def surge_rule_url(name: str, spec: dict, secrets: dict, source: str) -> tuple[str, bool]:
    repo = spec["repo"]
    branch = spec["branch"]
    if source == "local":
        return f"rules/{name}.list", False
    if source == "jsdelivr":
        return f"https://testingcf.jsdelivr.net/gh/{repo}@{branch}/dist/surge/{name}.list", True
    if source == "router":
        r = secrets["router"]
        return f"http://{r['ts_ip']}:{r['mirror_port']}/surge/{name}.list", True
    return f"https://raw.githubusercontent.com/{repo}/{branch}/dist/surge/{name}.list", True


def quote_surge_policy(name: str) -> str:
    return f'"{name}"' if " " in name else name


def render_surge_device(device: str, spec: dict, secrets: dict) -> str:
    dev_cfg = spec["surge_device_overrides"][device]
    lines = ["[General]"]
    for k, v in spec["surge_general_shared"]:
        if isinstance(v, str) and v.startswith("$SECRET:"):
            v = secrets[v.split(":", 1)[1]]
        lines.append(f"{k} = {v}")
    for k, v in dev_cfg.get("extra_general", []):
        lines.append(f"{k} = {v}")

    lines += ["", "[Proxy]", "#!include MyProxies.dconf", ""]
    lines += ["[Proxy Group]", "#!include Groups.dconf", "#!include Providers.dconf", ""]
    lines += ["[Rule]"]
    for r in dev_cfg.get("extra_rules", []):
        lines.append(r)
    lines += ["#!include Rules.dconf", "FINAL,Final,dns-failed", ""]
    lines += ["[Host]", "#!include Rules.dconf", ""]

    if dev_cfg.get("ssid_suspend", False):
        lines += ["[SSID Setting]", f"SSID:{secrets['surge_home_ssid']} suspend=true", ""]

    lines += [
        "[MITM]",
        f"ca-passphrase = {secrets['surge_mitm_passphrase']}",
        f"ca-p12 = {secrets['surge_mitm_ca_p12']}",
        "hostname = -*.snssdk.com, -tnc*-*.zijieapi.com",
        "",
        "[Tailscale *]",
        "#!include MyProxies.dconf",
    ]
    return "\n".join(lines)


def render_surge_my_proxies(secrets: dict) -> str:
    ts = secrets["surge_tailscale_sections"]
    lines = ["[Proxy]", "# 由 RuleHub/scripts/render_all.py 自动生成（如需新增节点请编辑 secrets.local.json 后重新渲染）"]
    for pname, sec in ts.items():
        lines.append(f"{pname} = tailscale, section-name={sec}")
    for extra in secrets.get("extra_surge_proxies", []):
        lines.append(extra)
    lines.append("")
    for _pname, sec in ts.items():
        lines.append(f"[Tailscale {sec}]")
        lines.append("interactive-login = true")
        lines.append("")
    return "\n".join(lines).rstrip("\n")


def render_surge_providers(secrets: dict) -> str:
    url = secrets["surge_airport_url"]
    return "\n".join([
        "[Proxy Group]",
        f'机场流量 = select, policy-path={url}, update-interval=-1, no-alert=0, hidden=0, include-all-proxies=0, policy-regex-filter=(GB|\\d+\\s*G\\b|Expire|Traffic|剩余|到期|套餐|重置), category=信息',
        f'Airport_Main = select, policy-path={url}, update-interval=-1, no-alert=0, hidden=1, include-all-proxies=0, external-policy-name-prefix="[主] ", policy-regex-filter=^(?!.*(GB|\\d+\\s*G\\b|Expire|Traffic|剩余|到期|套餐|重置)).*$',
        "All_Nodes = select, no-alert=0, hidden=1, include-all-proxies=0, include-other-group=Airport_Main",
    ])


def render_surge_groups(spec: dict) -> str:
    lines = ["[Proxy Group]"]
    rf = spec["region_filters"]
    for g in spec["groups"]:
        if "surge" not in g.get("platforms", []):
            continue
        name = g.get("surge_name", g["id"])
        gtype = g["surge_type"]
        parts = [gtype]
        if "surge_members" in g:
            parts.extend(g["surge_members"])
        parts.extend(["no-alert=0", "hidden=0"])
        if g.get("surge_eval_before_use"):
            parts.append("evaluate-before-use=true")
        parts.append("include-all-proxies=0")
        if "surge_include_other_group" in g:
            parts.append(f"include-other-group={g['surge_include_other_group']}")
        elif "region" in g:
            parts.append("include-other-group=All_Nodes")
            parts.append(f"policy-regex-filter={rf[g['region']]}")
        if "category" in g:
            parts.append(f"category={g['category']}")
        lines.append(f"{name} = " + ", ".join(parts))
    return "\n".join(lines)


def render_surge_rules(spec: dict, secrets: dict, source: str) -> str:
    repo = spec["repo"]
    r = secrets["router"]
    group_name_map = {g["id"]: g.get("surge_name", g["id"]) for g in spec["groups"]}
    lines = [
        "[Rule]",
        f"# 由 RuleHub/scripts/render_all.py 自动生成（单一源：routing_spec.json -> {repo}）",
        "# 一键切换规则源（在 RuleHub 目录运行）：",
        f"#   GitHub Raw（默认）：python scripts/switch_base_url.py --github {repo} --cdn raw",
        f"#   jsDelivr CDN：      python scripts/switch_base_url.py --github {repo} --cdn jsdelivr  (testingcf.jsdelivr.net)",
        f"#   路由器本地镜像：    python scripts/switch_base_url.py --router {r['ts_ip']}:{r['mirror_port']}",
        "#   iCloud 离线本地：   python scripts/switch_base_url.py --local",
        "# === RULEHUB_BEGIN ===",
    ]
    for item in spec["routing_rules"]:
        if "comment" in item:
            if "platforms" in item and "surge" not in item["platforms"]:
                continue
            lines.append("")
            lines.append(f"# {item['comment']}")
            continue
        if "raw_surge" in item:
            lines.append(item["raw_surge"])
            continue
        if "set" not in item:
            continue
        sname = item["set"]
        kind = item.get("kind", "classical_non_ip")
        rtype = "DOMAIN-SET" if kind == "domainset" else "RULE-SET"
        pol = group_name_map.get(item["policy"], item["policy"])
        pol = quote_surge_policy(pol)
        ref, is_remote = surge_rule_url(sname, spec, secrets, source)
        parts = [rtype, ref, pol]
        if item.get("ext", False):
            parts.append("extended-matching")
        if is_remote:
            parts.append("update-interval=86400")
        lines.append(",".join(parts))
    lines += ["", "# === RULEHUB_END ===", "", "[Host]"]
    lines.extend(secrets["surge_hosts"])
    return "\n".join(lines)


def render_mihomo_yaml(spec: dict, manifest: dict, secrets: dict, mode: str) -> str:
    """mode: 'github' | 'local_mirror'"""
    repo = spec["repo"]
    branch = spec["branch"]
    r_cfg = secrets["router"]
    core = spec["mihomo_core"]
    mrf = spec["region_filters"]
    group_name_map = {g["id"]: g.get("mihomo_name", g["id"]) for g in spec["groups"]}

    if mode == "local_mirror":
        src_desc = f"路由器本地镜像 http://127.0.0.1:{r_cfg['mirror_port']}/mihomo/（配合 rulehub 插件 v2.0）"
        base_url = f"http://127.0.0.1:{r_cfg['mirror_port']}/mihomo"
    else:
        src_desc = f"{repo} (GitHub Raw，与三端 Surge 100% 同源)"
        base_url = f"https://raw.githubusercontent.com/{repo}/{branch}/dist/mihomo"

    lines = [
        "# 由 RuleHub/scripts/render_all.py 自动生成（单一源：routing_spec.json）",
        "# 适配：Merlin Clash 1.3.0.A64 + Mihomo v1.19.34",
        f"# 规则源：{src_desc}",
        "",
    ]

    extra_p = secrets.get("extra_clash_proxies", [])
    if extra_p:
        lines.append("proxies:")
        for ep in extra_p:
            lines.append(f"  - {ep}")
    else:
        lines.append("proxies:")

    lines += [
        "",
        "proxy-providers:",
        "  Full:",
        "    type: http",
        f'    url: "{secrets["clash_airport_url"]}"',
        "    interval: 3600",
        "    path: ./proxyProviders/Full.yaml",
        "    health-check:",
        "      enable: true",
        "      interval: 600",
        "      url: http://www.gstatic.com/generate_204",
        "",
        "proxy-groups:",
    ]

    for g in spec["groups"]:
        if "mihomo" not in g.get("platforms", []):
            continue
        name = g.get("mihomo_name", g["id"])
        gtype = g["mihomo_type"]
        lines.append(f"  - name: {name}")
        lines.append(f"    type: {gtype}")
        if "region" in g:
            lines.append("    use:")
            lines.append("      - Full")
            lines.append(f"    filter: '{mrf[g['region']]}'")
            if gtype == "url-test":
                lines.append("    url: 'https://www.gstatic.com/generate_204'")
                lines.append("    interval: 300")
                lines.append("    tolerance: 50")
        else:
            lines.append("    proxies:")
            for mem in g["mihomo_members"]:
                lines.append(f"      - {mem}")

    lines += ["", "rules:"]
    if mode == "local_mirror":
        lines.append("  # 0. 路由器 WebUI 实时自定义规则（免开 Clash 热生效，优先级最高）")
        for hk in spec.get("mihomo_local_hooks", []):
            pol = group_name_map.get(hk["policy"], hk["policy"])
            lines.append(f"  - RULE-SET,{hk['name']},{pol}")

    for item in spec["routing_rules"]:
        if "comment" in item:
            if "platforms" in item and "mihomo" not in item["platforms"]:
                continue
            lines.append("")
            lines.append(f"  # {item['comment']}")
            continue
        if "raw_mihomo" in item:
            lines.append(f"  - {item['raw_mihomo']}")
            continue
        if "set" not in item:
            continue
        sname = item["set"]
        pol = group_name_map.get(item["policy"], item["policy"])
        if item.get("mihomo_no_resolve", False):
            lines.append(f"  - RULE-SET,{sname},{pol},no-resolve")
        else:
            lines.append(f"  - RULE-SET,{sname},{pol}")
    lines.append("  - MATCH,Final")

    lines += [
        "",
        "rule-providers:",
    ]

    if mode == "local_mirror":
        for hk in spec.get("mihomo_local_hooks", []):
            hn = hk["name"]
            lines += [
                f"  {hn}:",
                "    type: http",
                "    behavior: classical",
                "    format: text",
                "    interval: 300",
                f"    path: ./rules/rulehub/{hn}.list",
                f'    url: "{base_url}/{hn}.list"',
            ]

    for mr in manifest["rules"]:
        mname = mr["name"]
        mkind = mr["kind"]
        behavior = "domain" if mkind == "domainset" else ("ipcidr" if mkind == "ip" else "classical")
        lines += [
            f"  {mname}:",
            "    type: http",
            f"    behavior: {behavior}",
            "    format: text",
            "    interval: 86400",
            f"    path: ./rules/rulehub/{mname}.list",
            f'    url: "{base_url}/{mname}.list"',
        ]

    lines += [
        "",
        f"port: {core['port']}",
        f"socks-port: {core['socks_port']}",
        f"redir-port: {core['redir_port']}",
        "allow-lan: true",
        "mode: rule",
        "log-level: error",
        f"external-controller: {r_cfg['mc_api']}",
        "experimental:",
        "  ignore-resolve-fail: true",
        "external-ui: dashboard",
        f'secret: "{r_cfg["mc_secret"]}"',
        "geodata-mode: true",
        "geox-url:",
        f'  geoip: "{core["geox_geoip"]}"',
        f'  geosite: "{core["geox_geosite"]}"',
        f'  asn: "{core["geox_asn"]}"',
        "ipv6: false",
        "unified-delay: true",
        "",
        "hosts:",
    ]
    for hk, hv, hc in core["hosts"]:
        suffix = f" # {hc}" if hc else ""
        lines.append(f"  {hk}: {hv}{suffix}")

    lines += [
        "",
        f"routing-mark: {core['routing_mark']}",
        "",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  listen: :23453",
        "  default-nameserver:",
        "    - 223.5.5.5",
        "    - 8.8.8.8",
        "  proxy-server-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "  enhanced-mode: redir-host",
        "  nameserver:",
        "    - https://223.5.5.5/dns-query",
        "    - tls://101.101.101.101:853",
        "    - https://1.12.12.12/dns-query",
        "  fallback:",
        "    - https://public.dns.iij.jp/dns-query",
        "    - tcp://208.67.222.222:443",
        "    - tls://dns.google",
        "  fallback-filter:",
        "    geoip: true",
        "    ipcidr:",
        "      - 240.0.0.0/4",
        "    domain:",
    ]
    for dom in core["fallback_filter_domains"]:
        lines.append(f"      - '{dom}'")

    lines += ["", "tproxy: true", f"tproxy-port: {core['tproxy_port']}"]
    return "\n".join(lines)


def render_mihomo_template(spec: dict, manifest: dict) -> str:
    """Public secret-free Mihomo YAML template rendered locally by the router plugin."""
    tpl_secrets = {
        "clash_airport_url": "__RULEHUB_SUB_URL__",
        "router": {
            "mirror_port": 18767,
            "mc_api": "__RULEHUB_MC_API__",
            "mc_secret": "__RULEHUB_MC_SECRET__",
        },
        "extra_clash_proxies": [],
    }
    text = render_mihomo_yaml(spec, manifest, tpl_secrets, "local_mirror")
    out_lines = []
    for line in text.splitlines():
        if line.startswith("# 规则源："):
            out_lines.append("# 规则源：公开模板（由路由器 RuleHub 插件注入本地订阅 URL、API/Secret 与规则源后热重载）")
            continue
        if "http://127.0.0.1:18767/mihomo/Local_" in line:
            line = line.replace("http://127.0.0.1:18767/mihomo/", "__RULEHUB_LOCAL_BASE__/")
        elif "http://127.0.0.1:18767/mihomo/" in line:
            line = line.replace("http://127.0.0.1:18767/mihomo/", "__RULEHUB_RULE_BASE__/")
        out_lines.append(line)
    return "\n".join(out_lines)


def _secret_probes(secrets: dict) -> list[str]:
    probes: list[str] = []
    for k in ("surge_airport_url", "clash_airport_url", "surge_mitm_passphrase", "bark_url"):
        val = secrets.get(k)
        if isinstance(val, str) and len(val) >= 8:
            probes.append(val)
    bark = secrets.get("bark_url")
    if isinstance(bark, str) and "/" in bark:
        key_seg = bark.rstrip("/").rsplit("/", 1)[-1]
        if len(key_seg) >= 12:
            probes.append(key_seg)
    ca = secrets.get("surge_mitm_ca_p12")
    if isinstance(ca, str) and len(ca) > 24:
        probes.append(ca[:24])
    doh = secrets.get("surge_encrypted_dns")
    if isinstance(doh, str):
        first = doh.split(",")[0].strip()
        if len(first) > 20:
            probes.append(first)
    return probes


def validate_rendered_yaml(label: str, text: str, secret_probes: list[str] | None = None) -> list[str]:
    errors: list[str] = []
    seen: dict[str, int] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            continue
        m = TOP_KEY_RE.match(line)
        if not m:
            continue
        key = m.group(1)
        if key == "profile":
            errors.append(f"{label}:{lineno} forbidden top-level key 'profile:'")
        if key in seen:
            errors.append(f"{label}:{lineno} duplicate top-level key '{key}:' (first at line {seen[key]})")
        else:
            seen[key] = lineno
    for probe in secret_probes or ():
        if probe and probe in text:
            errors.append(f"{label} contains secret value (redacted)")
            break
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Surge & Mihomo configs from single source")
    parser.add_argument("--surge-source", choices=["github", "jsdelivr", "router", "local"], default="github")
    parser.add_argument("--template-only", action="store_true", help="Render only public dist/mihomo/router_template.yaml (no secrets needed)")
    args = parser.parse_args()

    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    secrets: dict | None = None
    if SECRETS_PATH.is_file():
        secrets = json.loads(SECRETS_PATH.read_text(encoding="utf-8"))
    probes = _secret_probes(secrets) if secrets else []

    tpl_text = render_mihomo_template(spec, manifest)
    tpl_errs = validate_rendered_yaml("router_template.yaml", tpl_text, probes)
    if tpl_errs:
        print("[RENDER GATE BLOCKED]", *tpl_errs, sep="\n  - ", file=sys.stderr)
        return 1

    tpl_out = ROOT / "dist" / "mihomo" / "router_template.yaml"
    write_lf(tpl_out, tpl_text)
    if args.template_only:
        print(f"Rendered public template: {tpl_out}")
        return 0

    if secrets is None:
        print(f"Missing {SECRETS_PATH}. Copy secrets.example.json -> secrets.local.json first.", file=sys.stderr)
        return 1

    rh_gh_text = render_mihomo_yaml(spec, manifest, secrets, "github")
    rh_local_text = render_mihomo_yaml(spec, manifest, secrets, "local_mirror")
    rh_errs = validate_rendered_yaml("RHGitHub.yaml", rh_gh_text) + validate_rendered_yaml("RHLocal.yaml", rh_local_text)
    if rh_errs:
        print("[RENDER GATE BLOCKED]", *rh_errs, sep="\n  - ", file=sys.stderr)
        return 1

    for dev in ("iPhone", "iPad", "Mac"):
        write_lf(SURGE_OUT / f"{dev}.conf", render_surge_device(dev, spec, secrets))
    write_lf(SURGE_OUT / "MyProxies.dconf", render_surge_my_proxies(secrets))
    write_lf(SURGE_OUT / "Providers.dconf", render_surge_providers(secrets))
    write_lf(SURGE_OUT / "Groups.dconf", render_surge_groups(spec))
    write_lf(SURGE_OUT / "Rules.dconf", render_surge_rules(spec, secrets, args.surge_source))

    write_lf(ROUTER_OUT / "RHGitHub.yaml", rh_gh_text)
    write_lf(ROUTER_OUT / "RHLocal.yaml", rh_local_text)

    print(f"Rendered 7 Surge files (source={args.surge_source}) + 2 Router YAMLs + public router_template.yaml from single source!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
