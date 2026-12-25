#!/usr/bin/env python3
"""
RuleHub on-demand live 3-device verifier (stdlib only, zero hardcoded secrets).

Env vars (or pass via CLI flags):
  RULEHUB_API_URL   e.g. http://100.64.0.10:18767
  RULEHUB_API_KEY   Router RuleHub remote API token
  SURGE_MCP_HOSTS   comma-separated host:port list (e.g. surge-phone.example.ts.net:6171,surge-tablet.example.ts.net:6171)
  SURGE_MCP_KEY     Surge MCP API key

Example:
  python scripts/verify_live.py
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.request

import routing_checks as checks

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "routing_spec.json"
RETIRED_GROUPS = {"Bahamut", "YouTube", "MetaMuse", "Facebook", "WhatsApp", "Instagram", "Twitter", "Gemini", "Claude", "BiliBiliIntl", "AI_Other", "ins"}
GROUP_TYPES = {"Selector", "URLTest", "Fallback", "LoadBalance"}
RETIRED_MODULES = ("multisearch", "10_全端_核心私密通道保护", "21_iOS_微博去广告脚本", "解除微信链接限制")
BAD_NODE_RE = re.compile(r"(?i)(Premium|\d+\s*GB?\b|Expire|Traffic|剩余|到期|套餐|重置|Russia|俄罗斯|俄羅斯|Turkey|土耳其|🇷🇺|🇹🇷)")

def _http_json(url: str, headers: dict[str, str] | None = None, body: dict | None = None, timeout: int = 12) -> tuple[int, dict, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        # Handle SSE-wrapped MCP responses
        if "text/event-stream" in resp_headers.get("content-type", "") or raw.startswith("event:"):
            for line in raw.splitlines():
                if line.startswith("data:"):
                    raw = line[5:].strip()
                    break
        return resp.status, json.loads(raw), resp_headers


def _check_router(base_url: str, token: str, spec: dict) -> list[str]:
    errors: list[str] = []
    base = base_url.rstrip("/")
    hdr = {"X-RuleHub-Key": token}

    print(f"\n[Router] {base}")
    code, hz, _ = _http_json(f"{base}/healthz")
    if code != 200 or not hz.get("ok") or hz.get("engine") != "rulehub-httpd":
        errors.append(f"healthz bad: code={code} body={hz}")
    else:
        print(f"  OK healthz: v{hz.get('version')} ({hz.get('engine')})")

    _, st, _ = _http_json(f"{base}/cgi-bin/api.sh?action=status", headers=hdr)
    expected_count = len(checks.expected_chain(spec, router=True))
    rp_count = st.get("rule_providers_count")
    last_status = str(st.get("last_status", ""))
    print(f"  status: storage={st.get('storage')} last_sync={st.get('last_sync')} last_status={last_status} rp={rp_count}")
    if not st.get("has_template") or st.get("mihomo_version") is None or rp_count != expected_count:
        errors.append(f"unexpected router status: has_template={st.get('has_template')} rp={rp_count}")

    _, px_data, _ = _http_json(f"{base}/mc/proxies", headers=hdr)
    proxies = px_data.get("proxies", {})
    obs_groups = sorted(set(proxies.keys()) & RETIRED_GROUPS)
    if obs_groups:
        errors.append(f"obsolete groups still present: {obs_groups}")

    live_groups = {k for k, v in proxies.items() if isinstance(v, dict) and v.get("type") in GROUP_TYPES}
    spec_m_groups = {g["id"] for g in spec["groups"] if "mihomo" in g.get("platforms", [])} | {"GLOBAL"}
    extra_groups = sorted(live_groups - spec_m_groups)
    missing_groups = sorted(spec_m_groups - live_groups)
    if extra_groups:
        errors.append(f"unexpected extra groups vs spec: {extra_groups}")
    if missing_groups:
        errors.append(f"missing groups vs spec: {missing_groups}")

    px_nodes = proxies.get("Proxies", {}).get("all", [])
    bad_nodes = [n for n in px_nodes if BAD_NODE_RE.search(n)]
    if bad_nodes:
        errors.append(f"Proxies contains filtered nodes: {bad_nodes}")
    state = "FAIL" if extra_groups or missing_groups or obs_groups or bad_nodes else "OK"
    print(f"  {state} proxies: groups={len(live_groups)}/{len(spec_m_groups)}, Proxies={len(px_nodes)} (bad={len(bad_nodes)}), missing={missing_groups}, extra={extra_groups}, obs={obs_groups}")

    _, rp_data, _ = _http_json(f"{base}/mc/providers/rules", headers=hdr)
    providers = rp_data.get("providers", {})
    zero_rp = [k for k, v in providers.items() if v.get("ruleCount", 0) == 0 and not k.startswith("Local_")]
    obs_rp = sorted(set(providers.keys()) & RETIRED_GROUPS)
    if len(providers) != expected_count or zero_rp or obs_rp:
        errors.append(f"providers issue: count={len(providers)} zero={zero_rp} obs={obs_rp}")
    else:
        print(f"  OK rule-providers: {len(providers)}/{expected_count} (zero=[], obs=[])")
    _, data, _ = _http_json(f"{base}/mc/rules", headers=hdr)
    errors.extend(checks.router_errors(spec, providers, data["rules"]))
    return errors


def _mcp_call(host: str, key: str, session_id: str | None, method: str, params: dict, req_id: int = 1) -> tuple[dict, str | None]:
    url = f"http://{host}/v1/mcp"
    headers = {
        "X-Key": key,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
    _, data, rh = _http_json(url, headers=headers, body=payload, timeout=20)
    return data, rh.get("mcp-session-id", session_id)


def _extract_mcp_text(resp: dict) -> str:
    content = resp.get("result", {}).get("content", [])
    if content and isinstance(content, list):
        return str(content[0].get("text", ""))
    return json.dumps(resp, ensure_ascii=False)


def _check_surge(host: str, key: str, spec: dict, http_probes: bool = False) -> list[str]:
    errors: list[str] = []
    print(f"\n[Surge] {host}")
    _, sid = _mcp_call(
        host,
        key,
        None,
        "initialize",
        {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "rulehub-verify", "version": "1.0"}},
        req_id=1,
    )

    mod_resp, sid = _mcp_call(host, key, sid, "tools/call", {"name": "list_modules", "arguments": {}}, req_id=2)
    mod_txt = _extract_mcp_text(mod_resp)
    try:
        mod_json = json.loads(mod_txt)
        enabled = mod_json.get("enabled", [])
    except Exception:
        enabled = []
    bad_on = [m for m in enabled if any(bad in m for bad in RETIRED_MODULES)]
    if bad_on:
        errors.append(f"retired/broken modules enabled: {bad_on}")
    else:
        print(f"  OK modules: enabled={len(enabled)}, bad_on=[]")

    # Strict JSON policy group diff against routing_spec.json
    grp_resp, sid = _mcp_call(host, key, sid, "tools/call", {"name": "list_policy_groups", "arguments": {}}, req_id=3)
    grp_raw = json.loads(_extract_mcp_text(grp_resp))
    grp_obj = grp_raw.get("groups", grp_raw) if isinstance(grp_raw, dict) else grp_raw
    if isinstance(grp_obj, dict):
        live_g_names = set(grp_obj.keys())
    else:
        live_g_names = {x.get("name") for x in grp_obj if isinstance(x, dict) and x.get("name")}
    spec_s_groups = {
        g.get("surge_name", g["id"]) for g in spec["groups"] if "surge" in g.get("platforms", [])
    } | {"机场流量", "Airport_Main", "All_Nodes"}
    extra_g = sorted(live_g_names - spec_s_groups)
    missing_g = sorted(spec_s_groups - live_g_names)
    if extra_g:
        errors.append(f"extra groups vs spec: {extra_g}")
    if missing_g:
        errors.append(f"missing groups vs spec: {missing_g}")
    member_errors = checks.surge_member_errors(spec, grp_obj)
    errors.extend(member_errors)
    if not extra_g and not missing_g and not member_errors:
        print(f"  OK groups: {len(live_g_names)}/{len(spec_s_groups)} exact match")

    # External resources health check
    ext_resp, sid = _mcp_call(host, key, sid, "tools/call", {"name": "list_external_resources", "arguments": {}}, req_id=4)
    ext_raw = json.loads(_extract_mcp_text(ext_resp))
    ext_items: list[dict] = []
    if isinstance(ext_raw, dict):
        for v in ext_raw.values():
            if isinstance(v, list):
                ext_items.extend(x for x in v if isinstance(x, dict))
    elif isinstance(ext_raw, list):
        ext_items.extend(x for x in ext_raw if isinstance(x, dict))
    bad_ext = [x for x in ext_items if x.get("ready") is False or x.get("status") not in (None, "ready", "ok", "downloaded") or x.get("error")]
    if not ext_items or bad_ext:
        errors.append(f"external resources issue: total={len(ext_items)} bad={len(bad_ext)}")
    else:
        print(f"  OK external resources: {len(ext_items)}/{len(ext_items)} (bad=0)")

    request_id = 10

    def call(tool, **arguments):
        nonlocal sid, request_id
        request_id += 1
        response, sid = _mcp_call(host, key, sid, "tools/call",
                                   {"name": tool, "arguments": arguments}, req_id=request_id)
        return json.loads(_extract_mcp_text(response))

    errors.extend(checks.check_surge_routes(spec, call))
    if http_probes:
        errors.extend(checks.check_surge_http(spec, call))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live Router RuleHub & Surge devices via API/MCP")
    parser.add_argument("--router-url", default=os.environ.get("RULEHUB_API_URL", ""))
    parser.add_argument("--router-token", default=os.environ.get("RULEHUB_API_KEY", ""))
    parser.add_argument("--surge-hosts", default=os.environ.get("SURGE_MCP_HOSTS", ""))
    parser.add_argument("--surge-key", default=os.environ.get("SURGE_MCP_KEY", ""))
    parser.add_argument("--surge-http", action="store_true", help="Send real HTTPS HEAD probes through Surge using active policies")
    args = parser.parse_args()

    if not args.router_url and not args.surge_hosts:
        print("No targets specified. Provide --router-url / RULEHUB_API_URL and/or --surge-hosts / SURGE_MCP_HOSTS.", file=sys.stderr)
        return 2

    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    all_errors: dict[str, list[str]] = {}

    if args.router_url:
        if not args.router_token:
            print("RULEHUB_API_KEY / --router-token is required with --router-url", file=sys.stderr)
            return 2
        try:
            all_errors[args.router_url] = _check_router(args.router_url, args.router_token, spec)
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as exc:
            all_errors[args.router_url] = [f"request failed: {exc}"]

    if args.surge_hosts:
        if not args.surge_key:
            print("SURGE_MCP_KEY / --surge-key is required with --surge-hosts", file=sys.stderr)
            return 2
        for host in [h.strip() for h in args.surge_hosts.split(",") if h.strip()]:
            try:
                all_errors[host] = _check_surge(host, args.surge_key, spec, args.surge_http)
            except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as exc:
                all_errors[host] = [f"request failed: {exc}"]

    print("\n=== Live Verification Summary ===")
    failed = False
    for target, errs in all_errors.items():
        if errs:
            failed = True
            print(f"FAIL  {target}")
            for e in errs:
                print(f"      - {e}")
        else:
            print(f"PASS  {target}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
