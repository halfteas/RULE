#!/usr/bin/env python3
"""
RuleHub automated test suite (stdlib unittest only, zero external deps).
Run locally or in CI:
  python -m unittest discover -s tests -v
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "manifest.json"
SPEC_PATH = ROOT / "routing_spec.json"
DIST_DIR = ROOT / "dist"
SURGE_DIR = DIST_DIR / "surge"
MIHOMO_DIR = DIST_DIR / "mihomo"
STATUS_PATH = DIST_DIR / "status.json"
CHECKSUMS_PATH = DIST_DIR / "manifest_checksums.txt"
ROUTER_TPL_PATH = MIHOMO_DIR / "router_template.yaml"
MOYU_PATH = ROOT / "modules" / "23_iOS_MoYu_AdBlock_Clean.sgmodule"
SECRETS_PATH = ROOT / "secrets.local.json"

sys.path.insert(0, str(ROOT / "scripts"))
import build_rules  # noqa: E402
from rule_matcher import RuleMatcher as _RuleMatcher, non_comment_lines as _non_comment_lines
import switch_base_url  # noqa: E402


def _load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestManifestAndSpecIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = _load_json(MANIFEST_PATH)
        cls.spec = _load_json(SPEC_PATH)
        cls.rule_map = {r["name"]: r for r in cls.manifest["rules"]}
        cls.group_ids = {g["id"] for g in cls.spec["groups"]}

    def test_manifest_rules_valid_and_unique(self) -> None:
        rules = self.manifest["rules"]
        self.assertGreaterEqual(len(rules), 40)
        names = [r["name"] for r in rules]
        self.assertEqual(len(names), len(set(names)), "Duplicate rule names in manifest.json")
        valid_kinds = {"domainset", "classical_non_ip", "ip"}
        for r in rules:
            self.assertIn(r["kind"], valid_kinds, f"Invalid kind on {r['name']}")
            has_src = bool(r.get("sources")) or bool(r.get("merge_groups")) or bool(r.get("extra_local"))
            self.assertTrue(has_src, f"Rule {r['name']} has no source")

    def test_routing_rules_reference_valid_sets_and_policies(self) -> None:
        builtins = {"DIRECT", "REJECT", "REJECT-DROP", "Siri"}
        for entry in self.spec["routing_rules"]:
            if "set" not in entry:
                continue
            self.assertIn(entry["set"], self.rule_map, f"Missing set in manifest: {entry['set']}")
            pol = entry["policy"]
            self.assertTrue(
                pol in builtins or pol in self.group_ids,
                f"Unknown policy {pol!r} for set {entry['set']!r}",
            )

    def test_direct_custom_preserves_comments(self) -> None:
        self.assertTrue(self.rule_map["Direct_Custom"].get("preserve_comments"))

    def test_reject_domain_exclude_regex_blocks_false_positives(self) -> None:
        patterns = [re.compile(p) for p in self.rule_map["Reject_Domain"].get("exclude_regex", [])]
        self.assertTrue(patterns, "Reject_Domain must define exclude_regex")
        for sample in (
            ".msedge.net",
            "+.msedge.net",
            ".gvt2.com",
            "+.gvt2.com",
            ".sc-static.net",
            "+.sc-static.net",
            "audio-ak-spotify-com.akamaized.net",
        ):
            self.assertTrue(
                any(rx.search(sample) for rx in patterns),
                f"exclude_regex should exclude {sample!r}",
            )

    def test_critical_rule_ordering(self) -> None:
        sets = [e["set"] for e in self.spec["routing_rules"] if "set" in e]
        pols = {e["set"]: e["policy"] for e in self.spec["routing_rules"] if "set" in e}

        self.assertLess(sets.index("GitHub"), sets.index("Microsoft"))
        self.assertEqual(sets.index("Bybit"), sets.index("OKX") + 1)
        self.assertEqual(pols["OKX"], "OKX")
        self.assertEqual(pols["Bybit"], "Bybit")
        self.assertEqual(pols["RedotPay"], "RedotPay")
        self.assertEqual(sets.index("Wise"), sets.index("PayPal") + 1)
        self.assertEqual(pols["Wise"], "Wise")
        self.assertLess(sets.index("Apple_CN"), sets.index("Apple"))
        self.assertLess(sets.index("Talkatone_Reject"), sets.index("Talkatone"))

        max_non_ip_idx = max(sets.index(n) for n in ("Global", "Domestic", "Domestic_CDN"))
        for ip_name in ("Reject_IP", "Telegram_IP", "Domestic_IP", "ChinaIP"):
            self.assertGreater(sets.index(ip_name), max_non_ip_idx, f"{ip_name} must be after Non-IP rules")

        # GEOIP,CN must be followed only by Apple raw IPv4 fallback (17.0.0.0/8, no-resolve)
        non_comment = [e for e in self.spec["routing_rules"] if "comment" not in e]
        self.assertEqual(non_comment[-2].get("raw_surge"), "GEOIP,CN,DIRECT")
        self.assertEqual(non_comment[-2].get("raw_mihomo"), "GEOIP,CN,DIRECT")
        self.assertEqual(non_comment[-1].get("raw_surge"), "IP-CIDR,17.0.0.0/8,Apple,no-resolve")
        self.assertEqual(non_comment[-1].get("raw_mihomo"), "IP-CIDR,17.0.0.0/8,Apple,no-resolve")

    def test_app_groups_and_surge_categories(self) -> None:
        bare_regions = {"HK", "JP", "SG", "TW", "US", "KR"}
        app_rules = [e for e in self.spec["routing_rules"] if "set" in e]
        hardcoded_regions = [e["set"] for e in app_rules if e["policy"] in bare_regions]
        self.assertEqual(hardcoded_regions, [], f"App sets still hardcoded to bare regions: {hardcoded_regions}")

        groups_dconf = ROOT.parent / "Surge_Optimized" / "Groups.dconf"
        if groups_dconf.is_file():
            app_cat: list[str] = []
            direct_cat: list[str] = []
            for line in groups_dconf.read_text(encoding="utf-8").splitlines():
                if "=" not in line or line.startswith("#"):
                    continue
                name = line.split("=", 1)[0].strip()
                if "category=应用" in line:
                    app_cat.append(name)
                elif "category=直连" in line:
                    direct_cat.append(name)
            self.assertEqual(len(app_cat), 23, f"Expected 23 应用 groups, got {len(app_cat)}: {app_cat}")
            self.assertEqual(set(direct_cat), {"Wise", "Microsoft", "Apple", "Bilibili", "Duolingo"})

    def test_app_group_members_exclude_restricted_and_proxies(self) -> None:
        gmap = {g["id"]: g for g in self.spec["groups"]}
        app_groups = [g for g in self.spec["groups"] if g.get("category") in {"应用", "直连"}]
        self.assertEqual(len(app_groups), 28)

        for g in app_groups:
            gid = g["id"]
            s_mem = g.get("surge_members", [])
            m_mem = g.get("mihomo_members", [])
            self.assertEqual(s_mem, m_mem, f"Surge/Mihomo member mismatch for {gid}")
            self.assertNotIn("Proxies", m_mem, f"{gid} must not contain Proxies")

        for gid in ("Meta", "Google", "X", "OpenAI", "Anthropic", "Cursor", "Perplexity", "GitHub", "Microsoft"):
            self.assertNotIn("HK", gmap[gid]["mihomo_members"], f"{gid} must not allow HK")

        for gid in ("GitHub", "Spotify", "PayPal", "RedotPay", "Binance", "OKX", "Bybit"):
            self.assertNotIn("DIRECT", gmap[gid]["mihomo_members"], f"{gid} must not allow DIRECT")

        self.assertEqual(gmap["Binance"]["mihomo_members"], ["TW"])
        self.assertEqual(gmap["OKX"]["mihomo_members"], ["TW"])
        self.assertEqual(gmap["Bybit"]["mihomo_members"], ["TW"])
        self.assertEqual(gmap["RedotPay"]["mihomo_members"], ["TW", "HK"])
        self.assertEqual(gmap["PayPal"]["mihomo_members"], ["US"])
        self.assertEqual(gmap["Talktone"]["mihomo_members"], ["US"])
        self.assertEqual(gmap["Talktone"]["surge_members"], ["US"])
        self.assertNotIn("surge_include_other_group", gmap["Talktone"])
        self.assertEqual(gmap["Bilibili"]["mihomo_members"], ["DIRECT", "HK", "TW"])
        self.assertNotIn("HK", gmap["TikTok"]["mihomo_members"])
        self.assertNotIn("KR", gmap["Twitch"]["mihomo_members"])
        self.assertNotIn("HK", gmap["Twitch"]["mihomo_members"])
        self.assertEqual(gmap["Twitch"]["mihomo_members"][0], "JP")


class TestDistArtifactsAndChecksums(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = _load_json(MANIFEST_PATH)
        cls.status = _load_json(STATUS_PATH)

    def test_checksums_file_and_sha256_integrity(self) -> None:
        raw = CHECKSUMS_PATH.read_bytes()
        self.assertNotIn(b"\r\n", raw, "manifest_checksums.txt must use LF endings")
        lines = [l.strip() for l in raw.decode("utf-8").splitlines() if l.strip()]
        expected_count = 2 * len(self.manifest["rules"]) + 1
        self.assertEqual(len(lines), expected_count, f"Expected {expected_count} checksum lines")

        for line in lines:
            sha, rel = line.split("  ", 1)
            fpath = DIST_DIR / rel
            self.assertTrue(fpath.is_file(), f"Missing dist file: {rel}")
            self.assertEqual(_sha256_file(fpath), sha, f"SHA-256 mismatch for {rel}")

    def test_status_json_healthy(self) -> None:
        self.assertEqual(self.status["failed"], 0)
        self.assertEqual(self.status["total"], len(self.manifest["rules"]))
        min_lines = int(self.manifest.get("circuit_breaker", {}).get("min_lines", 1))
        for item in self.status["rules"]:
            self.assertGreaterEqual(item["lines"], min_lines, f"{item['name']} below min_lines")

    def test_surge_and_mihomo_parity(self) -> None:
        for r in self.manifest["rules"]:
            name, kind = r["name"], r["kind"]
            s_path = SURGE_DIR / f"{name}.list"
            m_path = MIHOMO_DIR / f"{name}.list"
            self.assertTrue(s_path.is_file(), f"Missing Surge file {s_path}")
            self.assertTrue(m_path.is_file(), f"Missing Mihomo file {m_path}")
            s_lines = _non_comment_lines(s_path)
            m_lines = _non_comment_lines(m_path)
            self.assertGreater(len(s_lines), 0, f"Empty Surge list: {name}")
            self.assertGreater(len(m_lines), 0, f"Empty Mihomo list: {name}")
            if kind == "domainset":
                self.assertEqual(
                    len(s_lines),
                    len(m_lines),
                    f"Line count mismatch for {kind} rule {name}: surge={len(s_lines)} mihomo={len(m_lines)}",
                )
            elif kind == "ip":
                s_cidr_lines = [l for l in s_lines if not l.upper().startswith("IP-ASN,")]
                self.assertEqual(
                    len(s_cidr_lines),
                    len(m_lines),
                    f"CIDR line count mismatch for {kind} rule {name}: surge={len(s_cidr_lines)} mihomo={len(m_lines)}",
                )

    def test_direct_custom_preserves_chinese_comments(self) -> None:
        for label, path in (
            ("surge", SURGE_DIR / "Direct_Custom.list"),
            ("mihomo", MIHOMO_DIR / "Direct_Custom.list"),
        ):
            text = path.read_text(encoding="utf-8")
            self.assertIn("看剧了", text, f"{label} Direct_Custom missing 看剧了 comment")
            self.assertIn("Adjust", text, f"{label} Direct_Custom missing Adjust comment")

    def test_zero_zhihu_leak_in_dist_lists(self) -> None:
        for folder in (SURGE_DIR, MIHOMO_DIR):
            for f in sorted(folder.glob("*.list")):
                for line in _non_comment_lines(f):
                    self.assertNotIn("zhihu", line.lower(), f"Found zhihu in {f}: {line}")

    def test_reject_domain_has_no_false_positive_shadows(self) -> None:
        forbidden = {
            ".msedge.net",
            "+.msedge.net",
            "msedge.net",
            ".gvt2.com",
            "+.gvt2.com",
            "gvt2.com",
            ".sc-static.net",
            "+.sc-static.net",
            "sc-static.net",
            "audio-ak-spotify-com.akamaized.net",
            ".audio-ak-spotify-com.akamaized.net",
            "+.audio-ak-spotify-com.akamaized.net",
        }
        for folder in (SURGE_DIR, MIHOMO_DIR):
            lines = {l.lower() for l in _non_comment_lines(folder / "Reject_Domain.list")}
            hits = sorted(lines & forbidden)
            self.assertEqual(hits, [], f"False-positive shadow in {folder.name}/Reject_Domain.list: {hits}")


class TestRoutingMatrix(unittest.TestCase):
    CASES: list[tuple[str, str]] = [
        # Direct_Custom & Duolingo
        ("api.apibdzy.com", "DIRECT"),
        ("api.ffzyapi.com", "DIRECT"),
        ("api.zuidapi.com", "DIRECT"),
        ("jinyingzy.com", "DIRECT"),
        ("app.adjust.com", "DIRECT"),
        ("duolingo.com", "Duolingo"),
        ("www.duolingo.com", "Duolingo"),
        # Meta conglomerate
        ("facebook.com", "Meta"),
        ("www.facebook.com", "Meta"),
        ("instagram.com", "Meta"),
        ("www.instagram.com", "Meta"),
        ("threads.net", "Meta"),
        ("whatsapp.com", "Meta"),
        ("web.whatsapp.com", "Meta"),
        ("meta.ai", "Meta"),
        ("messenger.com", "Meta"),
        ("www.messenger.com", "Meta"),
        ("oculus.com", "Meta"),
        # Google conglomerate
        ("google.com", "Google"),
        ("www.google.com", "Google"),
        ("youtube.com", "Google"),
        ("www.youtube.com", "Google"),
        ("youtu.be", "Google"),
        ("gemini.google.com", "Google"),
        ("aistudio.google.com", "Google"),
        ("notebooklm.google.com", "Google"),
        ("deepmind.google", "Google"),
        ("labs.google", "Google"),
        ("gvt2.com", "Google"),
        ("r1.gvt2.com", "Google"),
        ("googleapis.com", "Google"),
        # X conglomerate
        ("x.com", "X"),
        ("twitter.com", "X"),
        ("t.co", "X"),
        ("twimg.com", "X"),
        ("x.ai", "X"),
        ("grok.com", "X"),
        ("api.x.ai", "X"),
        # OpenAI
        ("openai.com", "OpenAI"),
        ("chatgpt.com", "OpenAI"),
        ("api.openai.com", "OpenAI"),
        ("oaistatic.com", "OpenAI"),
        ("oaiusercontent.com", "OpenAI"),
        # Anthropic / Cursor / Perplexity / GitHub -> standalone policy groups
        ("anthropic.com", "Anthropic"),
        ("claude.ai", "Anthropic"),
        ("api.anthropic.com", "Anthropic"),
        ("cursor.com", "Cursor"),
        ("cursor.sh", "Cursor"),
        ("api2.cursor.sh", "Cursor"),
        ("cursor-cdn.com", "Cursor"),
        ("anysphere.co", "Cursor"),
        ("perplexity.ai", "Perplexity"),
        ("perplexity.com", "Perplexity"),
        ("www.perplexity.ai", "Perplexity"),
        ("github.com", "GitHub"),
        ("api.github.com", "GitHub"),
        ("raw.githubusercontent.com", "GitHub"),
        ("gist.github.com", "GitHub"),
        ("githubcopilot.com", "GitHub"),
        ("ghcr.io", "GitHub"),
        # Microsoft
        ("microsoft.com", "Microsoft"),
        ("www.microsoft.com", "Microsoft"),
        ("live.com", "Microsoft"),
        ("office.com", "Microsoft"),
        ("outlook.com", "Microsoft"),
        ("msftconnecttest.com", "Microsoft"),
        ("www.msftconnecttest.com", "Microsoft"),
        ("msedge.net", "Microsoft"),
        ("s-msedge.net", "Microsoft"),
        ("xbox.com", "Microsoft"),
        ("bing.com", "Microsoft"),
        # Crypto -> standalone policy groups
        ("binance.com", "Binance"),
        ("api.binance.com", "Binance"),
        ("okx.com", "OKX"),
        ("www.okx.com", "OKX"),
        ("bybit.com", "Bybit"),
        ("api.bybit.com", "Bybit"),
        # Talkatone
        ("talkatone.com", "Talktone"),
        ("api.talkatone.com", "Talktone"),
        # Snap / Reddit / TikTok / Twitch
        ("snapchat.com", "Snap"),
        ("sc-static.net", "Snap"),
        ("cf-st.sc-cdn.net", "Snap"),
        ("reddit.com", "Reddit"),
        ("www.reddit.com", "Reddit"),
        ("redd.it", "Reddit"),
        ("tiktok.com", "TikTok"),
        ("www.tiktok.com", "TikTok"),
        ("tiktokv.com", "TikTok"),
        ("twitch.tv", "Twitch"),
        ("www.twitch.tv", "Twitch"),
        ("jtvnw.net", "Twitch"),
        # Streaming / Messaging / Gaming / Finance
        ("netflix.com", "Netflix"),
        ("www.netflix.com", "Netflix"),
        ("nflxvideo.net", "Netflix"),
        ("disneyplus.com", "Disney"),
        ("www.disneyplus.com", "Disney"),
        ("bamgrid.com", "Disney"),
        ("spotify.com", "Spotify"),
        ("open.spotify.com", "Spotify"),
        ("scdn.co", "Spotify"),
        ("audio-ak-spotify-com.akamaized.net", "Spotify"),
        ("telegram.org", "Telegram"),
        ("t.me", "Telegram"),
        ("web.telegram.org", "Telegram"),
        ("steampowered.com", "Steam"),
        ("store.steampowered.com", "Steam"),
        ("steamcommunity.com", "Steam"),
        ("steamstatic.com", "Steam"),
        ("paypal.com", "PayPal"),
        ("www.paypal.com", "PayPal"),
        ("paypalobjects.com", "PayPal"),
        ("wise.com", "Wise"),
        ("www.wise.com", "Wise"),
        ("api.wise.com", "Wise"),
        ("transferwise.com", "Wise"),
        ("www.transferwise.com", "Wise"),
        # Apple_CN & Apple & Bilibili
        ("swcdn.apple.com", "DIRECT"),
        ("iosapps.itunes.apple.com", "DIRECT"),
        ("mzstatic.com", "DIRECT"),
        ("updates-http.cdn-apple.com", "DIRECT"),
        ("apple.com", "Apple"),
        ("icloud.com", "Apple"),
        ("bilibili.com", "Bilibili"),
        ("www.bilibili.com", "Bilibili"),
        ("b23.tv", "Bilibili"),
        # Global -> Proxies
        ("ddgksf2013.top", "Proxies"),
        ("docker.io", "Proxies"),
        ("hub.docker.com", "Proxies"),
        ("pypi.org", "Proxies"),
        ("files.pythonhosted.org", "Proxies"),
        ("wikipedia.org", "Proxies"),
        # Domestic -> DIRECT
        ("baidu.com", "DIRECT"),
        ("www.qq.com", "DIRECT"),
        ("taobao.com", "DIRECT"),
        ("jd.com", "DIRECT"),
        # Audited brand TLDs & companion domains
        ("rt.turns.goog", "Google"),
        ("dns.goog", "Google"),
        ("pki.goog", "Google"),
        ("about.google", "Google"),
        ("metaaivm.com", "Meta"),
        ("hatch.metaaivm.com", "Meta"),
        ("sc-jpl.com", "Snap"),
        ("bitmoji.com", "Snap"),
        ("okg.com", "OKX"),
        ("okcoin.com", "OKX"),
        ("byapis.com", "Bybit"),
        ("byabcde.com", "Bybit"),
        ("braintree-api.com", "PayPal"),
        ("fragment.com", "Telegram"),
        ("bnappzh.com", "Binance"),
        # Dedicated hosts must win over shared storage and fallback policies.
        ("steamcloudsweden.blob.core.windows.net", "Steam"),
        ("steamugcquincy.blob.core.windows.net", "Steam"),
        ("other.blob.core.windows.net", "Microsoft"),
        ("openaiassets.blob.core.windows.net", "OpenAI"),
        ("test.us8.cursorvm.com", "Cursor"),
        ("ppl-ai-file-upload.s3.amazonaws.com", "Perplexity"),
        ("pplx-res.cloudinary.com", "Perplexity"),
        ("other.s3.amazonaws.com", "Proxies"),
        ("other.cloudinary.com", "Final"),
        ("api.byapps.net", "Bybit"),
        ("bycbe.com", "Bybit"),
        ("wsot2022.com", "Bybit"),
        ("atmeta.com", "Meta"),
        ("fbmessenger.com", "Meta"),
        ("facebookconnect.com", "Meta"),
        ("cdn.metaaiusercontent.com", "Meta"),
        ("llama.com", "Meta"),
        ("copilot.com", "Microsoft"),
        ("telegram-cdn.org", "Telegram"),
        ("swiftgram.app", "Telegram"),
        ("www.apple.cn", "DIRECT"),
        ("ecombdapi.com", "DIRECT"),
        ("ugsdk.cn", "DIRECT"),
        # RedotPay policy group (default TW; omits restricted US/SG)
        ("apiv2.redotpay.com", "RedotPay"),
        ("cnt.redotpay.net", "RedotPay"),
        ("redotpay.zendesk.com", "RedotPay"),
        ("api.red-3t5nvttg.com", "RedotPay"),
    ]

    IP_ASN_CASES = [
        ("74.125.247.130", 15169, "Google"),
        ("8.8.8.8", 15169, "Google"),
        ("208.65.153.238", 43515, "Google"),
        ("157.240.22.35", 32934, "Meta"),
        ("104.244.42.1", 13414, "X"),
        ("23.246.0.1", 2906, "Netflix"),
        ("140.82.121.4", 36459, "GitHub"),
        ("162.254.192.1", 32590, "Steam"),
        ("50.117.27.1", None, "Talktone"),
        ("63.251.124.1", None, "Talktone"),
        ("69.46.75.1", None, "Talktone"),
        ("205.164.56.1", None, "Talktone"),
        ("216.172.154.1", None, "Talktone"),
        # Negative safety guard (public cloud GCP) + Apple global IPv4 block after ChinaIP/GEOIP,CN
        ("34.117.59.81", 396982, "Final"),
        ("17.188.181.199", 714, "Apple"),
        ("17.253.144.10", 714, "Apple"),
    ]

    @classmethod
    def setUpClass(cls) -> None:
        manifest = _load_json(MANIFEST_PATH)
        spec = _load_json(SPEC_PATH)
        cls.surge = _RuleMatcher("surge", SURGE_DIR, spec, manifest)
        cls.mihomo = _RuleMatcher("mihomo", MIHOMO_DIR, spec, manifest)

    def test_all_canonical_domains_match_and_have_dual_parity(self) -> None:
        self.assertGreaterEqual(len(self.CASES), 110)
        failures: list[str] = []
        for domain, expected in self.CASES:
            s_set, s_pol = self.surge.match(domain)
            m_set, m_pol = self.mihomo.match(domain)
            if s_pol != expected or m_pol != expected or s_pol != m_pol:
                failures.append(
                    f"{domain}: expected={expected}, surge={s_pol}({s_set}), mihomo={m_pol}({m_set})"
                )
        self.assertEqual(failures, [], "Routing mismatches:\n" + "\n".join(failures))

    def test_raw_ip_and_asn_isolation_and_no_resolve_guard(self) -> None:
        failures: list[str] = []
        for ip, asn, expected in self.IP_ASN_CASES:
            s_set, s_pol = self.surge.match_ip(ip, asn)
            m_set, m_pol = self.mihomo.match_ip(ip, asn)
            if s_pol != expected or m_pol != expected or s_pol != m_pol:
                failures.append(
                    f"{ip} (AS{asn}): expected={expected}, surge={s_pol}({s_set}), mihomo={m_pol}({m_set})"
                )
        self.assertEqual(failures, [], "IP/ASN routing mismatches:\n" + "\n".join(failures))

        # Every IP-CIDR / IP-CIDR6 / IP-ASN line inside any classical_non_ip list must carry no-resolve
        manifest = _load_json(MANIFEST_PATH)
        classical_names = [r["name"] for r in manifest["rules"] if r["kind"] == "classical_non_ip"]
        missing_nr: list[str] = []
        for label, rdir in (("surge", SURGE_DIR), ("mihomo", MIHOMO_DIR)):
            for name in classical_names:
                fpath = rdir / f"{name}.list"
                for line in _non_comment_lines(fpath):
                    if line.upper().startswith(("IP-CIDR,", "IP-CIDR6,", "IP-ASN,")):
                        opts = [p.strip().lower() for p in line.split(",")[2:]]
                        if "no-resolve" not in opts:
                            missing_nr.append(f"{label}/{name}.list: {line}")
        self.assertEqual(missing_nr, [], "Missing no-resolve on classical IP/ASN rules:\n" + "\n".join(missing_nr))


class TestRouterTemplateModuleAndSecrets(unittest.TestCase):
    def test_router_template_structure(self) -> None:
        text = ROUTER_TPL_PATH.read_text(encoding="utf-8")
        self.assertIn("- name: Wise", text)
        self.assertIn("- RULE-SET,Wise,Wise", text)
        self.assertIn("- RULE-SET,Bybit,Bybit", text)
        self.assertIn("- RULE-SET,RedotPay,RedotPay", text)
        self.assertIn("- RULE-SET,OKX,OKX", text)
        lines = [l.strip() for l in text.splitlines()]
        self.assertEqual(lines.index("- RULE-SET,Bybit,Bybit"), lines.index("- RULE-SET,OKX,OKX") + 1)
        self.assertEqual(lines.index("- RULE-SET,RedotPay,RedotPay"), lines.index("- RULE-SET,Bybit,Bybit") + 1)
        self.assertEqual(lines.index("- RULE-SET,Wise,Wise"), lines.index("- RULE-SET,PayPal,PayPal") + 1)
        self.assertEqual(lines.index("- IP-CIDR,17.0.0.0/8,Apple,no-resolve"), lines.index("- GEOIP,CN,DIRECT") + 1)
        for hook in ("Local_Direct", "Local_Proxy", "Local_Reject"):
            self.assertIn(f"{hook}:", text)
            self.assertIn(f"- RULE-SET,{hook},", text)
        for token in ("Russia", "Turkey", "Premium"):
            self.assertIn(token, text)
        self.assertIn("__RULEHUB_SUB_URL__", text)

    def test_region_filters_do_not_mix_countries(self) -> None:
        spec = _load_json(SPEC_PATH)
        text = ROUTER_TPL_PATH.read_text(encoding="utf-8")
        filters = dict(re.findall(r"^  - name: (\w+)\n(?:    .+\n)*?    filter: '([^']+)'", text, re.M))
        samples = {
            "Hong Kong 01": "HK", "Tokyo 02": "JP", "Singapore 03": "SG",
            "Taipei 04": "TW", "USA Los Angeles 05": "US", "Seoul 06": "KR",
            "Russia Saint Petersburg": None, "Russia Moscow": None, "Austria": None,
            "Australia": None, "United Arab Emirates": None, "UK Manchester": None,
            "Premium USA": None, "SG-01": "SG", "JP02": "JP", "KR_01": "KR",
        }
        regions = {g["region"] for g in spec["groups"] if "region" in g} - {"NON_PREMIUM"}
        for name, expected in samples.items():
            for engine, expressions in [("Mihomo", filters), ("Surge", spec["region_filters"])]:
                with self.subTest(engine=engine, node=name):
                    matched = {k for k in regions if re.search(expressions[k], name)}
                    self.assertEqual(matched, {expected} if expected else set())

    def test_moyu_clean_module_hygiene(self) -> None:
        text = MOYU_PATH.read_text(encoding="utf-8").lower()
        for banned in ("zhihu", "baiducloud", "feidee", "ssjlicai", "gamer.com.tw"):
            self.assertNotIn(banned, text, f"Banned token {banned!r} found in MoYu module")

    def test_mihomo_template_app_group_members_match_spec(self) -> None:
        spec = _load_json(SPEC_PATH)
        tpl = ROUTER_TPL_PATH.read_text(encoding="utf-8")
        pg_sec = tpl.split("\nproxy-groups:\n", 1)[1].split("\nrules:\n", 1)[0]
        parsed: dict[str, list[str]] = {}
        cur: str | None = None
        in_proxies = False
        for ln in pg_sec.splitlines():
            if ln.startswith("  - name: "):
                cur = ln.split(": ", 1)[1].strip()
                parsed[cur] = []
                in_proxies = False
            elif cur and ln.startswith("    proxies:"):
                in_proxies = True
            elif in_proxies and ln.startswith("      - "):
                parsed[cur].append(ln.split("- ", 1)[1].strip())
            elif not ln.startswith("      "):
                in_proxies = False
        for g in spec["groups"]:
            if "mihomo" not in g.get("platforms", []) or "mihomo_members" not in g:
                continue
            gid = g["id"]
            self.assertIn(gid, parsed, f"Missing group {gid} in router_template.yaml")
            self.assertEqual(parsed[gid], g["mihomo_members"], f"Template members mismatch for {gid}")

    def test_douyin_mitm_exclusion_and_module_hygiene(self) -> None:
        moyu = MOYU_PATH.read_text(encoding="utf-8").lower()
        self.assertNotIn("snssdk.com", moyu, "MoYu module must not MITM snssdk.com")
        surge_dir = ROOT.parent / "Surge_Optimized"
        if surge_dir.is_dir():
            mod20 = (surge_dir / "20_iOS_AdBlock_Apps.sgmodule").read_text(encoding="utf-8").lower()
            self.assertNotIn("snssdk.com", mod20, "20_iOS module must not MITM snssdk.com")
            for conf_name in ("iPhone.conf", "iPad.conf", "Mac.conf"):
                conf = (surge_dir / conf_name).read_text(encoding="utf-8")
                self.assertIn(
                    "hostname = -*.snssdk.com, -tnc*-*.zijieapi.com",
                    conf,
                    f"{conf_name} missing Douyin MITM exclusion",
                )

    def test_no_secrets_leaked_in_public_files(self) -> None:
        if not SECRETS_PATH.is_file():
            return
        sec = _load_json(SECRETS_PATH)
        probes: list[str] = []
        for k in ("surge_airport_url", "clash_airport_url", "surge_mitm_passphrase", "bark_url"):
            val = sec.get(k)
            if isinstance(val, str) and len(val) >= 8:
                probes.append(val)
        bark = sec.get("bark_url")
        if isinstance(bark, str) and "/" in bark:
            bkey = bark.rstrip("/").rsplit("/", 1)[-1]
            if len(bkey) >= 12:
                probes.append(bkey)
        ca = sec.get("surge_mitm_ca_p12")
        if isinstance(ca, str) and len(ca) > 24:
            probes.append(ca[:24])
        doh = sec.get("surge_encrypted_dns")
        if isinstance(doh, str):
            first = doh.split(",")[0].strip()
            if len(first) > 20:
                probes.append(first)

        files = [
            MANIFEST_PATH,
            SPEC_PATH,
            ROOT / "README.md",
            ROUTER_TPL_PATH,
            *sorted((ROOT / "scripts").glob("*.py")),
        ]
        for f in files:
            content = f.read_text(encoding="utf-8", errors="ignore")
            for p in probes:
                self.assertNotIn(p, content, f"Secret value leaked in {f}")

    def test_no_private_paths_or_personal_hosts_in_public_repo(self) -> None:
        self.assertFalse((ROOT / ("一键" + "维护.ps1")).exists(), "Local maintenance script must stay outside public repo")
        forbidden = [
            "tailf" + "88818",
            "100.122." + "228.123",
            "a:\\" + "路由器",
            "a:/" + "路由器",
            "D:\\" + "code\\",
            "C:\\" + "Users\\",
            "一键" + "维护.ps1",
            "monitor.local" + ".json",
            "Drive_" + "Release",
            "NX26" + "12",
        ]
        scan_files = [
            ROOT / "README.md",
            ROOT / "secrets.example.json",
            ROUTER_TPL_PATH,
            *sorted((ROOT / "custom").glob("*.list")),
            *sorted((ROOT / "router-mirror").glob("*.sh")),
            *sorted((ROOT / "scripts").glob("*.py")),
            *sorted((ROOT / "cmd" / "rulehub-httpd").glob("*.go")),
            *sorted((ROOT / "tests").glob("*.py")),
        ]
        for f in scan_files:
            content = f.read_text(encoding="utf-8", errors="ignore")
            for token in forbidden:
                self.assertNotIn(token, content, f"Private info {token!r} leaked in public file {f}")


class TestBuildAndSwitchHelpers(unittest.TestCase):
    def test_normalize_lines_preserve_comments_and_exclude(self) -> None:
        raw = "# 来源：看剧了\nDOMAIN-SUFFIX,example.com\nDOMAIN-SUFFIX,msedge.net\n# 注释二\nDOMAIN,api.example.org\n"
        excl = [re.compile(r"(?i)msedge\.net")]
        s_out, m_out = build_rules.normalize_lines(
            raw, "classical_non_ip", excl, preserve_comments=True
        )
        self.assertEqual(s_out, m_out)
        self.assertIn("# 来源：看剧了", s_out)
        self.assertIn("# 注释二", s_out)
        self.assertIn("DOMAIN-SUFFIX,example.com", s_out)
        self.assertIn("DOMAIN,api.example.org", s_out)
        self.assertFalse(any("msedge.net" in l for l in s_out))

    def test_normalize_lines_domainset_conversion(self) -> None:
        raw = "DOMAIN-SUFFIX,foo.com\nDOMAIN,bar.com\n+.baz.org\n.qux.net\n"
        s_out, m_out = build_rules.normalize_lines(raw, "domainset", [])
        self.assertEqual(s_out, [".foo.com", "bar.com", ".baz.org", ".qux.net"])
        self.assertEqual(m_out, ["+.foo.com", "bar.com", "+.baz.org", "+.qux.net"])

    def test_normalize_lines_allow_tld_suffix(self) -> None:
        s_on, m_on = build_rules.normalize_lines(
            "DOMAIN-SUFFIX,goog\nDOMAIN,goog", "classical_non_ip", [], allow_tld_suffix=True
        )
        self.assertEqual((s_on, m_on), (["DOMAIN-SUFFIX,goog"], ["DOMAIN-SUFFIX,goog"]))
        s_off, m_off = build_rules.normalize_lines(
            "DOMAIN-SUFFIX,ai", "classical_non_ip", [], allow_tld_suffix=False
        )
        self.assertEqual((s_off, m_off), ([], []))

    def test_render_all_validate_rendered_yaml_blocks_profile_dups_and_secrets(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        import render_all  # noqa: E402

        self.assertEqual(render_all.validate_rendered_yaml("ok.yaml", "port: 7890\nmode: rule\n", ["SUPER_SECRET_123"]), [])
        self.assertTrue(any("profile:" in e for e in render_all.validate_rendered_yaml("bad.yaml", "profile:\n  store-fake-ip: false\n")))
        self.assertTrue(any("duplicate" in e for e in render_all.validate_rendered_yaml("dup.yaml", "port: 7890\nport: 7891\n")))
        self.assertTrue(any("secret" in e for e in render_all.validate_rendered_yaml("leak.yaml", "url: SUPER_SECRET_123\n", ["SUPER_SECRET_123"])))

    def test_switch_base_url_transform_line(self) -> None:
        line = "RULE-SET,https://raw.githubusercontent.com/halfteas/RULE/main/dist/surge/Wise.list,Wise,update-interval=86400"

        local_args = argparse.Namespace(local=True, github=None, router=None, branch="main", cdn="raw", interval=86400)
        self.assertEqual(
            switch_base_url.transform_line(line, local_args),
            "RULE-SET,rules/Wise.list,Wise",
        )

        gh_raw = argparse.Namespace(local=False, github="halfteas/RULE", router=None, branch="main", cdn="raw", interval=43200)
        self.assertEqual(
            switch_base_url.transform_line(line, gh_raw),
            "RULE-SET,https://raw.githubusercontent.com/halfteas/RULE/main/dist/surge/Wise.list,Wise,update-interval=43200",
        )

        gh_cdn = argparse.Namespace(local=False, github="halfteas/RULE", router=None, branch="main", cdn="jsdelivr", interval=86400)
        self.assertEqual(
            switch_base_url.transform_line(line, gh_cdn),
            "RULE-SET,https://testingcf.jsdelivr.net/gh/halfteas/RULE@main/dist/surge/Wise.list,Wise,update-interval=86400",
        )

        router_args = argparse.Namespace(local=False, github=None, router="100.64.0.10:18767", branch="main", cdn="raw", interval=3600)
        self.assertEqual(
            switch_base_url.transform_line(line, router_args),
            "RULE-SET,http://100.64.0.10:18767/surge/Wise.list,Wise,update-interval=3600",
        )


class TestCIWorkflowGuards(unittest.TestCase):
    def test_build_rules_workflow_offpeak_and_gated(self) -> None:
        wf = (ROOT / ".github" / "workflows" / "build-rules.yml").read_text(encoding="utf-8")
        self.assertIn("cron: '17 17 * * *'", wf, "build-rules.yml should run off-peak at 01:17 CST (17 17 * * * UTC)")
        self.assertIn("python3 -m unittest discover -s tests -v", wf)
        self.assertIn("git pull --rebase origin main", wf)

    def test_build_router_bin_workflow_runs_go_tests(self) -> None:
        wf = (ROOT / ".github" / "workflows" / "build-router-bin.yml").read_text(encoding="utf-8")
        self.assertIn("go test -v ./...", wf)
        self.assertIn("git pull --rebase origin main", wf)


if __name__ == "__main__":
    unittest.main()
