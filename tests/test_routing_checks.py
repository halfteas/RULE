import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import routing_checks as checks


class RoutingChecksTest(unittest.TestCase):
    def setUp(self):
        self.spec = json.loads((ROOT / "routing_spec.json").read_text(encoding="utf-8"))

    def test_live_probes_cover_manifest_and_preserve_overlaps(self):
        names = {r["name"] for r in json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))["rules"]}
        self.assertEqual(names, set(checks.PROBES))
        probes = {host: (name, policy) for host, name, policy in checks.probes(self.spec)}
        self.assertEqual(probes["pi.hole"], ("Direct", "DIRECT"))
        self.assertEqual(probes["qpic.cn"], ("Domestic", "DIRECT"))
        self.assertEqual(probes["api.byapps.net"], ("Bybit", "Bybit"))

    def test_match_uses_selected_rule_and_policy_not_text_or_node(self):
        raw = {"rule": "RULE-SET,https://host/Google.list,Google,extended-matching", "policy": "US"}
        self.assertIsNone(checks.match_error(raw, "Google", "Google"))
        self.assertTrue(checks.match_error(raw, "Google", "US"))
        self.assertTrue(checks.match_error(raw, "Other", "Google"))
        self.assertTrue(checks.match_error({"rule": "FINAL,Final", "target": "google.com"}, "Google", "Google"))
        self.assertTrue(checks.match_error({}, "Google", "Google"))

    def test_chain_detects_swap_duplicate_omission_and_policy_drift(self):
        expected = [("Steam", "Steam"), ("Microsoft", "Microsoft")]
        self.assertFalse(checks.chain_errors(expected, expected))
        for actual in (expected[::-1], expected + expected[:1], expected[:1], [("Steam", "HK"), expected[1]]):
            self.assertTrue(checks.chain_errors(expected, actual))
        lines = ["RULE-SET,rules/Steam.list,Steam", "RULE-SET,SYSTEM,DIRECT",
                 "RULE-SET,https://host/Microsoft.list,Microsoft,extended-matching"]
        self.assertEqual(checks.surge_chain(lines), expected)

    def test_partial_log_does_not_turn_whole_payload_into_one_warning(self):
        records, partial = checks.log_records('{"records":[{"content":"ok"},{"content":"timeout"},{"content":"incomp')
        self.assertTrue(partial)
        self.assertEqual(records, [{"content": "ok"}, {"content": "timeout"}])
        with self.assertRaises(ValueError):
            checks.log_records("invalid")
        self.assertEqual(checks.log_records('{"records":[]}'), ([], False))

    def test_checksums_require_all_files_and_match_by_name(self):
        a, b = "a" * 64, "b" * 64
        left = f"{a}  surge/A.list\n{b}  mihomo/A.list\n"
        self.assertEqual(checks.checksums(left, 2), checks.checksums("\n".join(left.splitlines()[::-1]), 2))
        for bad in ("", "truncated", left.splitlines()[0], left + left):
            with self.assertRaises(ValueError):
                checks.checksums(bad, 2)

    def test_router_quic_reject_is_scoped_to_udp_443(self):
        rules = [r["raw_mihomo"] for r in self.spec["routing_rules"]
                 if r.get("raw_mihomo", "").startswith("AND,") and r["raw_mihomo"].endswith(",REJECT")]
        for domain in ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"):
            matches = [line for line in rules if f"(DOMAIN-SUFFIX,{domain})" in line]
            self.assertEqual(len(matches), 1)
            self.assertIn("(NETWORK,UDP)", matches[0])
            self.assertIn("(DST-PORT,443)", matches[0])

    def test_rule_sets_agree_with_the_live_probe_matrix(self):
        import ipaddress
        from test_rulehub import _RuleMatcher
        manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
        for platform in ("surge", "mihomo"):
            matcher = _RuleMatcher(platform, ROOT / "dist" / platform, self.spec, manifest)
            for host, name, policy in checks.probes(self.spec):
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    self.assertEqual(matcher.match(host), (name, policy), f"{platform}: {host}")

    def test_mihomo_checks_port_order_and_fallback_even_with_matching_sets(self):
        spec = {"mihomo_local_hooks": [], "routing_rules": [
            {"raw_mihomo": "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,openai.com)),REJECT"},
            {"set": "OpenAI", "policy": "OpenAI"},
            {"raw_mihomo": "GEOIP,CN,DIRECT"},
        ]}
        rules = [
            {"type": "AND", "payload": "((Network,udp) && (DstPort,443) && (DomainSuffix,openai.com))", "proxy": "REJECT"},
            {"type": "RuleSet", "payload": "OpenAI", "proxy": "OpenAI"},
            {"type": "GeoIP", "payload": "cn", "proxy": "DIRECT"},
            {"type": "Match", "payload": "", "proxy": "Final"},
        ]
        def errors(rows):
            return checks.router_errors(spec, {"OpenAI": {}}, rows)

        self.assertFalse(errors(rules))
        broad = dict(rules[0], payload="((Network,udp) && (DomainSuffix,openai.com))")
        self.assertTrue(errors([broad, *rules[1:]]))
        self.assertTrue(errors([rules[1], rules[0], *rules[2:]]))
        self.assertTrue(errors(rules[:-1]))
        self.assertTrue(errors([*rules[:-1], dict(rules[-1], proxy="DIRECT")]))

    def test_surge_validates_inline_rules_and_final_with_module_prefix(self):
        spec = {"routing_rules": [{"raw_surge": "RULE-SET,LAN,DIRECT"},
                                  {"set": "Test", "policy": "JP", "ext": True}]}
        lines = ["DOMAIN,example.org,REJECT #!FROM-MODULE:Test", "# comment", "RULE-SET,LAN,DIRECT",
                 'RULE-SET,https://host/Test.list,JP,extended-matching,"update-interval=86400"',
                 "FINAL,Final,dns-failed"]
        self.assertFalse(checks.surge_rule_errors(spec, lines))
        self.assertTrue(checks.surge_rule_errors(spec, lines[:-1]))
        self.assertTrue(checks.surge_rule_errors(spec, [*lines[:2], *lines[3:]]))
        self.assertTrue(checks.surge_rule_errors(spec, [*lines[:3], "RULE-SET,rules/Test.list,JP", lines[-1]]))
        self.assertTrue(checks.surge_rule_errors(spec, [lines[-1], *lines]))

    def test_surge_member_order_and_invalid_choice(self):
        spec = {"groups": [{"id": "Steam", "platforms": ["surge"], "surge_members": ["HK", "DIRECT"]}]}
        group = {"name": "Steam", "options": [{"name": "HK"}, {"name": "DIRECT"}], "selected": "DIRECT"}
        self.assertFalse(checks.surge_member_errors(spec, [group]))
        self.assertTrue(checks.surge_member_errors(spec, [dict(group, selected="JP")]))
        self.assertTrue(checks.surge_member_errors(spec, [dict(group, options=["DIRECT", "HK"])]))
        self.assertTrue(checks.surge_member_errors(spec, [dict(group, options=[])]))

    def test_http_probes_separate_routing_from_http_status(self):
        def call(name, **kw):
            self.assertEqual(name, "http_probe")
            self.assertEqual(set(kw), {"url"})
            return {"status": 403, "rule": "RULE-SET,rules/Steam.list,Steam", "headers": {"secret": "do-not-log"}}
        self.assertEqual(checks.http_result(call, "store.steampowered.com", "Steam", "Steam"), (403, None))
        code, error = checks.http_result(call, "www.microsoft.com", "Microsoft", "Microsoft")
        self.assertTrue(error)
        self.assertNotIn("do-not-log", error)
        code, error = checks.http_result(lambda *a, **k: "truncated", "example.org", "Test", "Test")
        self.assertIsNone(code)
        self.assertTrue(error)

    def test_http_hosts_follow_the_expected_surge_rule(self):
        from test_rulehub import _RuleMatcher
        manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
        matcher = _RuleMatcher("surge", ROOT / "dist/surge", self.spec, manifest)
        for target, name in checks.HTTP_TARGETS.items():
            self.assertEqual(matcher.match(target.split("/")[0])[0], name, target)
        self.assertNotEqual(matcher.match("unrelated.vsassets.io")[0], "Microsoft")

    def test_router_detects_wrong_provider_even_with_equal_count(self):
        expected = checks.expected_chain(self.spec, router=True)
        rules = [{"type": k, "payload": n, "proxy": p} for k, n, p in checks.mihomo_sequence(self.spec)]
        providers = dict(expected)
        self.assertFalse(checks.router_errors(self.spec, providers, rules))
        providers["Retired"] = providers.pop("Steam")
        self.assertTrue(checks.router_errors(self.spec, providers, rules))

    def test_all_app_domains_keep_their_application_policy(self):
        from test_rulehub import _RuleMatcher
        manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
        chain = list(dict(checks.expected_chain(self.spec)))
        apps = chain[chain.index("Duolingo"):chain.index("Global")]
        conflicts = []
        for platform in ("surge", "mihomo"):
            folder = ROOT / "dist" / platform
            matcher = _RuleMatcher(platform, folder, self.spec, manifest)
            for name in apps:
                for line in (folder / f"{name}.list").read_text(encoding="utf-8").splitlines():
                    if not line.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")):
                        continue
                    host = line.split(",")[1]
                    selected, _ = matcher.match(host)
                    # Ad blocking and explicit direct exceptions take precedence.
                    if selected in apps and selected != name:
                        conflicts.append((platform, host, name, selected))
        self.assertFalse(conflicts, conflicts[:10])

    def test_audit_surge_requests_catches_core_and_heavy_ip_leaks_without_noise(self):
        reqs = [
            {"remoteHost": "example-indie-blog.org:443", "rule": "FINAL", "policyName": "US", "inBytes": 4096, "outBytes": 1024},
            {"remoteHost": "chatgpt.com:443", "rule": "FINAL", "policyName": "US", "inBytes": 2048, "outBytes": 512},
            {"remoteHost": "www.instagram.com:443", "rule": "RULE-SET Domestic.list", "policyName": "DIRECT", "inBytes": 1024, "outBytes": 512},
            {"remoteHost": "www.google.com:443", "rule": "RULE-SET Google.list", "policyName": "US", "inBytes": 1024, "outBytes": 512},
            {"remoteHost": "74.125.247.130:443", "rule": "FINAL", "policyName": "US", "inBytes": 6 * 1024 * 1024, "outBytes": 1024},
            {"remoteHost": "8.8.8.8:443", "rule": "FINAL", "policyName": "US", "inBytes": 512 * 1024, "outBytes": 1024},
            {"remoteHost": "google.cn:443", "rule": "RULE-SET Domestic.list", "policyName": "DIRECT", "inBytes": 2048, "outBytes": 1024},
            {"remoteHost": "x.com:443", "rule": "FINAL", "policyName": "US", "inBytes": 1024, "outBytes": 512},
            {"remoteHost": "gvt2.com:443", "rule": "FINAL", "policyName": "US", "inBytes": 1024, "outBytes": 512},
            {"remoteHost": "claude.ai:443", "rule": "FINAL", "policyName": "JP", "inBytes": 1024, "outBytes": 512},
        ]
        res = checks.audit_surge_requests({"requests": reqs}, ip_warn_mb=5.0)
        self.assertEqual(res["final_total"], 7)
        top_hosts = [item["host"] for item in res["final_top"]]
        self.assertIn("example-indie-blog.org", top_hosts)
        joined = "\n".join(res["anomalies"])
        for must_flag in ("chatgpt.com", "www.instagram.com", "74.125.247.130", "x.com", "gvt2.com", "claude.ai"):
            self.assertIn(must_flag, joined)
        for must_ignore in ("example-indie-blog.org", "www.google.com", "8.8.8.8", "google.cn"):
            self.assertNotIn(must_ignore, joined)

    def test_audit_mihomo_connections_catches_core_and_heavy_ip_leaks(self):
        conns = [
            {"metadata": {"host": "small-blog.dev", "destinationIP": "1.2.3.4"}, "rule": "Match", "chains": ["US", "Final"], "upload": 100, "download": 500},
            {"metadata": {"host": "api.openai.com", "destinationIP": "1.2.3.5"}, "rule": "Match", "chains": ["US", "Final"], "upload": 100, "download": 500},
            {"metadata": {"host": "www.instagram.com", "destinationIP": "1.2.3.6"}, "rule": "GeoIP", "chains": ["DIRECT"], "upload": 100, "download": 500},
            {"metadata": {"host": "", "destinationIP": "74.125.247.130"}, "rule": "Match", "chains": ["US", "Final"], "upload": 1000, "download": 6 * 1024 * 1024},
            {"metadata": {"host": "", "destinationIP": "142.250.1.1"}, "rule": "Match", "chains": ["US", "Final"], "upload": 100, "download": 1000},
            {"metadata": {"host": "www.google.com", "destinationIP": "142.250.1.2"}, "rule": "RuleSet", "chains": ["US", "Google"], "upload": 100, "download": 500},
        ]
        res = checks.audit_mihomo_connections({"connections": conns}, ip_warn_mb=5.0)
        self.assertEqual(res["final_total"], 4)
        joined = "\n".join(res["anomalies"])
        for must_flag in ("api.openai.com", "www.instagram.com", "74.125.247.130"):
            self.assertIn(must_flag, joined)
        for must_ignore in ("small-blog.dev", "142.250.1.1", "www.google.com"):
            self.assertNotIn(must_ignore, joined)
