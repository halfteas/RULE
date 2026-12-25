import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_rules as build
import source_audit


class SourceCoverageTest(unittest.TestCase):
    def setUp(self):
        rules = json.loads((ROOT / "manifest.json").read_text("utf8"))["rules"]
        self.ms = next(r for r in rules if r["name"] == "Microsoft")
        self.doc = self.ms["document_domains"]
        self.body = """## Common hostnames
* `vscode.dev` - Web
* `*.gallery.vsassets.io` - Extensions
* `*.gallerycdn.vsassets.io` - Marketplace
* `*.vscode-unpkg.net` - Packages
* `*.vscode-cdn.net` - Static assets
* `vsmarketplacebadges.dev` - Badges
* `*.vscode-future.net` - A new service
* `raw.githubusercontent.com` - separate policy
* `*.vsassets.io` - shared
* `vscode.dev.attacker.example` - unrelated
* `*.com` - invalid
## Other
* `*.vscode-unrelated.net` - outside section
"""

    def test_vendor_domains_scoped_and_auto_discovered(self):
        lines = build.document_domains(self.body, self.doc)
        self.assertIn("DOMAIN-SUFFIX,vscode-future.net", lines)
        self.assertIn("DOMAIN-SUFFIX,vscode.dev", lines)
        self.assertIn("DOMAIN,vsmarketplacebadges.dev", lines)
        self.assertEqual(len(lines), 7)

    def test_empty_malformed_or_excessive_feed_is_not_accepted(self):
        for body in ["", "## Changes\n* `vscode.dev`", self.body.replace("vscode.dev", "other.dev"),
                     self.body.replace("## Other", "".join(f"* `*.vscode-{n}.net`\n" for n in range(60)))]:
            with self.assertRaises(ValueError):
                build.document_domains(body, self.doc)

    def test_existing_files_survive_invalid_document(self):
        with tempfile.TemporaryDirectory() as temp:
            folders = [pathlib.Path(temp) / p for p in ("surge", "mihomo")]
            for folder in folders:
                folder.mkdir()
                (folder / "Microsoft.list").write_text("DOMAIN-SUFFIX,vscode.dev\n", encoding="utf8")
            with patch.object(build, "SURGE_DIR", folders[0]), patch.object(build, "MIHOMO_DIR", folders[1]), \
                    patch.object(build, "fetch_source", return_value="DOMAIN-SUFFIX,example.com"):
                result = build.process_rule(self.ms, [], 1, 0.5, False)
            self.assertEqual(result["status"], "PRESERVED_LKG")
            for folder in folders:
                self.assertEqual((folder / "Microsoft.list").read_text("utf8"), "DOMAIN-SUFFIX,vscode.dev\n")

    def test_missing_and_other_policies_are_separate(self):
        rows = ["DOMAIN,example.com", "DOMAIN-SUFFIX,other.net", "DOMAIN,blocked.org", "DOMAIN,own.test",
                "DOMAIN-KEYWORD,com", "IP-CIDR,10.0.0.0/8", "DOMAIN,bad value"]
        routes = {"example.com": "FINAL", "other.net": "GitHub", "blocked.org": "Reject_Domain", "own.test": "Microsoft"}
        report = source_audit.compare(rows, "Microsoft", lambda h: (routes[h], "unused"))
        self.assertEqual(report["final"], {"example.com"})
        self.assertEqual(report["other"], {"other.net"})
        self.assertEqual(report["blocked"], {"blocked.org"})

    def test_consensus_excludes_one_source_and_shared_hosts(self):
        docs = self.doc["url"]
        first, second = self.ms["consensus_domains"]["sources"]
        both = "DOMAIN-SUFFIX,vscode-webview.net\nDOMAIN-SUFFIX,vsassets.io\n"
        inputs = {docs: self.body, first: both + "DOMAIN-SUFFIX,vscode-alone.net\n", second: both}
        with patch.object(build, "fetch_source", side_effect=inputs.__getitem__):
            result = build.supplement_domains(self.ms)
            self.assertIn("DOMAIN-SUFFIX,vscode-webview.net", result)
            self.assertNotIn("DOMAIN-SUFFIX,vscode-alone.net", result)
            self.assertNotIn("DOMAIN-SUFFIX,vsassets.io", result)
            inputs[second] = "DOMAIN-SUFFIX,vscode-other.net"
            with self.assertRaises(ValueError):
                build.supplement_domains(self.ms)

    def test_broad_feeds_cannot_take_over_main_list(self):
        self.assertTrue(set(self.ms["sources"]).isdisjoint(self.ms["consensus_domains"]["sources"]))
        with tempfile.TemporaryDirectory() as tmp:
            folders = [pathlib.Path(tmp) / p for p in ("surge", "mihomo")]
            for folder in folders:
                folder.mkdir()
                (folder / "Microsoft.list").write_text("DOMAIN-SUFFIX,vscode.dev\n", encoding="utf8")
            def fetch(url):
                if url in self.ms["sources"]:
                    raise OSError("simulated outage")
                if url == self.doc["url"]:
                    return self.body
                return "DOMAIN-SUFFIX,vscode-webview.net\nDOMAIN-SUFFIX,vsassets.io"
            with patch.object(build, "SURGE_DIR", folders[0]), patch.object(build, "MIHOMO_DIR", folders[1]), \
                    patch.object(build, "fetch_source", side_effect=fetch):
                result = build.process_rule(self.ms, [], 1, 0.5, False)
                self.assertEqual(result["status"], "PRESERVED_LKG")
                self.assertNotIn("vsassets.io", (folders[0] / "Microsoft.list").read_text("utf8"))

    def test_audit_ignores_active_sources_and_tracks_down_feeds(self):
        rule = {"name": "App", "kind": "classical_non_ip", "sources": ["https://active", "https://backup"]}
        self.assertEqual(source_audit.secondary_sources(rule, {"https://active"}), ["https://backup"])
        with patch.object(build, "fetch_source", side_effect=OSError("offline")):
            row = source_audit.inspect(rule, {"https://active"}, None, [])
            self.assertEqual(row[:3], ("App", 1, 1))

    def test_nonempty_source_missing_service_can_fall_back(self):
        rule = {"name": "Cursor", "kind": "classical_non_ip", "sources": ["first", "second"]}
        def fetch(key):
            base = "DOMAIN-SUFFIX,cursor-cdn.com\nDOMAIN-SUFFIX,cursor.sh"
            return base + ("\nDOMAIN-SUFFIX,cursorvm.com" if key == "second" else "")
        with tempfile.TemporaryDirectory() as tmp:
            folders = [pathlib.Path(tmp) / p for p in ("surge", "mihomo")]
            for folder in folders:
                folder.mkdir()
            with patch.object(build, "SURGE_DIR", folders[0]), patch.object(build, "MIHOMO_DIR", folders[1]), \
                    patch.object(build, "fetch_source", side_effect=fetch):
                result = build.process_rule(rule, [], 1, 0.5, False)
            self.assertEqual(result["status"], "FALLBACK")
            self.assertEqual(result["source"], "second")
            self.assertIn("test.us8.cursorvm.com", str(result["errors"]))
