"""Offline domain and IP matching shared by tests and source audits."""
import fnmatch
import ipaddress
import pathlib
import re


def non_comment_lines(path: pathlib.Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


class RuleMatcher:
    """In-memory matcher evaluating a single platform's dist/*.list files."""

    def __init__(self, platform: str, rules_dir: pathlib.Path, spec: dict, manifest: dict):
        self.platform = platform
        self.kinds = {r["name"]: r["kind"] for r in manifest["rules"]}
        self.compiled: list[tuple[str, str, tuple]] = []
        self.compiled_raw_ip: list[tuple[str, str, tuple]] = []

        raw_key = "raw_surge" if platform == "surge" else "raw_mihomo"
        for entry in spec["routing_rules"]:
            if "comment" in entry:
                continue
            plats = entry.get("platforms")
            if plats and platform not in plats:
                continue
            if "set" not in entry:
                raw_line = entry.get(raw_key, "")
                if raw_line.upper().startswith(("IP-CIDR,", "IP-CIDR6,", "IP-ASN,")):
                    parts = [p.strip() for p in raw_line.split(",")]
                    if len(parts) >= 3:
                        pol = parts[2]
                        rule_only = ",".join(parts[:2])
                        self.compiled_raw_ip.append((raw_line, pol, self.compile_lines([rule_only], "classical_non_ip")))
                continue
            name = entry["set"]
            policy = entry["policy"]
            kind = self.kinds.get(name)
            if kind == "ip":
                continue
            fpath = rules_dir / f"{name}.list"
            data = self.compile_lines(non_comment_lines(fpath), kind)
            self.compiled.append((name, policy, data))

    @staticmethod
    def compile_lines(lines: list[str], kind: str) -> tuple:
        exact: set[str] = set()
        suffixes: set[str] = set()
        keywords: list[str] = []
        wildcards: list[str] = []
        regexes: list[re.Pattern[str]] = []
        cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        asns: set[int] = set()

        for line in lines:
            if kind == "domainset":
                if line.startswith("+."):
                    suffixes.add(line[2:].lower())
                elif line.startswith("."):
                    suffixes.add(line[1:].lower())
                else:
                    exact.add(line.lower())
            elif kind == "classical_non_ip":
                parts = [p.strip() for p in line.split(",")]
                if len(parts) < 2:
                    continue
                rtype = parts[0].upper()
                val = parts[1].lower()
                if rtype == "DOMAIN":
                    exact.add(val)
                elif rtype == "DOMAIN-SUFFIX":
                    suffixes.add(val.lstrip("+."))
                elif rtype == "DOMAIN-KEYWORD":
                    keywords.append(val)
                elif rtype == "DOMAIN-WILDCARD":
                    wildcards.append(val)
                elif rtype == "DOMAIN-REGEX":
                    try:
                        regexes.append(re.compile(parts[1], re.IGNORECASE))
                    except re.error:
                        pass
                elif rtype in ("IP-CIDR", "IP-CIDR6"):
                    try:
                        cidrs.append(ipaddress.ip_network(parts[1], strict=False))
                    except ValueError:
                        pass
                elif rtype == "IP-ASN" and parts[1].isdigit():
                    asns.add(int(parts[1]))
        return (exact, suffixes, tuple(keywords), tuple(wildcards), tuple(regexes), tuple(cidrs), frozenset(asns))

    def match(self, domain: str) -> tuple[str, str]:
        return self.match_domain(domain, self.compiled)

    @staticmethod
    def match_domain(domain: str, compiled: list[tuple[str, str, tuple]]) -> tuple[str, str]:
        d = domain.strip().lower().rstrip(".")
        labels = d.split(".")
        domain_suffixes = [".".join(labels[i:]) for i in range(len(labels))]

        for name, policy, (exact, suffixes, keywords, wildcards, regexes, _, _) in compiled:
            if d in exact:
                return name, policy
            for suf in domain_suffixes:
                if suf in suffixes:
                    return name, policy
            for kw in keywords:
                if kw in d:
                    return name, policy
            for wc in wildcards:
                if fnmatch.fnmatchcase(d, wc):
                    return name, policy
            for rx in regexes:
                if rx.search(d):
                    return name, policy
        return "FINAL", "Final"

    def match_ip(self, ip: str, asn: int | None = None) -> tuple[str, str]:
        addr = ipaddress.ip_address(ip.strip())
        for group in (self.compiled, self.compiled_raw_ip):
            for name, policy, (_, _, _, _, _, cidrs, asns) in group:
                for net in cidrs:
                    if addr.version == net.version and addr in net:
                        return name, policy
                if asn is not None and asn in asns:
                    return name, policy
        return "FINAL", "Final"
