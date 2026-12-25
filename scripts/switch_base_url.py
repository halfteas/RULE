#!/usr/bin/env python3
"""
一键切换 Surge Rules.dconf 的规则集来源（本地 iCloud / GitHub Actions / 路由器镜像）
用法示例：
  python scripts/switch_base_url.py --local
  python scripts/switch_base_url.py --github yourname/RuleHub --cdn raw
  python scripts/switch_base_url.py --github yourname/RuleHub --cdn jsdelivr
  python scripts/switch_base_url.py --router 100.64.0.10:18767
  python scripts/switch_base_url.py --github demo/RuleHub --dry-run
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

DEFAULT_RULES_DCONF = pathlib.Path(__file__).resolve().parent.parent.parent / "Surge_Optimized" / "Rules.dconf"
START_MARK = "# === RULEHUB_BEGIN ==="
END_MARK = "# === RULEHUB_END ==="

RULE_REF_RE = re.compile(
    r"^((?:RULE-SET|DOMAIN-SET),)([^,\s]+/([A-Za-z0-9_.-]+\.list))(\s*,.*)$"
)


def make_ref(filename: str, args: argparse.Namespace) -> tuple[str, bool]:
    if args.local:
        return f"rules/{filename}", False
    if args.github:
        if args.cdn == "jsdelivr":
            return f"https://testingcf.jsdelivr.net/gh/{args.github}@{args.branch}/dist/surge/{filename}", True
        return f"https://raw.githubusercontent.com/{args.github}/{args.branch}/dist/surge/{filename}", True
    if args.router:
        host = args.router.rstrip("/")
        if not host.startswith("http://") and not host.startswith("https://"):
            host = f"http://{host}"
        return f"{host}/surge/{filename}", True
    raise ValueError("Must specify one of --local, --github, --router")


def transform_line(line: str, args: argparse.Namespace) -> str:
    m = RULE_REF_RE.match(line)
    if not m:
        return line
    prefix, _old_path, filename, rest = m.group(1), m.group(2), m.group(3), m.group(4)
    new_path, is_remote = make_ref(filename, args)
    # Strip existing update-interval=... option
    rest_parts = [p.strip() for p in rest.split(",")[1:]]
    rest_parts = [p for p in rest_parts if p and not p.strip('"').startswith("update-interval=")]
    if is_remote:
        rest_parts.append(f"update-interval={args.interval}")
    return f"{prefix}{new_path}," + ",".join(rest_parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="Switch Rules.dconf between local / GitHub / router mirror")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--local", action="store_true", help="Use local rules/<Name>.list (iCloud offline)")
    mode.add_argument("--github", type=str, help="GitHub repo, e.g. user/RuleHub")
    mode.add_argument("--router", type=str, help="Router mirror host:port, e.g. 100.64.0.10:18767")
    parser.add_argument("--branch", type=str, default="main", help="Git branch (default: main)")
    parser.add_argument("--cdn", choices=["raw", "jsdelivr"], default="raw", help="GitHub URL mode")
    parser.add_argument("--interval", type=int, default=86400, help="Remote update-interval in seconds")
    parser.add_argument("--file", type=str, default=str(DEFAULT_RULES_DCONF), help="Path to Rules.dconf")
    parser.add_argument("--dry-run", action="store_true", help="Print preview without writing file")
    args = parser.parse_args()

    target = pathlib.Path(args.file)
    if not target.is_file():
        print(f"File not found: {target}", file=sys.stderr)
        return 1

    text = target.read_text(encoding="utf-8")
    if START_MARK not in text or END_MARK not in text:
        print(f"Markers {START_MARK} / {END_MARK} not found in {target}", file=sys.stderr)
        return 1

    in_block = False
    out_lines: list[str] = []
    changed = 0
    for line in text.splitlines():
        if line.strip() == START_MARK:
            in_block = True
            out_lines.append(line)
            continue
        if line.strip() == END_MARK:
            in_block = False
            out_lines.append(line)
            continue
        if in_block:
            new_line = transform_line(line, args)
            if new_line != line:
                changed += 1
            out_lines.append(new_line)
        else:
            out_lines.append(line)

    new_text = "\n".join(out_lines) + "\n"
    if args.dry_run:
        print(f"[DRY-RUN] Would update {changed} rule lines in {target}")
        sample = [l for l in out_lines if l.startswith(("RULE-SET,", "DOMAIN-SET,"))][:8]
        for s in sample:
            print("  " + s)
        return 0

    target.write_text(new_text, encoding="utf-8", newline="\n")
    print(f"Updated {changed} rule lines in {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
