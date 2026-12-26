# RuleHub

Automated, single-source rule-set builder for **Surge** and **Mihomo** (44 rulesets), plus the pure-Go router helper binary `cmd/rulehub-httpd` (`v2.4.30`, including automated exit IP churn tracking, business purity probes, ChatGPT `sentinel/chat-requirements` PoW downgrade detection, built-in monthly USB SMART health monitoring with daily quick-check safeguards, and an authenticated safe router halt API).

## Outputs (`dist/`)

- `dist/surge/*.list` — Surge classical rule lists (44 files)
- `dist/mihomo/*.list` — Mihomo text rule-provider lists (44 files)
- `dist/mihomo/router_template.yaml` — Public secret-free Mihomo routing template
- `dist/status.json` — Latest build status and per-rule source summary
- `dist/manifest_checksums.txt` — SHA-256 manifest for incremental mirror sync
- `dist/bin/rulehub-httpd-arm64` — Static `linux/arm64` binary built by GitHub Actions

## Local Usage

```bash
python scripts/build_rules.py
python -m unittest discover -s tests -v
```

Secrets and private device endpoints are excluded from Git. Copy `secrets.example.json` to `secrets.local.json` (gitignored) for local rendering.
